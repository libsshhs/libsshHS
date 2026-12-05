/* Local C embedding example. The application owns the socket, key and handler. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fcntl.h>
#include <io.h>
typedef SOCKET socket_type;
#define close_socket closesocket
#define trace_printf(file, ...) fprintf_s((file), __VA_ARGS__)
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <signal.h>
#include <unistd.h>
typedef int socket_type;
#define INVALID_SOCKET (-1)
#define close_socket close
#define trace_printf(file, ...) dprintf(fileno(file), __VA_ARGS__)
#endif
#include <stdio.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include "libsshHS.h"

#if HS_CLIENT
#define ROLE(name) libsshHS_client_ ## name
typedef libsshHS_client context_type;
#else
#define ROLE(name) libsshHS_server_ ## name
typedef libsshHS_server context_type;
#endif

enum {
    driver_failure = 125, command_status = 23, decimal_radix = 10,
    transport_buffer_bytes = 35000, bulk_stdout_bytes = 48 * 1024,
    fragment_bytes = 3, input_wait_ms = 100, read_deadline_ms = 100, microseconds_per_ms = 1000,
    sha256_bytes = 32
};
enum { arg_user = 1, arg_command, arg_endpoint, arg_pin, arg_count };

static int load_exact(const char *file, uint8_t *bytes, size_t size) {
    FILE *f = fopen(file, "rb");
    if (!f) return 0;
    int ok = fread(bytes, 1, size, f) == size && fgetc(f) == EOF && !ferror(f);
    return fclose(f) == 0 && ok;
}

static int sign_bytes(EVP_PKEY *key, const libsshHS_event *event, uint8_t out[LIBSSHHS_ED25519_SIGNATURE_BYTES]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t size = LIBSSHHS_ED25519_SIGNATURE_BYTES;
    int ok = ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
             EVP_DigestSign(ctx, out, &size, event->data, event->length) == 1 && size == LIBSSHHS_ED25519_SIGNATURE_BYTES;
    EVP_MD_CTX_free(ctx);
    return ok;
}

static socket_type connect_loopback(int port) {
    socket_type s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return s;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);
#if HS_CLIENT
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) == 0) return s;
#else
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(s, 1) == 0) {
#ifdef _WIN32
        int size = sizeof(addr);
#else
        socklen_t size = sizeof(addr);
#endif
        if (getsockname(s, (struct sockaddr *)&addr, &size) == 0) {
            if (printf("%u\n", (unsigned)ntohs(addr.sin_port)) < 0 || fflush(stdout) != 0) {
                close_socket(s);
                return INVALID_SOCKET;
            }
            socket_type conn = accept(s, NULL, NULL);
            close_socket(s);
            return conn;
        }
    }
#endif
    close_socket(s);
    return INVALID_SOCKET;
}

/* The exec reply contains a big-endian exit status and two SSH strings. */
static const uint8_t normal_output[] = "M1-OUT\n", error_output[] = "M1-ERR\n";
enum { exec_reply_capacity = 3 * sizeof(uint32_t) + bulk_stdout_bytes + sizeof(error_output) - 1 };

static uint8_t *write_u32(uint8_t *dst, uint32_t value) {
    for (size_t i = sizeof(value); i > 0; --i) {
        dst[i - 1] = (uint8_t)value;
        value >>= CHAR_BIT;
    }
    return dst + sizeof(value);
}

static size_t exec_reply(int bulk, uint8_t *dst, size_t capacity) {
    size_t output_size = bulk ? bulk_stdout_bytes : sizeof(normal_output) - 1;
    size_t error_size = sizeof(error_output) - 1;
    size_t size = 3 * sizeof(uint32_t) + output_size + error_size;
    if (size > capacity) return 0;
    uint8_t *output = write_u32(write_u32(dst, command_status), (uint32_t)output_size);
    for (size_t i = 0; i < output_size; ++i) output[i] = bulk ? 'X' : normal_output[i];
    uint8_t *error = write_u32(output + output_size, (uint32_t)error_size);
    for (size_t i = 0; i < error_size; ++i) error[i] = error_output[i];
    return size;
}

/* All numeric options are validated before the test driver opens files or sockets. */
static uint64_t unsigned_option(const char *text, uint64_t maximum) {
    if (!text) return 0;
    char *end = NULL;
    errno = 0;
    unsigned long long value = strtoull(text, &end, decimal_radix);
    if (*text < '0' || *text > '9' || *end != '\0' || errno || value > maximum) {
        (void)fputs("Invalid unsigned numeric option\n", stderr);
        exit(driver_failure);
    }
    return (uint64_t)value;
}

static int32_t stop_reason(const char *text) {
    if (!text) return LIBSSHHS_CANCELLED;
    if (*text == '-') {
        uint64_t magnitude = unsigned_option(text + 1, (uint64_t)INT32_MAX + 1);
        return (int32_t)(-(int64_t)magnitude);
    }
    return (int32_t)unsigned_option(text, INT32_MAX);
}

int main(int argc, char **argv) {
    if (argc != arg_count) {
        (void)fputs("usage: m1 USER COMMAND PORT|stdio PIN-FILE|unknown\n", stderr);
        return driver_failure;
    }
    int pipes = strcmp(argv[arg_endpoint], "stdio") == 0;
    int port = pipes ? 0 : (int)unsigned_option(argv[arg_endpoint], UINT16_MAX);
    int stop_event = (int)unsigned_option(getenv("HS_M1_STOP_EVENT"), INT32_MAX);
    int32_t reason = stop_event ? stop_reason(getenv("HS_M1_REASON")) : LIBSSHHS_CANCELLED;
    int configure_policy = getenv("HS_M2") != NULL;
    libsshHS_policy policy = {0};
    if (configure_policy) {
        policy.size = sizeof(policy);
        policy.kex_mask = (uint32_t)unsigned_option(getenv("HS_KEX"), UINT32_MAX);
        policy.cipher_mask = (uint32_t)unsigned_option(getenv("HS_CIPHER"), UINT32_MAX);
        policy.flags = (uint32_t)unsigned_option(getenv("HS_FLAGS"), UINT32_MAX);
        policy.rekey_bytes = unsigned_option(getenv("HS_REKEY"), UINT64_MAX);
        policy.auth_attempts = (uint32_t)unsigned_option(getenv("HS_ATTEMPTS"), UINT32_MAX);
    }
    FILE *trace = NULL;
    EVP_PKEY *key = NULL;
    context_type *ctx = NULL;
    socket_type sock = INVALID_SOCKET;
    int result = driver_failure;
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2,2), &wsa)) return driver_failure;
    if (_setmode(_fileno(stdin), _O_BINARY) < 0 || _setmode(_fileno(stdout), _O_BINARY) < 0 ||
        _setmode(_fileno(stderr), _O_BINARY) < 0) goto cleanup;
#else
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return driver_failure;
#endif
    libsshHS_config cfg = {0};
    cfg.size = sizeof(cfg); cfg.user = argv[arg_user]; cfg.command = argv[arg_command];
    cfg.host_known = strcmp(argv[arg_pin], "unknown") != 0;
    if ((cfg.host_known && !load_exact(argv[arg_pin], cfg.host_key, sizeof(cfg.host_key))) ||
        !load_exact("user.pub.raw", cfg.user_key, sizeof(cfg.user_key))) goto cleanup;
    uint8_t seed[LIBSSHHS_ED25519_KEY_BYTES];
    if (!load_exact(HS_CLIENT ? "user.seed" : "host.seed", seed, sizeof(seed))) {
        OPENSSL_cleanse(seed, sizeof(seed));
        goto cleanup;
    }
    key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, sizeof(seed));
    OPENSSL_cleanse(seed, sizeof(seed));
    if (!key) goto cleanup;
    sock = pipes ? INVALID_SOCKET : connect_loopback(port);
    if (!pipes && sock == INVALID_SOCKET) goto cleanup;
    ctx = ROLE(new)();
    if (!ctx) goto cleanup;
    int status = 0;
    if (configure_policy) status = ROLE(configure)(ctx, &policy);
#if HS_CLIENT
    if (status == 0 && getenv("HS_REVOKED_DIGEST")) {
        uint8_t digest[sha256_bytes];
        if (!load_exact(getenv("HS_REVOKED_DIGEST"), digest, sizeof(digest))) goto cleanup;
        status = ROLE(set_revoked_certificates)(ctx, digest, 1);
    }
#endif
    if (status == 0) {
#if HS_CLIENT
        if (getenv("HS_CERT_HOST")) {
            uint8_t ca[LIBSSHHS_ED25519_KEY_BYTES];
            if (!load_exact("ca.pub.raw", ca, sizeof(ca))) goto cleanup;
            status = libsshHS_client_start_host_certificate(ctx, &cfg, getenv("HS_CERT_HOST"), ca);
        } else
#endif
            status = ROLE(start)(ctx, &cfg);
    }
    trace = fopen(HS_CLIENT ? "client.trace" : "server.trace", "w");
    if (!trace) goto cleanup;
    uint8_t buffer[transport_buffer_bytes], signature[LIBSSHHS_ED25519_SIGNATURE_BYTES];
    uint8_t exec_output[exec_reply_capacity];
    libsshHS_event ev;
    size_t fragment = getenv("HS_M1_FRAGMENT") ? fragment_bytes : sizeof(buffer);
    while (status == 0) {
        int kind = ROLE(next)(ctx, &ev);
        if (kind <= 0) {
            libsshHS_event again;
            if (ROLE(next)(ctx, &again) != kind || again.value != ev.value ||
                ROLE(reply)(ctx, NULL, 0) != LIBSSHHS_INVALID) break;
            if (configure_policy) {
                libsshHS_transport info = {0};
                if (ROLE(transport_info)(ctx, &info)) break;
                if (trace_printf(trace, "KEX %u C2S %u S2C %u STRICT %u EXCHANGES %u\n",
                                 info.kex, info.c2s, info.s2c, info.strict, info.exchanges) < 0) break;
            }
            if (trace_printf(trace, "RESULT %d %u\n", kind, ev.value) < 0) break;
            result = kind == LIBSSHHS_DONE && ev.value <= UINT8_MAX ? (int)ev.value : driver_failure;
            break;
        }
        if (stop_event == kind) {
            ROLE(stop)(ctx, reason);
            continue;
        }
        const uint8_t *reply = NULL;
        size_t count = 0;
        switch (kind) {
        case LIBSSHHS_POLL_INPUT: {
            int ready = 0;
            int wait_ms = getenv("HS_WAIT_INPUT") ? input_wait_ms : 0;
#ifdef _WIN32
            if (pipes) {
                DWORD available = 0;
                HANDLE input = (HANDLE)_get_osfhandle(_fileno(stdin));
                if (!PeekNamedPipe(input, NULL, 0, NULL, &available, NULL)) ready = 1;
                else {
                    if (!available && wait_ms) Sleep((DWORD)wait_ms);
                    ready = !PeekNamedPipe(input, NULL, 0, NULL, &available, NULL) || available > 0;
                }
            } else
#endif
            {
                socket_type input = pipes ? 0 : sock;
                fd_set fds; FD_ZERO(&fds); FD_SET(input, &fds);
                struct timeval duration = {0, wait_ms * (long)microseconds_per_ms};
#ifdef _WIN32
                int nfds = 0;
#else
                int nfds = input + 1;
#endif
                ready = select(nfds, &fds, NULL, NULL, &duration) > 0;
            }
            if (ready) {buffer[0] = 1; reply = buffer; count = 1;}
            break;
        }
        case LIBSSHHS_READ: {
            int n = (int)(ev.length < fragment ? ev.length : fragment);
            if (!pipes && getenv("HS_M1_DEADLINE")) {
                fd_set fds;
                FD_ZERO(&fds); FD_SET(sock, &fds);
                struct timeval deadline = {0, (long)read_deadline_ms * microseconds_per_ms};
#ifdef _WIN32
                int nfds = 0;
#else
                int nfds = sock + 1;
#endif
                int ready = select(nfds, &fds, NULL, NULL, &deadline);
                if (ready <= 0) {
                    ROLE(stop)(ctx, ready == 0 ? LIBSSHHS_TIMEOUT : LIBSSHHS_CLOSED);
                    continue;
                }
            }
            if (pipes) {
#ifdef _WIN32
                n = _read(_fileno(stdin), buffer, (unsigned)n);
#else
                n = (int)read(STDIN_FILENO, buffer, (size_t)n);
#endif
            } else n = (int)recv(sock, (char *)buffer, n, 0);
            if (n <= 0) { ROLE(stop)(ctx, LIBSSHHS_CLOSED); continue; }
            reply = buffer; count = (size_t)n;
            break;
        }
        case LIBSSHHS_WRITE: {
            size_t pos = 0;
            while (pos < ev.length) {
                size_t n = ev.length-pos; if (n > fragment) n = fragment;
                int sent = pipes ? (int)fwrite(ev.data+pos,1,n,stdout)
                                 : (int)send(sock,(const char*)ev.data+pos,(int)n,0);
                if (sent <= 0) break;
                pos += (size_t)sent;
            }
            if (pos != ev.length || (pipes && fflush(stdout))) { ROLE(stop)(ctx, LIBSSHHS_CLOSED); continue; }
            break;
        }
        case LIBSSHHS_TRUST:
            if (trace_printf(trace, "TRUST\n") < 0) goto cleanup;
            break;
        case LIBSSHHS_HOST_CERTIFICATE:
            if (trace_printf(trace, "HOST_CERTIFICATE\n") < 0) goto cleanup;
            buffer[0] = getenv("HS_DENY_CERT") ? 0 : 1;
            reply = buffer; count = 1; break;
        case LIBSSHHS_SIGN:
            if (trace_printf(trace, "SIGN\n") < 0) goto cleanup;
            if (!sign_bytes(key,&ev,signature)) { ROLE(stop)(ctx, LIBSSHHS_CANCELLED); continue; }
            reply = signature; count = sizeof(signature); break;
        case LIBSSHHS_EXEC:
            if (trace_printf(trace, "EXEC\n") < 0) goto cleanup;
            count = exec_reply(getenv("HS_BULK") != NULL, exec_output, sizeof(exec_output));
            if (!count) goto cleanup;
            reply = exec_output;
            break;
        case LIBSSHHS_STDOUT: case LIBSSHHS_STDERR: {
            /* When stdio carries SSH, stdout/stderr results belong to the embedding app. */
            const char *file = kind == LIBSSHHS_STDOUT ? "remote.stdout" : "remote.stderr";
            FILE *out = fopen(file,"ab");
            if (!out) { status = LIBSSHHS_CLOSED; break; }
            int written = fwrite(ev.data, 1, ev.length, out) == ev.length;
            if (fclose(out) != 0 || !written) status = LIBSSHHS_CLOSED;
            break;
        }
        default: goto cleanup;
        }
        if (status == 0) status = ROLE(reply)(ctx, reply, count);
    }
cleanup:
    if (trace && fclose(trace) != 0) result = driver_failure;
    ROLE(free)(ctx); EVP_PKEY_free(key);
    if (sock != INVALID_SOCKET) close_socket(sock);
#ifdef _WIN32
    WSACleanup();
#endif
    return result;
}

