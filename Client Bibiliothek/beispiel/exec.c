/* Minimal HotStone client: run one command on a server and print its output.
 *
 *   exec HOST PORT USER KEY-FILE HOST-KEY.pub COMMAND
 *
 * KEY-FILE is an unencrypted OpenSSH Ed25519 private key. HOST-KEY.pub holds the
 * server's "ssh-ed25519 AAAA..." line, obtained over a trusted path. The host owns
 * the socket and the private key. The library only asks for bytes and signatures.
 * Exit status: that of the command, or 255 if the session failed. */
#if defined(_WIN32) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "libsshHS.h"
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <fcntl.h>
#include <io.h>
typedef SOCKET socket_type;
#else
#include <netdb.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int socket_type;
#define INVALID_SOCKET (-1)
#define closesocket close
#endif

enum { io_buffer_bytes = 16 * 1024, key_file_limit = 16 * 1024 };
enum { arg_host = 1, arg_port, arg_user, arg_key_file, arg_host_key, arg_command, arg_count };

static size_t load(const char *path, uint8_t *data, size_t capacity) {
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    size_t length = fread(data, 1, capacity, file);
    if (ferror(file)) length = 0;
    if (fclose(file) != 0) return 0;
    return length;
}

/* The 32 key bytes are the end of the 51-byte blob of an ssh-ed25519 line. */
static int host_key(const char *path, uint8_t key[LIBSSHHS_ED25519_KEY_BYTES]) {
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const char algorithm[] = "ssh-ed25519 ";
    static const char prefix[] = "\0\0\0\013ssh-ed25519\0\0\0\040";
    uint8_t blob[sizeof(prefix) - 1 + LIBSSHHS_ED25519_KEY_BYTES];
    /* A 51-byte Ed25519 blob has exactly 68 base64 characters and no padding. */
    enum { base64_digit_bits = 6, token_end = sizeof(algorithm) - 1 + sizeof(blob) / 3 * 4 };
    uint8_t line[token_end + 1];
    size_t length = load(path, line, sizeof(line));
    if (length < token_end || memcmp(line, algorithm, sizeof(algorithm) - 1) != 0) return 0;
    if (length > token_end && (line[token_end] == 0 || !strchr(" \t\r\n", line[token_end]))) return 0;
    for (size_t out = 0, pos = sizeof(algorithm) - 1; out < sizeof(blob); out += 3) {
        uint32_t block = 0;
        for (size_t n = 0; n < 4; ++n) {
            const char *digit = strchr(digits, line[pos++]);
            if (!digit || *digit == '\0') return 0;
            block = (block << base64_digit_bits) | (uint32_t)(digit - digits);
        }
        blob[out] = (uint8_t)(block >> (2 * CHAR_BIT));
        blob[out + 1] = (uint8_t)(block >> CHAR_BIT);
        blob[out + 2] = (uint8_t)block;
    }
    if (memcmp(blob, prefix, sizeof(prefix) - 1) != 0) return 0;
    for (size_t i = 0; i < LIBSSHHS_ED25519_KEY_BYTES; ++i) key[i] = blob[sizeof(prefix) - 1 + i];
    return 1;
}

static socket_type dial(const char *host, const char *port) {
    struct addrinfo hints = {0}, *list = NULL;
    socket_type sock = INVALID_SOCKET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &list) != 0) return INVALID_SOCKET;
    for (struct addrinfo *a = list; a && sock == INVALID_SOCKET; a = a->ai_next) {
        sock = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (sock != INVALID_SOCKET && connect(sock, a->ai_addr, (int)a->ai_addrlen) != 0) {
            closesocket(sock);
            sock = INVALID_SOCKET;
        }
    }
    freeaddrinfo(list);
    return sock;
}

/* Error paths already return failure if stderr itself cannot be written. */
static void report_status(const char *action, int32_t status) {
#ifdef _WIN32
    (void)fprintf_s(stderr, "%s (%" PRId32 ").\n", action, status);
#else
    (void)dprintf(STDERR_FILENO, "%s (%" PRId32 ").\n", action, status);
#endif
}

/* Serve the library's events until DONE or an error. */
static int drive(libsshHS_client *ctx, const libsshHS_client_key *key, socket_type sock) {
    static uint8_t buffer[io_buffer_bytes];
    uint8_t signature[LIBSSHHS_ED25519_SIGNATURE_BYTES];
    for (;;) {
        libsshHS_event event;
        int32_t kind = libsshHS_client_next(ctx, &event);
        const uint8_t *reply = NULL;
        size_t length = 0;
        if (kind == LIBSSHHS_DONE) return event.value <= UINT8_MAX ? (int)event.value : UINT8_MAX;
        if (kind < 0) {
            report_status("Session ended", kind);
            return UINT8_MAX;
        }
        switch (kind) {
        case LIBSSHHS_READ: {
            size_t want = event.length < sizeof(buffer) ? event.length : sizeof(buffer);
            int got = (int)recv(sock, (char *)buffer, (int)want, 0);
            if (got <= 0) {
                libsshHS_client_stop(ctx, LIBSSHHS_CLOSED);
                continue;
            }
            reply = buffer;
            length = (size_t)got;
            break;
        }
        case LIBSSHHS_WRITE: {
            size_t done = 0;
            while (done < event.length) {
                int sent = (int)send(sock, (const char *)event.data + done, (int)(event.length - done), 0);
                if (sent <= 0) break;
                done += (size_t)sent;
            }
            if (done != event.length) {
                libsshHS_client_stop(ctx, LIBSSHHS_CLOSED);
                continue;
            }
            break;
        }
        case LIBSSHHS_TRUST:
            break; /* The server proved possession of the pinned key. The reply approves it. */
        case LIBSSHHS_SIGN:
            if (libsshHS_client_key_sign(key, event.data, event.length, signature) != 0) {
                libsshHS_client_stop(ctx, LIBSSHHS_CANCELLED);
                continue;
            }
            reply = signature;
            length = sizeof(signature);
            break;
        case LIBSSHHS_STDOUT:
        case LIBSSHHS_STDERR: {
            FILE *out = kind == LIBSSHHS_STDOUT ? stdout : stderr;
            if (fwrite(event.data, 1, event.length, out) != event.length || fflush(out) != 0) {
                libsshHS_client_stop(ctx, LIBSSHHS_CANCELLED);
                continue;
            }
            break;
        }
        default:
            libsshHS_client_stop(ctx, LIBSSHHS_CANCELLED);
            continue;
        }
        int32_t status = libsshHS_client_reply(ctx, reply, length);
        if (status != 0) {
            report_status("Reply rejected", status);
            return UINT8_MAX;
        }
    }
}

static int import_user_key(const char *path, libsshHS_client_key **key, uint8_t public_key[LIBSSHHS_ED25519_KEY_BYTES]) {
    uint8_t file[key_file_limit];
    size_t length = load(path, file, sizeof(file));
    int rc = libsshHS_client_key_import(file, length, NULL, 0, 0, key, public_key);
    for (volatile uint8_t *p = file; p < file + sizeof(file); p++) *p = 0;
    return rc;
}

int main(int argc, char **argv) {
    libsshHS_config config = {0};
    libsshHS_policy policy = {0}; /* Zero offers the hybrid KEX methods and demands strict KEX. */
    libsshHS_client_key *key = NULL;
    int result = UINT8_MAX;
    if (argc != arg_count) {
        (void)fputs("usage: ", stderr);
        (void)fputs(argv[0], stderr);
        (void)fputs(" HOST PORT USER KEY-FILE HOST-KEY.pub COMMAND\n", stderr);
        return UINT8_MAX;
    }
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return UINT8_MAX;
    if (_setmode(_fileno(stdout), _O_BINARY) < 0 || _setmode(_fileno(stderr), _O_BINARY) < 0) {
        WSACleanup();
        return UINT8_MAX;
    }
#else
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return UINT8_MAX;
#endif
    config.size = sizeof(config);
    config.user = argv[arg_user];
    config.command = argv[arg_command];
    config.host_known = 1;
    policy.size = sizeof(policy);

    if (!host_key(argv[arg_host_key], config.host_key)) {
        (void)fputs("Unable to read the host key.\n", stderr);
    } else if (import_user_key(argv[arg_key_file], &key, config.user_key) != 0) {
        (void)fputs("Unable to import the private key.\n", stderr);
    } else {
        socket_type sock = dial(argv[arg_host], argv[arg_port]);
        libsshHS_client *ctx = sock == INVALID_SOCKET ? NULL : libsshHS_client_new();
        if (!ctx)
            (void)fputs("Unable to connect.\n", stderr);
        else if (libsshHS_client_configure(ctx, &policy) != 0 || libsshHS_client_start(ctx, &config) != 0)
            (void)fputs("Unable to start the session.\n", stderr);
        else
            result = drive(ctx, key, sock);
        libsshHS_client_free(ctx);
        if (sock != INVALID_SOCKET) closesocket(sock);
    }
    libsshHS_client_key_free(key);
#ifdef _WIN32
    WSACleanup();
#endif
    return result;
}
