/* External ABI consumer. Two channels on one authenticated transport, repeated
 * on a second connection. Only the installed public header and libraries link. */
#include <libsshHS.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern bool compatible_versions(void);
enum { CAPACITY = 131072, CHANNELS = 2 };
typedef struct { uint8_t bytes[CAPACITY]; size_t count; } queue;
typedef struct {
    libsshHS_client *client;
    libsshHS_server *server;
    libsshHS_client_key *user_key;
    libsshHS_server_key *host_key;
    queue to_client, to_server;
    unsigned seen[CHANNELS], sent[CHANNELS], finished_client, finished_server;
    bool done;
} connection;

static void require(bool ok, const char *why) {
    if (!ok) {
        fprintf(stderr, "SDK consumer failed: %s\n", why);
        exit(1);
    }
}

static size_t read_key(const char *path, uint8_t *buffer, size_t size) {
    FILE *f = fopen(path, "rb");
    require(f != NULL, "open fixture key");
    size_t n = fread(buffer, 1, size, f);
    require(n > 0 && n < size && !ferror(f), "read fixture key");
    require(fclose(f) == 0, "close fixture key");
    return n;
}

static const char *const arguments[] = {"first application request", "another shell command"};

static bool step(connection *c, bool server) {
    libsshHS_event e = {0};
    int32_t event = server ? libsshHS_server_next(c->server, &e) : libsshHS_client_next(c->client, &e);
    queue *in = server ? &c->to_server : &c->to_client;
    queue *out = server ? &c->to_client : &c->to_server;
    uint8_t buffer[256] = {0};
    const uint8_t *reply = buffer;
    size_t n = 0;
    if (event == LIBSSHHS_DONE) {
        if (!server) c->done = true;
        return false;
    }
    if (event < 0) fprintf(stderr, "%s next returned %d\n", server ? "server" : "client", (int)event);
    require(event > 0, "unexpected terminal status");
    switch (event) {
    case LIBSSHHS_READ:
        if (!in->count) return false;
        n = in->count < e.length ? in->count : e.length;
        if (n > sizeof buffer) n = sizeof buffer;  /* Exercise fragmented input. */
        memcpy(buffer, in->bytes, n);
        memmove(in->bytes, in->bytes + n, in->count - n);
        in->count -= n;
        break;
    case LIBSSHHS_WRITE:
        require(e.length <= sizeof out->bytes - out->count, "bounded transport queue");
        memcpy(out->bytes + out->count, e.data, e.length);
        out->count += e.length;
        break;
    case LIBSSHHS_SIGN:
        require((server ? libsshHS_server_key_sign(c->host_key, e.data, e.length, buffer)
                        : libsshHS_client_key_sign(c->user_key, e.data, e.length, buffer)) == 0, "sign");
        n = LIBSSHHS_ED25519_SIGNATURE_BYTES;
        break;
    case LIBSSHHS_TRUST:
    case LIBSSHHS_CHANNEL_STARTED:
    case LIBSSHHS_CHANNEL_EXIT_STATUS:
    case LIBSSHHS_CHANNEL_EOF:
        break;
    case LIBSSHHS_POLL_INPUT:
    case LIBSSHHS_CHANNEL_WAIT:
    case LIBSSHHS_SESSION_WAIT:
        if (in->count) {
            buffer[0] = 1;
            n = 1;
        } else if (event == LIBSSHHS_SESSION_WAIT || (event == LIBSSHHS_CHANNEL_WAIT && e.value)) {
            return false;
        }
        break;
    case LIBSSHHS_CHANNEL_SERVICE:
        require(server && e.value < CHANNELS && e.length == 1 + strlen(arguments[e.value]) &&
                e.data[0] == LIBSSHHS_SESSION_EXEC &&
                memcmp(e.data + 1, arguments[e.value], e.length - 1) == 0, "application selects service");
        buffer[0] = 1;
        n = 1;
        break;
    case LIBSSHHS_CHANNEL_OUTPUT:
        require(server && e.value < CHANNELS, "server channel");
        if (!c->sent[e.value]++) {
            n = 1 + strlen(arguments[e.value]);
            buffer[0] = 1;
            memcpy(buffer + 1, arguments[e.value], n - 1);
        } else {
            n = 5; /* zero tag, zero exit status */
        }
        break;
    case LIBSSHHS_CHANNEL_STDOUT:
        require(!server && e.value < CHANNELS && e.length == strlen(arguments[e.value]) &&
                memcmp(e.data, arguments[e.value], e.length) == 0, "client data");
        ++c->seen[e.value];
        buffer[3] = (uint8_t)e.length;
        n = 4;
        break;
    case LIBSSHHS_CHANNEL_FINISHED:
        if (server) ++c->finished_server;
        else {
            require(e.length == 4 && memcmp(e.data, "\0\0\0\0", 4) == 0, "client exit status");
            ++c->finished_client;
        }
        break;
    default:
        fprintf(stderr, "Unhandled SDK event %d\n", (int)event);
        exit(1);
    }
    require((server ? libsshHS_server_reply(c->server, reply, n) : libsshHS_client_reply(c->client, reply, n)) == 0,
            "reply");
    return true;
}

static void conversation(libsshHS_config *cfg, libsshHS_server_key *host, libsshHS_client_key *user) {
    connection *c = (connection *)calloc(1, sizeof *c);
    require(c != NULL, "allocate transport");
    c->client = libsshHS_client_new();
    c->server = libsshHS_server_new();
    c->host_key = host;
    c->user_key = user;
    require(c->client && c->server, "create independent contexts");
    for (unsigned i = 0; i < CHANNELS; ++i) {
        libsshHS_session_request r = {0};
        r.size = sizeof r;
        r.service = LIBSSHHS_SESSION_EXEC;
        r.argument = arguments[i];
        require(libsshHS_client_add_session(c->client, &r, 65536) == 0, "register exec");
    }
    require(libsshHS_server_set_session_handler(c->server, 65536) == 0, "register server");
    require(libsshHS_server_start(c->server, cfg) == 0 && libsshHS_client_start(c->client, cfg) == 0, "start");
    for (unsigned i = 0; i < 20000 && (!c->done || c->finished_server != CHANNELS); ++i) {
        bool advanced = !c->done && step(c, false);
        if (c->finished_server < CHANNELS) advanced = step(c, true) || advanced;
        require(advanced || (c->done && c->finished_server == CHANNELS), "both transports unexpectedly blocked");
    }
    require(c->done && c->seen[0] == 1 && c->seen[1] == 1 &&
            c->finished_client == CHANNELS && c->finished_server == CHANNELS, "completed both channels");
    libsshHS_client_free(c->client);
    libsshHS_server_free(c->server);
    free(c);
}

int main(int argc, char **argv) {
    uint8_t key[16385];
    libsshHS_config cfg = {0};
    libsshHS_client_key *user = NULL;
    libsshHS_server_key *host = NULL;
    require(argc == 3 && compatible_versions(), "C/C++ versions and fixture arguments");
    cfg.size = sizeof cfg;
    cfg.user = "example-account";
    cfg.host_known = 1;
    size_t n = read_key(argv[1], key, sizeof key);
    require(libsshHS_server_key_import(key, n, NULL, 0, 0, &host, cfg.host_key) == 0, "host key");
    n = read_key(argv[2], key, sizeof key);
    require(libsshHS_client_key_import(key, n, NULL, 0, 0, &user, cfg.user_key) == 0, "client key");
    conversation(&cfg, host, user);
    conversation(&cfg, host, user);
    libsshHS_server_key_free(host);
    libsshHS_client_key_free(user);
    puts("Native C/C++ SDK: ABI 1, host pin, public-key authentication, two connections with two channels each passed");
    return 0;
}
