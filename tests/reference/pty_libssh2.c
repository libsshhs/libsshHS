/* Reference client for m4_empty_pty.py. The parent supplies a connected socket and test keys. */
#include <libssh2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 4 || libssh2_init(0) != 0)
        return 1;
    LIBSSH2_SESSION *session = libssh2_session_init();
    LIBSSH2_CHANNEL *channel = NULL;
    int result = 1;
    if (!session) {
        libssh2_exit();
        return 1;
    }
    libssh2_session_set_timeout(session, 8000);
    if (libssh2_session_handshake(session, atoi(argv[1])) != 0)
        goto done;
    size_t size;
    int type;
    const char *actual = libssh2_session_hostkey(session, &size, &type);
    unsigned char pin[64];
    FILE *file = fopen(argv[2], "rb");
    if (!file)
        goto done;
    size_t count = fread(pin, 1, sizeof(pin), file);
    fclose(file);
    if (!actual || type != LIBSSH2_HOSTKEY_TYPE_ED25519 || count != size || memcmp(pin, actual, size) != 0)
        goto done;
    if (libssh2_userauth_publickey_fromfile(session, "hotstone", NULL, argv[3], NULL) != 0)
        goto done;
    channel = libssh2_channel_open_session(session);
    if (!channel || libssh2_channel_request_pty(channel, "vt100") != 0 || libssh2_channel_exec(channel, "pty-check") != 0)
        goto done;
    char buffer[8192];
    ssize_t n;
    while ((n = libssh2_channel_read(channel, buffer, sizeof(buffer))) > 0) {
        if (fwrite(buffer, 1, (size_t)n, stdout) != (size_t)n)
            goto done;
    }
    if (n == 0 && libssh2_channel_close(channel) == 0)
        result = libssh2_channel_get_exit_status(channel);
done:
    if (result != 0) {
        char *error = NULL;
        int rc = libssh2_session_last_error(session, &error, NULL, 0);
        fprintf(stderr, "libssh2 %s: %d %s\n", libssh2_version(0), rc, error ? error : "");
    }
    if (channel)
        libssh2_channel_free(channel);
    libssh2_session_free(session);
    libssh2_exit();
    return result;
}
