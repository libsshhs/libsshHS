/* Compile and link against the extracted Windows client SDK as both C and C++. */
#include "windows_auth.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int32_t cancel_prompt(void *ui, int32_t kind, const libsshHS_event *event,
                             uint8_t *answer, size_t capacity, size_t *length) {
    (void)ui;
    (void)event;
    assert(kind == LIBSSHHS_PASSWORD && capacity == 4096 && *length == 0);
    memset(answer, 'x', capacity);
    return LIBSSHHS_CANCELLED;
}

int main(void) {
    uint32_t method;
    libsshHS_config cfg;
    libsshHS_event event;
    memset(&cfg, 0, sizeof(cfg));
    cfg.size = sizeof(cfg);
    cfg.user = "example";
    cfg.command = "id -un";
    /* Public Ed25519 base point, used only for validating the local ABI. */
    memset(cfg.host_key, 0x66, sizeof(cfg.host_key));
    cfg.host_key[0] = 0x58;
    cfg.host_known = 1;
    assert(libsshHS_client_abi_version() == 1);
    assert(LIBSSHHS_PASSWORD == 52 && LIBSSHHS_NEW_PASSWORD == 53);
    assert(LIBSSHHS_KBDINT_NAME == 54 && LIBSSHHS_KBDINT_INSTRUCTION == 55);
    assert(LIBSSHHS_KBDINT_PROMPT == 56 && LIBSSHHS_FORWARD_BIND_ENDPOINT == 51);
    assert(LIBSSHHS_PUBLIC_KEY_SIGN == 57 && LIBSSHHS_SOCKS_READ == 58);
    assert(LIBSSHHS_SOCKS_WRITE == 59 && LIBSSHHS_SOCKS_AUTHORIZE == 60);
    {
        libsshHS_client *ctx = libsshHS_client_new();
        assert(ctx != NULL);
        assert(libsshHS_client_set_rsa_host_key(ctx, NULL, 0) == LIBSSHHS_INVALID);
        assert(libsshHS_client_set_rsa_key_file(ctx, NULL, 0, NULL, 0, 0) == LIBSSHHS_INVALID);
        assert(libsshHS_client_set_public_key_blob(ctx, NULL, 0, 1) == LIBSSHHS_INVALID);
        assert(libsshHS_client_set_socks5(ctx) == 0);
        assert(libsshHS_client_set_socks5(ctx) == LIBSSHHS_INVALID);
        libsshHS_client_free(ctx);
    }
    for (method = LIBSSHHS_AUTH_PASSWORD; method <= LIBSSHHS_AUTH_KEYBOARD_INTERACTIVE; ++method) {
        libsshHS_client *ctx = libsshHS_client_new();
        assert(ctx != NULL);
        assert(libsshHS_client_set_auth_method(ctx, method) == 0);
        assert(libsshHS_client_start(ctx, &cfg) == 0);
        assert(libsshHS_client_next(ctx, &event) == LIBSSHHS_WRITE);
        assert(libsshHS_client_set_auth_method(ctx, LIBSSHHS_AUTH_PUBLICKEY) == LIBSSHHS_INVALID);
        /* Exercise cancellation with a synthetic UI event, without network I/O. */
        memset(&event, 0, sizeof(event));
        assert(hotstone_auth_reply(ctx, LIBSSHHS_PASSWORD, &event, cancel_prompt, NULL) == LIBSSHHS_CANCELLED);
        assert(libsshHS_client_next(ctx, &event) == LIBSSHHS_CANCELLED);
        libsshHS_client_free(ctx);
    }
    puts("PASS MSVC client ABI 1, method selection and cancellation");
    return 0;
}
