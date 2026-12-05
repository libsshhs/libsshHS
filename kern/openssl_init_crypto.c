/* rust-openssl initializes TLS even for its libcrypto-only APIs. Redirect
 * that single reference at the Linux cdylib link boundary. OPENSSL_init_crypto
 * retains the upstream process-exit policy without registering TLS state. */
#include <openssl/crypto.h>

__attribute__((visibility("hidden")))
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) -- GNU ld --wrap requires this symbol name.
int __wrap_OPENSSL_init_ssl(uint64_t options, const OPENSSL_INIT_SETTINGS *settings)
{
    return OPENSSL_init_crypto(options & OPENSSL_INIT_NO_ATEXIT, settings);
}
