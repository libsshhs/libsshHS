#define LIBSSHHS_BUILD_CLIENT
#include "libsshHS.h"
#include <memory>
#include <new>

// C++20 comparison implementation for the M0 lifetime and linking probe.
struct libsshHS_client {};

const char *libsshHS_client_version() noexcept {
    return LIBSSHHS_VERSION;
}

uint32_t libsshHS_client_abi_version() noexcept {
    return LIBSSHHS_ABI_VERSION;
}

libsshHS_client *libsshHS_client_new() noexcept {
    try {
        return std::make_unique<libsshHS_client>().release();
    } catch (const std::bad_alloc &) {
        return nullptr;
    }
}

void libsshHS_client_free(libsshHS_client *context) noexcept {
    const std::unique_ptr<libsshHS_client> owned(context);
}
