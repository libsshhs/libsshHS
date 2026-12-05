#define LIBSSHHS_BUILD_SERVER
#include "libsshHS.h"
#include <memory>
#include <new>

// C++20 comparison implementation for the M0 lifetime and linking probe.
struct libsshHS_server {};

const char *libsshHS_server_version() noexcept {
    return LIBSSHHS_VERSION;
}

uint32_t libsshHS_server_abi_version() noexcept {
    return LIBSSHHS_ABI_VERSION;
}

libsshHS_server *libsshHS_server_new() noexcept {
    try {
        return std::make_unique<libsshHS_server>().release();
    } catch (const std::bad_alloc &) {
        return nullptr;
    }
}

void libsshHS_server_free(libsshHS_server *context) noexcept {
    const std::unique_ptr<libsshHS_server> owned(context);
}
