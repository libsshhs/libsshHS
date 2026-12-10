#include <cstring>
#include <libsshHS.h>

extern "C" bool compatible_versions() {
    return libsshHS_client_abi_version() == LIBSSHHS_ABI_VERSION &&
           libsshHS_server_abi_version() == LIBSSHHS_ABI_VERSION &&
           std::strcmp(libsshHS_client_version(), LIBSSHHS_VERSION) == 0 &&
           std::strcmp(libsshHS_server_version(), LIBSSHHS_VERSION) == 0;
}
