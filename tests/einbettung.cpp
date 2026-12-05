#include "libsshHS.h"
#include <cstdio>
#include <memory>

int main() {
    if (libsshHS_client_abi_version() != LIBSSHHS_ABI_VERSION ||
        libsshHS_server_abi_version() != LIBSSHHS_ABI_VERSION) {
        return 1;
    }
    using Client = std::unique_ptr<libsshHS_client, decltype(&libsshHS_client_free)>;
    using Server = std::unique_ptr<libsshHS_server, decltype(&libsshHS_server_free)>;
    Client first(libsshHS_client_new(), libsshHS_client_free);
    auto *other = libsshHS_client_new();
    if (first && first.get() == other) {
        return 2;
    }
    Client second(other, libsshHS_client_free);
    Server server(libsshHS_server_new(), libsshHS_server_free);
    if (!first || !second || !server) {
        return 2;
    }
    first.reset();
    server.reset();
    second.reset();
    std::puts("P35 client + server C++20: OK");
    return 0;
}
