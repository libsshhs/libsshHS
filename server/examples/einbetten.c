#include <stdio.h>
#include <string.h>
#include "libsshHS.h"

int main(void) {
    const char *version = libsshHS_server_version();
    if (libsshHS_server_abi_version() != LIBSSHHS_ABI_VERSION ||
        version == NULL || strcmp(version, LIBSSHHS_VERSION) != 0) {
        return 1;
    }
    libsshHS_server *context = libsshHS_server_new();
    if (context == NULL) {
        return 2;
    }
    libsshHS_server_free(context);
    libsshHS_server_free(NULL);
    puts("P35 server C: OK");
    return 0;
}
