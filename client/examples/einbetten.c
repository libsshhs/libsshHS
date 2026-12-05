#include <stdio.h>
#include <string.h>
#include "libsshHS.h"

int main(void) {
    const char *version = libsshHS_client_version();
    if (libsshHS_client_abi_version() != LIBSSHHS_ABI_VERSION ||
        version == NULL || strcmp(version, LIBSSHHS_VERSION) != 0) {
        return 1;
    }
    libsshHS_client *context = libsshHS_client_new();
    if (context == NULL) {
        return 2;
    }
    libsshHS_client_free(context);
    libsshHS_client_free(NULL);
    puts("P35 client C: OK");
    return 0;
}
