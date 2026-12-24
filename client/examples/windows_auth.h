/* Example for the Windows client. Include this file in the application which
 * already drives libsshHS_client_next, READ, WRITE and host trust. */
#ifndef HOTSTONE_WINDOWS_AUTH_EXAMPLE_H
#define HOTSTONE_WINDOWS_AUTH_EXAMPLE_H

#include <windows.h>
#include "libsshHS.h"

/* The application supplies this UI callback. Return 0, LIBSSHHS_CANCELLED or
 * LIBSSHHS_TIMEOUT. Always show the verified connection identity and keep
 * remote text separate from local labels. Never treat server text as markup.
 *
 * For NAME and INSTRUCTION display event->data using event->length bytes.
 * Both events identify the number of prompts in event->value.
 * For other events collect UTF-8 bytes directly in answer, set *length to the
 * byte count, and clear the application's own input controls after use.
 * Hide input unless kind == LIBSSHHS_KBDINT_PROMPT && event->value == 1.
 * NEW_PASSWORD changes the remote account. Ask for explicit confirmation.
 * Do not retain any pointer from this call. */
typedef int32_t (*hotstone_prompt)(void *ui, int32_t kind, const libsshHS_event *event,
                                   uint8_t *answer, size_t capacity, size_t *length);

/* Call for the five authentication events in the next loop. A negative
 * result ends the loop. The caller still owns the context and socket. */
static inline int32_t hotstone_auth_reply(libsshHS_client *client, int32_t kind,
                                          const libsshHS_event *event,
                                          hotstone_prompt prompt, void *ui) {
    uint8_t answer[4096] = {0};
    size_t length = 0;
    size_t capacity;
    int32_t status;
    switch (kind) {
    case LIBSSHHS_KBDINT_NAME:
    case LIBSSHHS_KBDINT_INSTRUCTION:
        capacity = 0;
        break;
    case LIBSSHHS_KBDINT_PROMPT:
        capacity = 2048;
        break;
    case LIBSSHHS_PASSWORD:
    case LIBSSHHS_NEW_PASSWORD:
        capacity = sizeof(answer);
        break;
    default:
        return LIBSSHHS_INVALID;
    }
    if (!prompt || !event || !client) return LIBSSHHS_INVALID;
    status = prompt(ui, kind, event, capacity ? answer : NULL, capacity, &length);
    if (status == 0 && length <= capacity) {
        status = libsshHS_client_reply(client, length ? answer : NULL, length);
    } else {
        status = status == LIBSSHHS_TIMEOUT ? LIBSSHHS_TIMEOUT : LIBSSHHS_CANCELLED;
    }
    SecureZeroMemory(answer, sizeof(answer));
    if (status != 0) {
        libsshHS_client_stop(client, status == LIBSSHHS_TIMEOUT ? LIBSSHHS_TIMEOUT : LIBSSHHS_CANCELLED);
    }
    return status;
}
#endif
