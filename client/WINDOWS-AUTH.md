# Windows client authentication and forwarding

Local Windows x64 development build **auth.2** for libsshHS 0.12.0-beta.3, ABI 1.
The DLL keeps the 31 auth.1 exports and adds four entry points for RSA,
ECDSA-SK and dynamic forwarding. Existing Ed25519, Ed25519-SK, password and
keyboard-interactive applications keep their current settings. The HotStone
server still requires an authorized Ed25519 or Ed25519-SK key. The new
client features require a peer which supports the selected operation.

## 1. Link the client on the Windows development PC

In the application's Visual Studio project add the SDK `include` directory
to the C/C++ include path. Link `lib/sshhs_client.lib` and deploy all three
DLLs from `bin` together in the application's private directory. This build
requires the x64 Microsoft Visual C++ runtime (`VCRUNTIME140.dll`). Use
`include/libsshHS.h` and the sample callback adapter `examples/windows_auth.h`.
Older builds can report the same base version and ABI. When loading dynamically,
check for `libsshHS_client_set_auth_method` before offering either new method.
If the symbol is missing, disable those choices and report the missing extension.

## 2. Select a password or keyboard-interactive method in the Windows application's connection settings

Keep the method bound to the intended account, host and port. The application
supplies a verified host key for that endpoint or starts with a trusted host CA.
The password belongs to the remote account. A key file passphrase and a FIDO2
PIN stay local and must never be supplied to a server challenge.

```c
#include <string.h>
#include "windows_auth.h"

/* ctx is a fresh client. Prepare cfg with size, user, command (or session
 * requests) and the correct pinned host key and host_known = 1. */
memset(cfg.user_key, 0, sizeof(cfg.user_key));
int32_t rc = libsshHS_client_set_auth_method(ctx, LIBSSHHS_AUTH_PASSWORD);
if (rc == 0) rc = libsshHS_client_start(ctx, &cfg);
/* On any negative result, free the context and report the error. */
```

For an interactive challenge choose `LIBSSHHS_AUTH_KEYBOARD_INTERACTIVE` in the
same call. For a trusted host certificate follow the existing
`libsshHS_client_start_host_certificate` contract with `host_known = 0`.
For public-key authentication keep the existing setup and leave the selector
at its default. Mixing a security key or nonzero user key with either new method
is rejected.

## 3. Handle the password and keyboard-interactive events in the Windows application's SSH loop

Keep the existing transport, trust and channel handlers. Use one driver per
client. Implement `my_prompt` with the signature in `examples/windows_auth.h`.
In the switch which handles the return value of `libsshHS_client_next` add
these cases. The application provides `ui` and handles any negative `rc` by
closing the transport and freeing the context.

```c
case LIBSSHHS_PASSWORD:
case LIBSSHHS_NEW_PASSWORD:
case LIBSSHHS_KBDINT_NAME:
case LIBSSHHS_KBDINT_INSTRUCTION:
case LIBSSHHS_KBDINT_PROMPT:
    rc = hotstone_auth_reply(ctx, kind, &event, my_prompt, ui);
    break;
```

The DLL obtains the offered methods after encrypted key exchange and host
verification. It only prompts for the selected method. Display server text as
untrusted plain text beside locally controlled identity labels. Render the
authentication banner separately. Preserve the account and host labels while
waiting. Never reuse a previous answer automatically.

| Event | Show in the Windows login dialog | Reply |
|---|---|---|
| `PASSWORD` | Local password label, hidden input | 1–4096 UTF-8 bytes |
| `NEW_PASSWORD` | Server message, explicit change confirmation and hidden new password | 1–4096 bytes or cancel |
| `KBDINT_NAME` | Round title, even when the prompt count is zero | Empty acknowledgement |
| `KBDINT_INSTRUCTION` | Instructions with line breaks | Empty acknowledgement |
| `KBDINT_PROMPT` | Next prompt, hidden when `event.value == 0`. Echo is allowed only for `1` | 0–2048 UTF-8 bytes |

Title and instruction events carry the number of prompts in `event.value`.
Process each prompt in order, then wait for the next round or result. A round
can be informational. The DLL sends the required empty response after both
acknowledgements. There are limits of 16 rounds, 16 prompts per round, 64
prompts overall and three password change requests. Treat an empty interactive
answer as data. Use `libsshHS_client_stop` to cancel or enforce an overall
deadline through input waits, network I/O and prompts. Never log replies.
Clear application-owned memory and UI fields immediately. The adapter wipes
its answer buffer after the call. The DLL wipes its own temporary reply and
packet buffers when they are released. For a requested password change the
original password stays available until the password exchange ends.

## 4. Check the result in the application

Successful authentication proceeds to the configured session, command, SFTP
or forwarding operation. `LIBSSHHS_DONE` ends the operation. For an exec
request inspect its exit status in `event.value`. `LIBSSHHS_AUTH` covers
a refusal, an unavailable method, partial success or an exceeded round limit.
The library never retries with a different method. Multiple questions inside
one keyboard-interactive exchange are supported. Chaining separate SSH
methods, such as public key followed by keyboard-interactive, is outside
this build. A malformed message ends the exchange with `LIBSSHHS_PROTOCOL`.
An invalid local reply returns `LIBSSHHS_INVALID` without consuming the event.

Protocol references are [RFC 4252 sections 5 and 8](https://www.rfc-editor.org/rfc/rfc4252.html#section-8)
and [RFC 4256 section 3](https://www.rfc-editor.org/rfc/rfc4256.html#section-3).

## 5. Use RSA or ECDSA-SK from a Windows application

1. In the Windows application, choose the intended server, account and port.
   Pin the verified host key independently of the user's login key. Keep
   `libsshHS_config` and its `user_key` buffer zero-initialized until configured.
   For an RSA host set `host_known = 0`, keep `host_key` zero and call
   `libsshHS_client_set_rsa_host_key(ctx, blob, length)`. Pass the binary SSH
   blob decoded from column two of the trusted host public key. The callback
   `LIBSSHHS_TRUST` now carries that complete matching blob. Verify its length
   before reading it. RSA host pins are checked again on rekey. They cannot
   be combined with a host certificate or agent forwarding in this build.
   An Ed25519 host or host certificate can also authenticate RSA or SK users.
2. Keep the application in public-key mode. For an RSA login file call
   `libsshHS_client_set_rsa_key_file(ctx, file, file_size, pass, pass_size, 0)`
   before start. Supply one armored OpenSSH RSA key, unencrypted or encrypted
   with bcrypt and AES-256-CTR. File and passphrase are each limited to
   16384 bytes. The last argument limits bcrypt rounds (0 selects 64, maximum
   256). Clear both caller buffers immediately. The client signs after the host
   check and a matching public-key probe. A private key in PEM or PPK format
   needs an external signer which can read that format.
3. For an external signer, use `libsshHS_client_set_public_key_blob` instead.
   Supply the decoded public login blob. Use `require_uv=0` for RSA or
   `require_uv=1` for ECDSA-SK with presence and user verification. For
   ECDSA-SK, 0 still requires presence. The supported key type is
   `sk-ecdsa-sha2-nistp256@openssh.com` with an `ssh:` application. The signer
   owns the key handle and device interaction. A PIN stays with the local
   provider. Stop on any setter failure. Do not mix identities.
4. In the Windows event loop, forward `LIBSSHHS_PUBLIC_KEY_SIGN` to the
   selected signer. The event data is the exact SSH signing input. The table
   gives the OpenSSH agent flags. Reply with the entire SSH signature blob
   returned inside the agent response. For SK this includes the two SSH
   integers r and s, presence and verification flags and the signed counter.
   Use `stop(LIBSSHHS_SIGNER_REFUSED)` if the agent declines. The DLL checks
   each signature against the selected key, algorithm and message before
   sending it. The example `examples/hotstone-sk-client.py` shows integration
   with the local OpenSSH agent for an exec session. Python and the agent are
   only needed for that example or when selected by the application.

| Event value | Algorithm | SSH agent flags |
|---|---|---|
| 512 | RSA with SHA-512 | 4 |
| 256 | RSA with SHA-256 | 2 |
| 1 | ECDSA-SK P-256 | 0 |

RSA keys must be 2048 to 8192 bits. The wire key type `ssh-rsa` identifies
the key encoding. SHA-1 signatures are never offered or accepted. An unsigned
RSA login probe tries SHA-512 first. A refusal which still permits public-key
authentication allows a SHA-256 probe. There is only one signed request.

## 6. Handle a dynamic SOCKS5 listener on Windows

1. On the Windows PC, the application creates a private loopback TCP listener
   and enforces local access control and deadlines. Only use this mode for
   trusted local applications. SOCKS5 negotiates the no-authentication method.
   Call `libsshHS_client_set_socks5(ctx)` before start, with the login method
   and verified host configured. Supply a nonempty command placeholder
   such as `"forward"` for ABI 1. This route opens no remote command.
2. After SSH authentication, acknowledge `FORWARD_BOUND` with value 5 and
   empty data. Follow `FORWARD_WAIT` phase 1 in the header to report an
   accepted peer using its actual loopback address and port. Use byte 1
   when SSH is readable. One connection is active per SSH context. Accept
   successive local peers or allocate separate contexts for concurrency.
3. For `SOCKS_READ` return 1 to `event.value` local bytes, or empty on EOF.
   Keep later application bytes queued. For `SOCKS_WRITE` deliver all bytes
   to the local peer and acknowledge with an empty reply. Only TCP CONNECT
   is supported. IPv4, IPv6 and ASCII DNS names are accepted. Use A-labels
   for international names. The SSH server resolves names.
4. For `SOCKS_AUTHORIZE` check the exact destination and port against the
   application's policy. Read an SSH string (big-endian uint32 length then
   address bytes) and a big-endian uint32 port. Reply byte 1 to permit or
   0 to deny. A name allowlist does not restrict its resolved IP addresses.
   Enforce address restrictions at the remote endpoint as well. The SSH
   server must allow the destination. Success is written only after SSH
   confirms the direct-tcpip channel. Its bound address is unavailable and
   is reported as zero. BIND, UDP and SOCKS4 are outside this profile.
5. On the Windows PC use the existing `FORWARD_WAIT` phase 2 and
   `FORWARD_DATA`, `FORWARD_EOF` and `FORWARD_CLOSE` events for the stream.
   Close each local peer on CLOSE, including rejected requests. To end
   forwarding call `libsshHS_client_cancel_forward`, drive through CANCEL
   and completion and release sockets. On timeouts or terminal errors
   close the application-owned sockets and free the context.

Specifications used for these additions are [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332.html),
[OpenSSH security keys](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f),
[RFC 1928](https://www.rfc-editor.org/rfc/rfc1928.html) and
[RFC 4254 section 7.2](https://www.rfc-editor.org/rfc/rfc4254.html#section-7.2).
