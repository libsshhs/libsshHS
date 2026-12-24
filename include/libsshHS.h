#ifndef LIBSSHHS_H
#define LIBSSHHS_H

#include <stdint.h>
#include <stddef.h>

/* Public literal for #ifdef, sizeof and adjacent string literals in C and C++. */
#define LIBSSHHS_VERSION "0.12.0-beta.4" /* NOLINT(cppcoreguidelines-macro-usage) */
#define LIBSSHHS_ABI_VERSION UINT32_C(1)

#if defined(_WIN32)
#  if defined(LIBSSHHS_BUILD_CLIENT)
#    define LIBSSHHS_CLIENT_API __declspec(dllexport)
#  else
#    define LIBSSHHS_CLIENT_API __declspec(dllimport)
#  endif
#  if defined(LIBSSHHS_BUILD_SERVER)
#    define LIBSSHHS_SERVER_API __declspec(dllexport)
#  else
#    define LIBSSHHS_SERVER_API __declspec(dllimport)
#  endif
#else
#  define LIBSSHHS_CLIENT_API __attribute__((visibility("default")))
#  define LIBSSHHS_SERVER_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
#  define LIBSSHHS_NOEXCEPT noexcept
extern "C" {
#else
#  define LIBSSHHS_NOEXCEPT
#endif

enum { LIBSSHHS_ED25519_KEY_BYTES = 32, LIBSSHHS_ED25519_SIGNATURE_BYTES = 64 };

typedef struct libsshHS_client libsshHS_client;
typedef struct libsshHS_server libsshHS_server;

/* Version strings are immutable and valid until the role library is unloaded. */
LIBSSHHS_CLIENT_API const char *libsshHS_client_version(void) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API const char *libsshHS_server_version(void) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API uint32_t libsshHS_client_abi_version(void) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API uint32_t libsshHS_server_abi_version(void) LIBSSHHS_NOEXCEPT;

/* The caller owns the returned context. NULL indicates allocation failure.
 * A context belongs to a single driver at a time. Use the matching free
 * function from the same loaded library exactly once, before unloading it.
 * Both free functions accept NULL. Creation performs no network I/O. */
LIBSSHHS_CLIENT_API libsshHS_client *libsshHS_client_new(void) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API void libsshHS_client_free(libsshHS_client *context) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API libsshHS_server *libsshHS_server_new(void) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API void libsshHS_server_free(libsshHS_server *context) LIBSSHHS_NOEXCEPT;

/* Structs with a size field are versioned. Set size to sizeof of the struct your
 * code was compiled with. A library of this ABI accepts every size from the first
 * layout on, uses defaults for fields it does not receive and ignores bytes it does
 * not know. Outputs without a size field may be uninitialized. */

/* M1 single-command profile. All strings are NUL-terminated. Set size to
 * sizeof(libsshHS_config). Start copies the configuration. Bind the client's
 * host pin to the actual host and port in the embedding application. */
typedef struct {
    size_t size;
    const char *user, *command;
    uint8_t host_key[LIBSSHHS_ED25519_KEY_BYTES], user_key[LIBSSHHS_ED25519_KEY_BYTES];
    uint32_t host_known;
} libsshHS_config;

/* Call configure before start to select the M2 profile. Set size, and zero
 * all other fields for both AEADs, all KEX methods and mandatory Strict KEX.
 * Starting with rc.3, skipping configure also enables this strict default.
 * To pin M1 algorithms, explicitly select X25519 and AES-GCM.
 * rekey_bytes is the per-direction traffic limit (default and maximum 1 GiB).
 * Keys also expire after one hour of monotonic time. The event-driven host
 * resumes I/O to service the exchange. Non-strict connections require AES-GCM.
 * auth_attempts bounds userauth requests per server connection (default 12). */
typedef struct {
    size_t size;
    uint32_t kex_mask, cipher_mask, flags, auth_attempts;
    uint64_t rekey_bytes;
} libsshHS_policy;
enum {
    LIBSSHHS_MLKEM = 1, LIBSSHHS_SNTRUP = 2, LIBSSHHS_SNTRUP_ALIAS = 4,
    LIBSSHHS_X25519 = 8, LIBSSHHS_CHACHA = 1, LIBSSHHS_AES_GCM = 2,
    LIBSSHHS_ALLOW_NONSTRICT = 1, LIBSSHHS_REQUIRE_PQ = 2
};
/* Original ABI 1 output. All five fields may be uninitialized on entry. */
typedef struct {
    uint32_t exchanges, kex, c2s, s2c, strict;
} libsshHS_transport;

/* Set size before transport_info_v2. Unknown trailing bytes are left untouched. */
typedef struct {
    size_t size;
    uint32_t exchanges, kex, c2s, s2c, strict;
} libsshHS_transport_v2;
/* Before certificate-mode start, copy and replace this context's revocation list.
 * Each entry is SHA-256 of the entire decoded OpenSSH certificate wire blob,
 * including the CA signature. digests points to count consecutive 32-byte entries,
 * up to 65536; duplicates are accepted.
 * NULL,0 clears the list. On error the previous list remains in effect.
 * A nonempty list requires certificate mode. It applies for the whole session,
 * including client rekeys and server public-key probes and signed requests. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_revoked_certificates(libsshHS_client *context, const uint8_t *digests, size_t count) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_set_revoked_certificates(libsshHS_server *context, const uint8_t *digests, size_t count) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_configure(libsshHS_client *context, const libsshHS_policy *policy) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_transport_info(const libsshHS_client *context, libsshHS_transport *out) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_transport_info_v2(const libsshHS_client *context, libsshHS_transport_v2 *out) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_configure(libsshHS_server *context, const libsshHS_policy *policy) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_transport_info(const libsshHS_server *context, libsshHS_transport *out) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_transport_info_v2(const libsshHS_server *context, libsshHS_transport_v2 *out) LIBSSHHS_NOEXCEPT;

/* Use these rc.3 entry points for lists with any of the following selectors:
 * SHA256(full certificate), SHA256("libsshHS revoked key" + NUL + raw Ed25519
 * subject key), or SHA256("libsshHS revoked serial" + NUL + raw 32-byte CA
 * key + unsigned 64-bit certificate serial in big-endian order).
 * The context, digest buffer, count and error contract are as above. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_revocation_selectors(libsshHS_client *context, const uint8_t *digests, size_t count) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_set_revocation_selectors(libsshHS_server *context, const uint8_t *digests, size_t count) LIBSSHHS_NOEXCEPT;
typedef struct { const uint8_t *data; size_t length; uint32_t value; } libsshHS_event;
/* RFC 4252 authentication banner text in arrival order, up to 65536 bytes.
 * The text accumulates during authentication and stays available after DONE,
 * a terminal error or stop, until free. The borrowed bytes are valid until the
 * next call of next or free; stop keeps them in place. Returns NULL and sets
 * length to zero when no text was received. The server supplies these bytes
 * unfiltered. Before display, decode them as UTF-8 and replace control
 * characters other than line breaks and tab (RFC 4252 section 5.4). */
LIBSSHHS_CLIENT_API const uint8_t *libsshHS_client_auth_banner(const libsshHS_client *context, size_t *length) LIBSSHHS_NOEXCEPT;
enum {
    LIBSSHHS_DONE = 0, LIBSSHHS_READ = 1, LIBSSHHS_WRITE, LIBSSHHS_SIGN,
    LIBSSHHS_TRUST, LIBSSHHS_EXEC, LIBSSHHS_STDOUT, LIBSSHHS_STDERR, LIBSSHHS_POLL_INPUT,
    LIBSSHHS_INVALID = -1, LIBSSHHS_PROTOCOL = -2, LIBSSHHS_CRYPTO = -3,
    LIBSSHHS_ALGORITHMS = -4, LIBSSHHS_UNKNOWN_HOST = -5, LIBSSHHS_CHANGED_HOST = -6,
    LIBSSHHS_AUTH = -7, LIBSSHHS_SERVICE = -8, LIBSSHHS_CLOSED = -9,
    LIBSSHHS_TIMEOUT = -10, LIBSSHHS_CANCELLED = -11,
    LIBSSHHS_HOST_CERTIFICATE = 9, LIBSSHHS_USER_CERTIFICATE = 10,
    LIBSSHHS_SECURITY_KEY_SIGN = 11, LIBSSHHS_SECURITY_KEY_COUNTER = 12, LIBSSHHS_SIGNER_REFUSED = -16,
    LIBSSHHS_CHANNEL_EXEC = 13, LIBSSHHS_CHANNEL_OUTPUT, LIBSSHHS_CHANNEL_STDOUT,
    LIBSSHHS_CHANNEL_STDERR, LIBSSHHS_CHANNEL_FINISHED, LIBSSHHS_CHANNEL_WAIT,
    LIBSSHHS_SFTP_REQUEST, LIBSSHHS_SFTP_NEXT, LIBSSHHS_SFTP_REPLY,
    LIBSSHHS_FORWARD_LISTEN, LIBSSHHS_FORWARD_WAIT, LIBSSHHS_FORWARD_DATA,
    LIBSSHHS_FORWARD_EOF, LIBSSHHS_FORWARD_CLOSE, LIBSSHHS_FORWARD_CANCEL,
    LIBSSHHS_AGENT_PERMIT, LIBSSHHS_AGENT_START, LIBSSHHS_AGENT_CONSENT,
    LIBSSHHS_CHANNEL_PTY, LIBSSHHS_CHANNEL_RESIZE, LIBSSHHS_CHANNEL_SERVICE,
    LIBSSHHS_CHANNEL_STDIN, LIBSSHHS_CHANNEL_EOF, LIBSSHHS_CHANNEL_EXIT_STATUS,
    LIBSSHHS_CHANNEL_EXIT_SIGNAL, LIBSSHHS_SESSION_WAIT, LIBSSHHS_CHANNEL_STARTED,
    LIBSSHHS_CHANNEL_DENIED, LIBSSHHS_AUTHENTICATED_ACCOUNT,
    LIBSSHHS_SFTP_SCHEDULE, LIBSSHHS_SFTP_CANCELLED_REPLY, LIBSSHHS_SFTP_TRANSFER_CANCELLED,
    LIBSSHHS_SFTP_DIRECTORY_READY, LIBSSHHS_SFTP_DIRECTORY_ENTRIES, LIBSSHHS_SFTP_DIRECTORY_FINISHED,
    LIBSSHHS_TRANSPORT_PONG,
    LIBSSHHS_FORWARD_CONNECT, LIBSSHHS_FORWARD_BOUND, LIBSSHHS_FORWARD_BIND_ENDPOINT,
    LIBSSHHS_KEY_FORMAT = -12, LIBSSHHS_KEY_UNLOCK = -13, LIBSSHHS_KEY_LIMIT = -14,
    LIBSSHHS_CERTIFICATE = -15
};

/* Optional application-owned Ed25519 signer, independent of session lifetime.
 * Input is the complete armored OpenSSH key (up to 16384 bytes). Passphrase
 * bytes (up to 16384) are borrowed for this call only; use NULL,0 for an unencrypted key.
 * max_rounds=0 selects 64; explicit ceilings of 1..256 are supported. The ceiling
 * bounds the work an untrusted file can cause. A file with more bcrypt rounds, or a
 * larger max_rounds, yields LIBSSHHS_KEY_LIMIT. Blank lines around the armor are ignored.
 * On success import sets a new handle and writes the 32-byte public key.
 * On failure the handle is NULL and public_key is unchanged. Caller owns the
 * input buffers. Pass separate valid buffers and free each successful handle
 * once with the exporting role. sign writes a 64-byte signature for SIGN. */
typedef struct libsshHS_client_key libsshHS_client_key;
typedef struct libsshHS_server_key libsshHS_server_key;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_key_import(const uint8_t *file, size_t file_len, const uint8_t *pass, size_t pass_len, uint32_t max_rounds, libsshHS_client_key **out, uint8_t public_key[LIBSSHHS_ED25519_KEY_BYTES]) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_key_import(const uint8_t *file, size_t file_len, const uint8_t *pass, size_t pass_len, uint32_t max_rounds, libsshHS_server_key **out, uint8_t public_key[LIBSSHHS_ED25519_KEY_BYTES]) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_key_sign(const libsshHS_client_key *key, const uint8_t *message, size_t length, uint8_t signature[LIBSSHHS_ED25519_SIGNATURE_BYTES]) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_key_sign(const libsshHS_server_key *key, const uint8_t *message, size_t length, uint8_t signature[LIBSSHHS_ED25519_SIGNATURE_BYTES]) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API void libsshHS_client_key_free(libsshHS_client_key *key) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API void libsshHS_server_key_free(libsshHS_server_key *key) LIBSSHHS_NOEXCEPT;
/* next returns the pending event, DONE with exit status in value, or a terminal
 * error. Event data is borrowed until reply, stop or free. READ requests up to
 * length bytes; reply with 1..length. For WRITE, deliver all bytes (the host
 * may pause and resume partial writes), then acknowledge with (NULL,0).
 * SIGN requests a 64-byte Ed25519 signature from the role's own key.
 * TRUST follows successful host signature and pin checks; acknowledge with
 * (NULL,0) or cancel. STDOUT/STDERR are acknowledged in the same way. The client
 * returns receive credit for acknowledged bytes, so the output of a command is not
 * limited in total. Its exit value is the remote exit status. A command ended by a
 * signal yields 128 plus the signal number (TERM 143, KILL 137), and 255 for a signal
 * name outside RFC 4254.
 * EXEC is emitted once for the configured command after authentication. Reply
 * with uint32 exit status and two SSH strings (stdout, stderr), big endian,
 * at most 65536 output bytes in total. This limit belongs to the single-exec server.
 * Stream longer output with set_exec_channels. The single-exec server takes no
 * standard input and grants the client no credit for it. stop accepts CLOSED, TIMEOUT or
 * CANCELLED. M2 servers may emit POLL_INPUT between writes. Reply with one
 * byte if input is readable, or (NULL,0) when no input is ready. This readiness
 * check consumes no bytes. The next READ obtains actual transport data.
 * The host must enforce a wall-clock authentication deadline, including blocked I/O
 * and signer waits. The host owns transport, signing and command handling. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_start(libsshHS_client *context, const libsshHS_config *config) LIBSSHHS_NOEXCEPT;
#if defined(_WIN32)
/* Windows client extension, ABI 1. Select one method before either start.
 * Default PUBLICKEY keeps the Ed25519 / security-key behaviour. For PASSWORD
 * or KEYBOARD_INTERACTIVE, zero config.user_key and do not call set_security_key.
 * Host trust (a matching pin or an approved host certificate) remains mandatory.
 * No automatic retries or fallback. AUTH includes unavailable methods and
 * partial success. Resolve the new function by name when loading older DLLs. */
enum {
    LIBSSHHS_AUTH_PUBLICKEY = 0,
    LIBSSHHS_AUTH_PASSWORD = 1,
    LIBSSHHS_AUTH_KEYBOARD_INTERACTIVE = 2
};
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_auth_method(libsshHS_client *context, uint32_t method) LIBSSHHS_NOEXCEPT;

/* Additional next events, only for the two explicitly selected methods.
 * Text and replies are length-delimited UTF-8. Never append a terminator.
 * PASSWORD asks for the current password (empty event). NEW_PASSWORD carries
 * the server's password-change prompt. Confirm a change with the user first.
 * Reply to either with 1..4096 bytes, always hidden. At most three changes.
 * Each keyboard-interactive round begins with KBDINT_NAME and KBDINT_INSTRUCTION.
 * Both have value = prompt count (possibly zero). Display each as untrusted
 * plain text, acknowledge with (NULL,0), then handle exactly that many
 * KBDINT_PROMPT events in order. value = 0 hides input, 1 permits echo.
 * Reply with 0..2048 bytes per prompt. (NULL,0) sends an empty answer.
 * Up to 16 rounds, 16 prompts per round and 64 prompts total.
 * Wipe caller buffers after reply. Never log replies or replay credentials.
 * To abort use stop(CANCELLED) or stop(TIMEOUT), including during a prompt.
 * INVALID on reply leaves the current event pending. */
enum {
    LIBSSHHS_PASSWORD = 52, LIBSSHHS_NEW_PASSWORD,
    LIBSSHHS_KBDINT_NAME, LIBSSHHS_KBDINT_INSTRUCTION, LIBSSHHS_KBDINT_PROMPT,
    LIBSSHHS_PUBLIC_KEY_SIGN = 57, LIBSSHHS_SOCKS_READ, LIBSSHHS_SOCKS_WRITE,
    LIBSSHHS_SOCKS_AUTHORIZE
};

/* Windows auth.2 extensions. All setters run before start. Public keys below
 * are binary SSH blobs (base64-decoded second column of an OpenSSH .pub file).
 * RSA uses 2048..8192 bits and SHA-512 or SHA-256 signatures only.
 * To pin an RSA host set host_known=0 and zero host_key. In this mode TRUST
 * carries the entire matching blob. No host certificate or agent forwarding. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_rsa_host_key(libsshHS_client *ctx, const uint8_t *key, size_t length) LIBSSHHS_NOEXCEPT;
/* Pick one login identity. Keep method PUBLICKEY and zero user_key.
 * Import a single RSA OpenSSH file, plain or bcrypt + AES-256-CTR. Passphrase
 * and file are borrowed during this call. Bounds match client_key_import.
 * The DLL signs internally after host verification and an accepted probe. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_rsa_key_file(libsshHS_client *ctx, const uint8_t *file, size_t length, const uint8_t *pass, size_t pass_length, uint32_t max_rounds) LIBSSHHS_NOEXCEPT;
/* Alternatively use an external signer with an RSA blob (require_uv=0) or
 * sk-ecdsa-sha2-nistp256@openssh.com blob (presence required, require_uv=1
 * also requires user verification). PUBLIC_KEY_SIGN supplies exact SSH data.
 * value is 512 or 256 for RSA, 1 for ECDSA-SK. Reply with the complete SSH
 * signature blob (1..1100 bytes). For ECDSA-SK include flags and counter.
 * Use stop(SIGNER_REFUSED) on refusal. The DLL verifies before submission. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_public_key_blob(libsshHS_client *ctx, const uint8_t *key, size_t length, uint32_t require_uv) LIBSSHHS_NOEXCEPT;
/* SOCKS5 CONNECT. The application owns the loopback-only listener, deadlines
 * and local socket. FORWARD_BOUND.value=5, empty data. Use the direct TCP
 * FORWARD_WAIT contract below. For SOCKS_READ return 1..value local bytes
 * (empty on EOF). Deliver SOCKS_WRITE bytes before acknowledging with NULL,0.
 * For SOCKS_AUTHORIZE check string destination + u32 port and reply byte 1
 * to permit, 0 to deny. Success is sent only after SSH open confirmation.
 * One local connection at a time per SSH context. No BIND or UDP. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_socks5(libsshHS_client *ctx) LIBSSHHS_NOEXCEPT;
#endif

/* Opt in before either client start. config.user_key is the raw Ed25519 SK
 * public key. application is copied (4..255 printable ASCII bytes starting
 * with "ssh:"). require_uv is 0 or 1. User presence is always required.
 * After host trust and a matching public-key probe, SECURITY_KEY_SIGN supplies
 * the SSH userauth message. Return the complete OpenSSH SK signature blob:
 * string algorithm, string Ed25519 signature, uint8 flags, uint32 counter.
 * Feed the original event bytes to an SSH agent, or their SHA-256 digest
 * to a CTAP signer. The host selects the matching credential. Stop with
 * CANCELLED for a user cancellation, TIMEOUT on expiry or SIGNER_REFUSED
 * for a signer refusal without a more specific reason. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_security_key(libsshHS_client *context, const uint8_t *application, size_t length, uint32_t require_uv) LIBSSHHS_NOEXCEPT;
/* Start a certificate-only client. Set host_known=0. Pass the intended ASCII
 * hostname or numeric address and a trusted raw Ed25519 CA key for that endpoint.
 * The call copies these inputs. At the first key exchange HOST_CERTIFICATE exposes
 * the signed OpenSSH wire blob after CA, host, validity and possession checks.
 * Apply any local revocation policy, then reply with one byte (1 accepts,
 * 0 rejects). An unacceptable certificate yields LIBSSHHS_CERTIFICATE. A rekey repeats
 * the library's checks without this event. It has to present the same certificate,
 * otherwise the result is LIBSSHHS_CHANGED_HOST. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_start_host_certificate(libsshHS_client *context, const libsshHS_config *config, const char *hostname, const uint8_t ca[LIBSSHHS_ED25519_KEY_BYTES]) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_next(libsshHS_client *context, libsshHS_event *event) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_reply(libsshHS_client *context, const uint8_t *data, size_t length) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_stop(libsshHS_client *context, int32_t reason) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_start(libsshHS_server *context, const libsshHS_config *config) LIBSSHHS_NOEXCEPT;
/* Opt in before start to use the SFTP v3 subsystem. This profile serves a
 * single channel with 65536 bytes of receive credit. Packets are at most
 * 262144 bytes. Events carry v3 bodies (type, request id, operation fields)
 * without a length prefix. The core negotiates the version and matches ids.
 * The server answers REQUEST with one response body from its account-bound
 * filesystem adapter. The client supplies one request body per NEXT (empty
 * finishes) and acknowledges REPLY with an empty reply. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_sftp(libsshHS_client *context) LIBSSHHS_NOEXCEPT;
/* After authentication to a server advertising ping version 0, queue one probe
 * of 0..256 bytes with a 1..30000 ms timeout. SERVICE means unavailable.
 * The next transport progress sends it. Drive next() within the deadline even
 * on an idle connection. PONG carries the verified echo and takes an empty reply. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_request_ping(const libsshHS_client *context,
    const uint8_t *payload, size_t length, uint32_t timeout_ms) LIBSSHHS_NOEXCEPT;
/* Alternative SFTP v3 client profile for 1..16 outstanding requests. SCHEDULE
 * supplies the free slot count in event.value. Reply with byte 1 + u32 transfer
 * tag + ordinary SFTP request body (including a unique outstanding request ID)
 * to submit, empty to receive one pending reply, byte 2 + u32 tag to cancel
 * that group locally, or byte 0 to drain and end the session. All integers on
 * this event stream are big endian. Invalid actions leave SCHEDULE pending.
 * REPLY and CANCELLED_REPLY contain the validated peer response, including
 * its request ID; value is the submitting transfer tag. Only STATUS OK confirms
 * a write. Cancelling stops submissions to the group until its replies drain.
 * TRANSFER_CANCELLED follows its last reply exactly once. An interrupted SFTP
 * write may have reached disk even if its response never arrived. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_sftp_pipeline(libsshHS_client *ctx, uint32_t depth) LIBSSHHS_NOEXCEPT;
typedef struct libsshHS_sftp_pending_request {
    uint32_t id, transfer, operation, cancelled;
} libsshHS_sftp_pending_request;
/* Counts requests accepted by reply() with no validated response delivered.
 * Copies up to capacity records in ascending request-ID order. NULL,0 is a
 * count query. The snapshot remains available after stop or transport loss and
 * until free. Returns a negative error outside the pipeline profile. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_sftp_pending(const libsshHS_client *ctx, libsshHS_sftp_pending_request *out, size_t capacity) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_set_sftp(libsshHS_server *context) LIBSSHHS_NOEXCEPT;
/* Opt in to one remote TCP listener and one active forwarded channel. NULL,0
 * permits loopback only. extra may name one additional numeric bind address.
 * Bind and connect decisions belong to the authenticated embedding application.
 * LISTEN carries string address + u32 port. Reply empty to deny, or u32
 * actual port after binding. WAIT with value 1 watches SSH and the listener;
 * reply byte 1 for SSH readiness or byte 2 + string origin IP + u32 port for
 * an accepted peer. WAIT with value 2 carries a u32 read capacity; reply 1
 * for SSH readiness, 3 + up to capacity bytes of local input, or 4 for EOF.
 * DATA must be delivered to the local peer before acknowledgement. EOF
 * half-closes local output, CLOSE releases the peer, CANCEL the listener.
 * The host releases all endpoints on session failure, stop or free. */
LIBSSHHS_SERVER_API int32_t libsshHS_server_set_remote_forward(libsshHS_server *context, const uint8_t *extra, size_t length) LIBSSHHS_NOEXCEPT;
enum { LIBSSHHS_DIRECT_TCP = 1, LIBSSHHS_REMOTE_TCP, LIBSSHHS_DIRECT_STREAMLOCAL, LIBSSHHS_REMOTE_STREAMLOCAL };
/* Configure one exact target (direct) or bind address (remote) before start.
 * The name is a numeric IP, localhost, or an absolute Unix socket path. TCP
 * port 0 requests allocation for remote binds. Unix endpoints use port 0.
 * CONNECT asks the host to connect its authorized target: reply byte 1 or 0.
 * BIND_ENDPOINT asks the server to bind: return uint32 port, or byte 1 for
 * Unix, or empty on denial. BOUND tells the client the registered endpoint.
 * All three carry the configured kind in value and an SSH string address
 * followed by uint32 port for TCP. BOUND takes an empty acknowledgement.
 * A direct client's host owns the local listener. On FORWARD_WAIT phase 1
 * answer tag 2 plus the TCP origin string and port, or just 2 for Unix.
 * WAIT/data/EOF/close use the same contract as remote forwarding above.
 * During an active route, cancel stops new opens on protocol progress.
 * Existing channels finish before success. A server may also register its
 * session handlers. The host releases its own sockets when the context ends. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_forward_endpoint(libsshHS_client *, uint32_t kind, const uint8_t *name, size_t length, uint32_t port) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_set_forward_endpoint(libsshHS_server *, uint32_t kind, const uint8_t *name, size_t length, uint32_t port) LIBSSHHS_NOEXCEPT;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_cancel_forward(const libsshHS_client *) LIBSSHHS_NOEXCEPT;
/* Opt in for a pinned-key exec session. The client must also request agent
 * forwarding. PERMIT requires per-connection approval (one byte 1) and a
 * private agent endpoint. START carries the authorized command; launch its
 * local consumer asynchronously. WAIT with value 1 accepts one connection with reply
 * byte 2 alone in the listener phase. DATA/EOF/CLOSE follow the TCP event
 * contract. EXEC collects the command result after the agent channel closes.
 * With fixed parallel exec channels, PERMIT.value is the session ID and its
 * data is the agent request name. The host scopes consumer access to approved
 * sessions and starts it from CHANNEL_EXEC. The endpoint belongs to exactly
 * one authenticated SSH connection.
 * The host must clean up the private endpoint even on stop or disconnect. */
LIBSSHHS_SERVER_API int32_t libsshHS_server_set_agent_forward(libsshHS_server *context) LIBSSHHS_NOEXCEPT;
/* Client opt-in for an exec session. At CONSENT warn that the remote account
 * can request signatures, then reply 1 only for this trusted connection.
 * The peer's agent-forward extension selects RFC 9987 names. Otherwise the
 * OpenSSH request/channel pair is used. On an accepted channel PERMIT supplies a verified
 * session-bind@openssh.com extension body. Connect the explicitly selected
 * local agent, send that framed body and require agent SUCCESS before
 * replying 1. Reply 0 to deny. Use bounded WAIT (value 2), DATA, EOF and
 * CLOSE as above. Release every endpoint on session closure or failure. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_agent_forward(libsshHS_client *context) LIBSSHHS_NOEXCEPT;
/* Opt in before start. Commands (1..16 nonempty C strings, each <=1024 bytes)
 * are copied. The client opens one output-only exec session per entry in order.
 * The server uses the list as an allowlist; a forced command also has to match.
 * Up to 16 sessions are active per connection. Window (1..65536 bytes) sets
 * the client's receive credit per channel or the server's maximum output chunk.
 * All protocol integers below are big-endian. Event.value is the local channel
 * id except for WAIT. All event buffers are borrowed until reply/stop/free.
 * EXEC: data=authorized command; acknowledge immediately. OUTPUT: data=u32
 * capacity. Return byte 1 (stdout) or 2 (stderr) plus 1..capacity bytes,
 * or byte 0 plus u32 exit status (even at zero credit). Empty reply pauses
 * this producer until a window adjustment or an application wakeup.
 * STDOUT/STDERR: copy/deliver data. Empty reply withholds credit, four bytes
 * release that many consumed bytes on this channel (at most all outstanding).
 * FINISHED: client data=u32 exit status (after a signal as for DONE), empty for an unsuccessful open, exec
 * or close without status; server data is empty. Dispose channel state and
 * acknowledge. The client returns DONE/0 after all channel completions.
 * WAIT: value 1 means wait, 0 means other output can run so poll immediately.
 * Return byte 1 if transport input is ready (including already buffered input
 * or EOF); return empty for a nonblocking poll or after requesting rekey. A server
 * can wake a paused producer with its u32 id, or a client can return a pair
 * of u32s (active channel id, consumed bytes) to release credit. The host
 * owns readiness and deadlines. A mux server accepts subsequent sessions
 * until disconnect. It then returns DONE/0, or CLOSED if the client opened no
 * session. DONE does not imply that any command ran. Existing start without this opt-in uses the single exec.
 */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_set_exec_channels(libsshHS_client *ctx, const char *const *commands, size_t count, uint32_t window) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_set_exec_channels(libsshHS_server *ctx, const char *const *commands, size_t count, uint32_t window) LIBSSHHS_NOEXCEPT;
/* Interactive channels. Register up to 16 client requests in opening order before
 * start. All requests use the same receive window (1..65536). Inputs are copied.
 * The server registers a per-authenticated-account handler. Both opt-ins select
 * this profile exclusively. config.command may be NULL unless a forced command
 * is to be matched. The embedding application owns its terminals and services. */
enum { LIBSSHHS_SESSION_SHELL = 1, LIBSSHHS_SESSION_EXEC = 2, LIBSSHHS_SESSION_SUBSYSTEM = 3 };
typedef struct {
    size_t size;                 /* set to sizeof(libsshHS_session_request) */
    uint32_t service;
    const char *argument;        /* shell: NULL or empty, exec: 1..1024 bytes, subsystem: printable name */
    const char *terminal;        /* NULL for no PTY, otherwise 1..255 printable ASCII bytes */
    uint32_t columns, rows, pixel_width, pixel_height;
    const uint8_t *modes;        /* RFC 4254 section 8, empty selects default modes */
    size_t modes_length;         /* at most 1024 bytes */
} libsshHS_session_request;
LIBSSHHS_CLIENT_API int32_t libsshHS_client_add_session(libsshHS_client *ctx, const libsshHS_session_request *request, uint32_t window) LIBSSHHS_NOEXCEPT;
/* Add a managed SFTP v3 subsystem alongside other session channels. Registration
 * order sets the channel ID. depth is 1..16 outstanding READDIR requests.
 * The SSH receive window must match the other channels. After DIRECTORY_READY,
 * SESSION_WAIT action 7 + u32 channel + raw path (up to 4096 bytes) starts a
 * listing. Action 8 + u32 channel cancels the current listing. DIRECTORY_ENTRIES
 * carries one validated v3 NAME body. Reply empty to continue or byte 1 to
 * cancel immediately. The channel drains issued reads and closes the handle.
 * DIRECTORY_FINISHED reports two big-endian u32 values: reason (0 completed,
 * 1 cancelled, 2 SFTP error, 3 channel lost) and SFTP status for reason 2.
 * All three events identify the channel in value. Start another listing after
 * FINISHED or send EOF to end the subsystem. Transport errors terminate all
 * channels through client_next. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_add_directory_channel(libsshHS_client *ctx, uint32_t depth, uint32_t window) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_set_session_handler(libsshHS_server *ctx, uint32_t window) LIBSSHHS_NOEXCEPT;
/* Add up to 63 extra accounts before start, alongside config.user/user_key.
 * Requires the interactive handler or the SFTP server and ordinary Ed25519 keys. Names
 * (1..255 bytes) and keys must be distinct across all accounts and are copied.
 * After signature verification, AUTHENTICATED_ACCOUNT supplies the name even
 * for the primary account. Bind this connection's service policy or SFTP backend before
 * replying with byte 1 to accept or 0 to deny. Without extra accounts the
 * single-account event contract is unchanged. */
LIBSSHHS_SERVER_API int32_t libsshHS_server_add_session_account(libsshHS_server *ctx, const char *user, const uint8_t public_key[LIBSSHHS_ED25519_KEY_BYTES]) LIBSSHHS_NOEXCEPT;
/* In interactive server CHANNEL_WAIT, byte 2 starts shutdown. The library
 * rejects new channels, sends EOF/CLOSE for open ones, reports FINISHED on
 * their peer close and sends SSH_DISCONNECT_BY_APPLICATION. Drive transport
 * input/output until DONE, or stop at the host's deadline. No success status
 * is synthesized for interrupted commands. */
/* Channel events use the local ID in value. All u32 and SSH strings are big-endian.
 * Server PTY data: SSH string terminal, four u32 dimensions in struct order,
 * SSH string modes. The terminal name is empty if the client has no TERM; leave
 * TERM unset then. Reply byte 1 to allocate, 0 to deny. RESIZE: four u32,
 * acknowledge empty. SERVICE: byte service + raw argument. Reply 1 only if the
 * application accepts this service for this account, else 0. A forced command
 * is always presented as the effective EXEC. One service can start per channel.
 * STDIN uses the same consumed-byte credit replies as STDOUT/STDERR. CHANNEL_WAIT
 * can also release consumed stdin with (u32 id, u32 bytes). OUTPUT additionally
 * accepts byte 3 + RFC exit-signal fields (at most 4096 bytes), byte 4 to close
 * without status, or byte 5 to half-close output and report termination later.
 * Client STARTED acknowledges a successful service request. DENIED carries the
 * failed request name (open, pty-req, shell, exec, subsystem). A denied required
 * PTY closes this channel. SESSION_WAIT lists active channels, each (u32 id,
 * u32 stdin capacity, u32 unreleased output). Wait on local input and SSH
 * together. Reply byte 1 for ready SSH, or byte action + u32 channel ID:
 * 2 + raw stdin bytes, 3 to send EOF, 4 + four u32 dimensions to resize,
 * 5 + u32 consumed output to release credit, 6 to close the channel. An empty
 * reply is valid after requesting rekey. Honor capacity and avoid starving SSH.
 * EOF (both roles): peer half-closed its output. Client EXIT_STATUS: one u32;
 * EXIT_SIGNAL: SSH string signal name, byte core-dump flag, SSH strings message
 * and language. FINISHED: channel closed; empty result if no termination was
 * reported. Acknowledge these notifications with an empty reply. Free handler
 * resources on FINISHED and all remaining channels on stop, transport error or free. */
/* Schedule a key exchange at the next transport packet boundary after the
 * initial exchange. Repeated requests coalesce. Drive the context normally. */
LIBSSHHS_CLIENT_API int32_t libsshHS_client_request_rekey(libsshHS_client *ctx) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_request_rekey(libsshHS_server *ctx) LIBSSHHS_NOEXCEPT;
/* Opt in before ordinary server_start for the configured user and SK public key.
 * The application and require_uv arguments follow the client setter contract.
 * Only the enrolled SK algorithm, public key and application are authorized.
 * After verification of the signed userauth request and required flags, next
 * emits SECURITY_KEY_COUNTER: data is the verified four-byte big-endian counter.
 * Reply with one byte (1 accepts, all other values deny). Apply counter policy
 * atomically per account and enrolled credential before accepting. A zero is
 * valid for devices without a counter. Incompatible with user certificate mode. */
LIBSSHHS_SERVER_API int32_t libsshHS_server_set_security_key(libsshHS_server *context, const uint8_t *application, size_t length, uint32_t require_uv) LIBSSHHS_NOEXCEPT;
/* Start a server accepting Ed25519 user certificates from this CA for config.user
 * (exact, case-sensitive principal). Zero config.user_key. The CA is copied.
 * The server rejects critical options. USER_CERTIFICATE supplies the verified
 * wire blob after proof of possession and before login. Reply with one byte:
 * 1 approves this login, 0 denies it. Account and command restrictions still apply. */
LIBSSHHS_SERVER_API int32_t libsshHS_server_start_user_certificate(libsshHS_server *context, const libsshHS_config *config, const uint8_t ca[LIBSSHHS_ED25519_KEY_BYTES]) LIBSSHHS_NOEXCEPT;
/* Certificate-aware exec policy. A signed force-command must exactly equal
 * config.command. For an exec request the handler then gets that configured
 * command even if the client requested another one. Unknown critical options
 * are rejected. Port forwarding requires both the account bit and the signed
 * permit-port-forwarding extension. A session handler may acknowledge a PTY
 * only with both the account PTY bit and the signed permit-pty extension. */
enum { LIBSSHHS_CERT_PORT_FORWARDING = 1u, LIBSSHHS_CERT_PTY = 2u };
LIBSSHHS_SERVER_API int32_t libsshHS_server_start_user_certificate_with_policy(libsshHS_server *context, const libsshHS_config *config, const uint8_t ca[LIBSSHHS_ED25519_KEY_BYTES], uint32_t account_permissions) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_next(libsshHS_server *context, libsshHS_event *event) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_reply(libsshHS_server *context, const uint8_t *data, size_t length) LIBSSHHS_NOEXCEPT;
LIBSSHHS_SERVER_API int32_t libsshHS_server_stop(libsshHS_server *context, int32_t reason) LIBSSHHS_NOEXCEPT;

#ifdef __cplusplus
}
#endif
#undef LIBSSHHS_NOEXCEPT

#endif
