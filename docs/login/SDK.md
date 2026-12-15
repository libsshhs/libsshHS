# Embedding libsshHS in your application

The SDK includes the native SSH-2 **client and server** libraries for Linux x86-64 and Windows x64, version **0.12.0-beta.3**, ABI **1**. C and C++ applications can use either role or both through the public header, `include/libsshHS.h`. The native binaries are byte-for-byte copies of those in the four platform- and role-specific release SDKs. The bundle also includes a CMake package configuration and the Python binding in `python/libsshhs.py`.

## Build with CMake

Extract the SDK into its own directory. In your application directory, save the following as `CMakeLists.txt` alongside `main.c`.

```cmake
cmake_minimum_required(VERSION 3.16)
project(ssh_example LANGUAGES C)
find_package(libsshHS CONFIG REQUIRED COMPONENTS client server)
add_executable(ssh_example main.c)
target_link_libraries(ssh_example PRIVATE libsshHS::client libsshHS::server)
```

This `main.c` prints the version of each library and checks both against the ABI version in the header.

```c
#include <stdio.h>
#include <libsshHS.h>

int main(void) {
    printf("Client %s, Server %s\n", libsshHS_client_version(), libsshHS_server_version());
    return libsshHS_client_abi_version() != LIBSSHHS_ABI_VERSION ||
           libsshHS_server_abi_version() != LIBSSHHS_ABI_VERSION;
}
```

Configure the project with `cmake -S . -B build -DCMAKE_PREFIX_PATH="/absolute/path/to/SDK"`, using the path to the extracted SDK. Then run `cmake --build build`.

On Windows, use an x64 MSVC-compatible compiler and ship the required DLLs from `windows-x64/bin` alongside your executable. On Linux, the process needs the libraries in `linux-x64/lib` and the OpenSSL 3 runtime (`libcrypto.so.3`). On Debian 13, the `libsshhs-client1` and `libsshhs-server1` packages provide the native runtime libraries.

## Handle an SSH connection

1. As a client, open a TCP connection to the target host and port. As a server, bind a listener to the chosen port and accept incoming connections. Create one context per connection with `libsshHS_client_new` or `libsshHS_server_new`. The listener can accept new connections while other sessions are active.
2. On the client, call `libsshHS_client_add_session` to request shell, exec or subsystem channels. On the server, call `libsshHS_server_set_session_handler` to receive events for those services. Set the username and public keys in `libsshHS_config`. Configure the client with the host key you independently verified for this endpoint. Call `*_start` to begin the SSH handshake.
3. Call `*_next` to get an event and respond with `*_reply`. For `READ`, supply the bytes received from the socket. For `WRITE`, write the entire buffer. For `SIGN`, supply a signature. To sign with an Ed25519 key file, use `*_key_import` and `*_key_sign`. Set an authentication deadline that also covers blocking I/O.
4. After authentication, the server receives channel events such as `CHANNEL_PTY`, `CHANNEL_SERVICE` and `CHANNEL_STDIN`. Use the authenticated account to decide which operating system services to open. Return standard output, standard error and the exit status. `CHANNEL_FINISHED` marks the end of one channel. Free the context when its transport connection ends. The listener can continue accepting connections.

The header documents ownership, buffer lengths, return values and event data for each role. It also covers SFTP v3, concurrent channels, certificates, security keys, rekeying, and TCP, Unix socket and SSH agent forwarding. Each function documents the configuration profiles it supports and which combinations are valid.

## Python binding

Add the SDK's `python` directory to your application's module search path. Load the native library with `libsshhs.Library("client", path)` or `libsshhs.Library("server", path)`. One `Library` instance can handle independent connections sequentially or concurrently. Each call to `run` creates its own native context. Pass in socket read and write functions, a signer and a channel event handler.

The binding supports session channels and SFTP. Pass `sftp=True` to select the native SFTP profile. On the server, use `forward=(kind, address_bytes, port)` to select a TCP forwarding endpoint. The C header exposes the full API.

## Linux login service and Windows client

Revision 3 of the SDK includes the C++20 adapter, the patch for UnifiedSSH 1.19 and the transport tests in `integrations/unifiedssh`. The Windows application loads `hotstone/sshhs_client.dll` from its installation directory and checks the ABI version. The adapter connects the SSH event loop to the terminal, command output, the SFTP file browser, SSH gateways and fixed TCP forwarding. The Windows client tested with login service revision 8 is UnifiedSSH 1.19.1-hotstone.7. Its portable ZIP includes the application and native runtime. A separate updater is available for existing installations. To open an existing HotStone profile named `work`, run `UnifiedSSH.exe --hotstone work`.

The [standalone Debian 13 amd64 setup](https://docs.libsshhs.org/hotstone-login.html) includes `hotstone-login 0.1.0~preview.11-3` and its matching native server runtime. Its service provides interactive sessions, remote commands and optional SFTP. The [signed project APT repository](https://libsshhs.org/download.html#deb) supplies `hotstone-login 0.1.0~preview.1-8` and `hotstone-client 0.1.0~preview.1-4`. [Native SDK and client profiles](https://docs.libsshhs.org/persistent-login.html)
