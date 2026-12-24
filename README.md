# libsshHS · HotStone

HotStone provides separate SSH-2 client and server libraries with a C ABI for C and C++ applications. Version 0.12.0-beta.3 uses ABI 1. SDKs are available for Windows 11 x64 and Linux x86-64, with Debian packages for Debian 13 amd64.

## Embedding libsshHS

The combined SDK provides both native roles, `libsshHS::client` and `libsshHS::server` CMake targets, the public C header and a Python binding. The same binary libraries serve C and C++ applications on Windows x64 and Linux x86-64. [SDK setup and API usage](docs/login/SDK.md)

## Shell, command execution and SFTP

[Install HotStone Server Preview 12-4 on Debian 13 amd64](docs/login/Installation.md). Use a root shell to install the service and choose a separate Linux account for SSH. The wizard guides you through Ed25519 or FIDO2 enrollment, tests a login and starts `hotstone-login.service`. A separate connection from your computer verifies access. You can keep OpenSSH or switch with a five-minute recovery timer.

The [standalone setup sources](server/setup/BUILD.md) include the installer, Windows helper, service, packaging and tests. The installer uses a dedicated native server build. The [signed APT repository](https://libsshhs.org/download.html#deb) supplies the same service version. The client supports pinned host keys, interactive shells, remote commands and file transfers. [Client profiles and service management](docs/login/Anleitung.md) · [SDK integration guide](docs/guides/libsshHS-Server-Client-Guide-0.12.0-beta.3-EN.md)

The public API is in [include/libsshHS.h](include/libsshHS.h). The [client examples](client/examples) and [server examples](server/examples) use that interface. To build the libraries from source, install Rust, a C compiler and the OpenSSL 3 development files, then run `cargo build -p sshhs-client --release --locked` and `cargo build -p sshhs-server --release --locked`.

## Changes since beta.3

This branch holds version 0.12.0-beta.4, which has no release yet. On Windows, the client library adds password and keyboard-interactive login, RSA host and login keys, ECDSA security keys and dynamic SOCKS5 forwarding. [Windows client authentication](client/WINDOWS-AUTH.md)

The setup sources are at Preview 12-5. It keeps other local accounts from blocking setup, recovery and package upgrades. [Setup changelog](server/setup/CHANGELOG.md)

## Releases

The [beta.3 release](https://github.com/libsshhs/libsshHS/releases/tag/v0.12.0-beta.3) contains the four SDKs, Debian packages, the signed APT repository and the complete signed distribution. The distribution includes the P64 and parser test results. The signing key fingerprint is `4B87 A3AE 07CA A79F D1A5 AFD6 E507 5394 93F5 4E42`.

[Documentation](https://docs.libsshhs.org/) · [Downloads and APT setup](https://libsshhs.org/download.html) · [BSD 3-Clause license](LICENSE)
