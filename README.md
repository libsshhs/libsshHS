# libsshHS · HotStone

HotStone provides separate SSH-2 client and server libraries with a C ABI for C and C++ applications. Version 0.12.0-beta.3 uses ABI 1. SDKs are available for Windows 11 x64 and Linux x86-64, with Debian packages for Debian 13 amd64.

The public API is in [include/libsshHS.h](include/libsshHS.h). The [client examples](Client%20Bibiliothek/beispiel) and [server examples](Server%20Bibliothek/beispiel) use that interface. To build the libraries from source, install Rust, a C compiler and the OpenSSL 3 development files, then run `cargo build --workspace --release --locked`.

The [beta.3 release](https://github.com/libsshhs/libsshHS/releases/tag/v0.12.0-beta.3) contains the four SDKs, Debian packages, the signed APT repository and the complete signed distribution. The distribution includes the P64 and parser test results. The signing key fingerprint is `4B87 A3AE 07CA A79F D1A5 AFD6 E507 5394 93F5 4E42`.

[Documentation](https://docs.libsshhs.org/) · [Downloads and APT setup](https://libsshhs.org/download.html) · [BSD 3-Clause license](LICENSE)
