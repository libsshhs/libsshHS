//! The shared library name carries the ABI version, independent of the release version.
include!("../core/version_resource.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../core/version_resource.rs");
    version_resource("libsshHS SSH-2 client library", "sshhs_client.dll");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        let mut build = cc::Build::new();
        build
            .extra_warnings(true)
            .warnings_into_errors(true)
            .flag("-fstack-protector-strong");
        if let Some(include) = std::env::var_os("OPENSSL_INCLUDE_DIR") {
            build.include(include);
        }
        for object in build
            .file("../core/openssl_init_crypto.c")
            .compile_intermediates()
        {
            println!("cargo:rustc-cdylib-link-arg={}", object.display());
        }
        println!("cargo:rerun-if-changed=../core/openssl_init_crypto.c");
        println!("cargo:rustc-cdylib-link-arg=-Wl,--wrap=OPENSSL_init_ssl");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libsshhs_client.so.1");
    }
}
