// Version resource of the Windows libraries, shared by both build scripts.
// It writes the small documented RES format directly, so a build needs no resource compiler.

fn node(key: &str, value: &[u8], text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let count = if text { value.len() / 2 } else { value.len() };
    let mut out = vec![0, 0];
    out.extend((count as u16).to_le_bytes());
    out.extend(u16::from(text).to_le_bytes());
    out.extend(wide(key));
    align(&mut out);
    out.extend(value);
    for child in children {
        align(&mut out);
        out.extend(child);
    }
    let length = (out.len() as u16).to_le_bytes();
    out[..2].copy_from_slice(&length);
    out
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

fn align(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|value| value.to_le_bytes()).collect()
}

/// Embed the package version in the DLL. Linkers for other targets get no argument.
fn version_resource(description: &str, file: &str) {
    let var = |name: &str| std::env::var(name).expect(name);
    if var("CARGO_CFG_TARGET_OS") != "windows" || var("CARGO_CFG_TARGET_ENV") != "msvc" {
        return;
    }
    let part = |name: &str| var(name).parse::<u32>().expect(name);
    let version = var("CARGO_PKG_VERSION");
    let high = part("CARGO_PKG_VERSION_MAJOR") << 16 | part("CARGO_PKG_VERSION_MINOR");
    let low = part("CARGO_PKG_VERSION_PATCH") << 16;
    let prerelease = u32::from(!var("CARGO_PKG_VERSION_PRE").is_empty()) << 1;
    // Signature, structure version, file and product version, flag mask, flags, Windows NT, DLL.
    let fixed = words(&[0xFEEF_04BD, 0x1_0000, high, low, high, low, 0x3F, prerelease, 0x4_0004, 2, 0, 0, 0]);
    let strings: Vec<_> = [
        ("CompanyName", "libsshHS contributors"),
        ("FileDescription", description),
        ("FileVersion", &version),
        ("InternalName", file),
        ("LegalCopyright", "Copyright (c) 2026 Thomas Möbius and the libsshHS contributors"),
        ("OriginalFilename", file),
        ("ProductName", "libsshHS"),
        ("ProductVersion", &version),
    ].iter().map(|(key, value)| node(key, &wide(value), true, &[])).collect();
    let table = node("040904B0", &[], true, &strings);
    let info = node("VS_VERSION_INFO", &fixed, false, &[
        node("StringFileInfo", &[], true, &[table]),
        node("VarFileInfo", &[], true, &[node("Translation", &words(&[0x04B0_0409]), false, &[])]),
    ]);
    // An empty entry marks the 32-bit format. The second one is RT_VERSION 1, English (United States).
    let mut res = words(&[0, 32, 0xFFFF, 0xFFFF, 0, 0, 0, 0]);
    res.extend(words(&[info.len() as u32, 32, 0x10_FFFF, 0x1_FFFF, 0, 0x0409_0030, 0, 0]));
    res.extend(info);
    align(&mut res);
    let path = std::path::Path::new(&var("OUT_DIR")).join("version.res");
    std::fs::write(&path, res).expect("version.res");
    println!("cargo:rustc-cdylib-link-arg={}", path.display());
}
