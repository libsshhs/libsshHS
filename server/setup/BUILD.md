# Build the HotStone server setup for Debian 13 amd64

Use the [installation guide](../../docs/login/Installation.md) to install a server. The following steps reproduce the standalone Preview 11-3 archive from this checkout. The root Cargo workspace still builds the SDK release.

## Reproduce the installer

This checkout contains corrections made after Preview 11-3, so its archive differs from the published one. To reproduce the published SHA-256, run the steps below from commit `733121481782c505821feb5da6d65efee5a67b51`.

1. **Debian build machine, ordinary user terminal.** Start in the repository root with Git, Python 3, dpkg-deb, xz, tar and wget available. Paste this block and press Enter. Wait for the message confirming the release inputs. The importer checks the complete archive against a pinned digest before copying the original release notes, native package and rollback packages into ignored paths. It leaves differing local files untouched.

```sh
cd server/setup &&
wget -O preview-11-3.tar.gz 'https://docs.libsshhs.org/guides/hotstone/hotstone-server-setup_0.1.0~preview.11-3_debian13-amd64.tar.gz' &&
python3 -B tools/import_release.py preview-11-3.tar.gz
```

2. **Same build terminal in `server/setup`.** Paste the next block and press Enter. The build creates the application package, helper and server archive from source. Expect the final line to end in `OK`. The reference package uses the Debian package tools and Python compression libraries of the release build. Different toolchains can change compressed output.

```sh
python3 -B tools/build.py &&
echo 'eac64330046ab427a1fb91442a45815462c9bc65ecda8121328089336444c8d0  dist/hotstone-server-setup_0.1.0~preview.11-3_debian13-amd64.tar.gz' | sha256sum --strict -c -
```

3. **Same terminal.** Run each command below and press Enter to inspect the generated PowerShell helper and verify the preview texts. The printed SHA-256 for `windows-session-11-3.txt` must match `PROVENANCE.json`.

```sh
python3 -B tools/preview_windows.py &&
python3 -B tools/preview_windows.py --check
```

## Inspect the matching native sources

1. **Build terminal in `server/setup`.** With a full Git checkout containing the reference commit, paste this block and press Enter. It applies the standalone server changes in a new directory separate from the SDK. Expect `native/core/src/privsep_tests.rs` and the manifest in `native/SHA256SUMS`.

```sh
base=17773e9dbcadc1fc9de4e284467bdc50c2fce2d6 &&
mkdir native &&
git -C ../.. archive "$base" Cargo.toml Cargo.lock core server client include | tar -xf - -C native &&
(cd native && patch -p1 < ../docs/native.patch &&
    find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS)
```

2. **Same terminal with Rust, a C compiler, pkg-config, OpenSSL development headers and binutils.** Run `python3 -B tools/build_native.py --output native-build` and press Enter for a separate rebuild. The native builder checks the resulting shared objects against release digests. It needs the matching toolchain and pinned dependencies. The installer reproduction in Step 2 above uses the original native package.

## Run the installer tests

1. **Disposable Linux test machine, ordinary user terminal in `server/setup`.** After reproducing the installer, use the test client built in the separate native output or an equivalent verified build of the same version. Paste this block and press Enter. It checks the test-only library before using it. The library stays outside the installer.

```sh
mkdir -p vendor/test-only &&
cp native-build/test-only/libsshhs_client.so.1 vendor/test-only/ &&
echo '363793c0f13a4fd581577f8fb89fa6611c25bc0f85f655f5487e763fa9f875cb  vendor/test-only/libsshhs_client.so.1' | sha256sum --strict -c -
```

2. **Same terminal.** Run `python3 -B tools/verify.py` and press Enter. Use a normal unprivileged user process with an accessible home directory and loopback interface. The tests exercise package hooks in disposable directories, terminal guidance and real localhost sessions. Expect the status `passed` in `test-results/verification.json`.
