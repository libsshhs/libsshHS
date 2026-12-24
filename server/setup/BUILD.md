# Build the HotStone server setup for Debian 13 amd64

Use the [installation guide](../../docs/login/Installation.md) to install a server. The following steps reproduce the standalone Preview 12-5 archive from this checkout. The root Cargo workspace still builds the SDK release.

## Reproduce the installer

1. **Debian 13 build machine, ordinary user terminal.** Start in the repository root with Git, Python 3, dpkg-deb, xz, tar, patch and Python HTTPS support available. Paste this block and press Enter. Wait for the message confirming the release inputs. The importer checks the complete Preview 12-4 archive against a pinned digest before copying its application, native and rollback packages into ignored paths. It leaves differing local files untouched.

```sh
cd server/setup &&
python3 -c 'from urllib.request import urlretrieve; urlretrieve("https://docs.libsshhs.org/guides/hotstone/hotstone-server-setup_0.1.0~preview.12-4_debian13-amd64.tar.gz", "preview-12-4.tar.gz")' &&
python3 -B tools/import_release.py preview-12-4.tar.gz
```

2. **Optional. Same terminal, with Rust/Cargo 1.100.1, gcc, pkg-config, libssl-dev and binutils.** The imported archive already contains this package. To rebuild it, keep the unmodified Preview 12-2 native tree at `HotStone-Linux-Setup-Preview12-2/source/native` in the repository root. Paste this block and press Enter. The builder checks the frozen tree against its pinned manifest, applies only `docs/native-f01.patch` and rebuilds `libsshhs-server1 0.12.0~beta.3+hotstone.3-1`. Expect the final line to end in `OK`. A different runtime or test-client byte stops the build.

```sh
python3 -B tools/build_native.py --target native-target --output vendor &&
echo 'a1ddbe438e69c8cc350625902be2028132c931ea2ffac3c23b2ecbc68f52044f  vendor/libsshhs-server1_0.12.0~beta.3+hotstone.3-1_amd64.deb' | sha256sum --strict -c -
```

3. **Same terminal in `server/setup`.** Paste the next block and press Enter. The build creates the application package, helper and server archive from source. Expect the final line to end in `OK`. The reference package uses the Debian 13 package tools and Python compression libraries. Different toolchains can change compressed output.

```sh
python3 -B tools/build.py &&
echo 'b63bea9980c8050299de91249c75ccb47c14c348f5679655861af6bef324160f  dist/hotstone-server-setup_0.1.0~preview.12-5_debian13-amd64.tar.gz' | sha256sum --strict -c -
```

4. **Same terminal.** Run each command below and press Enter to inspect the generated PowerShell helper and verify the preview texts. The printed SHA-256 for `windows-session-12-2.txt` must match `PROVENANCE.json`.

```sh
python3 -B tools/preview_windows.py &&
python3 -B tools/preview_windows.py --check
```

## Run the installer tests

1. **Disposable Linux test machine, ordinary user terminal in `server/setup`.** After reproducing the installer, use the test client that Step 2 of the installer reproduction placed in `vendor/test-only`. Paste this block and press Enter. It checks the test-only library before using it. The library stays outside the installer.

```sh
echo 'fd44df375db4d2bd339fb9ad5cb0ad81639fbcef800bcc754c929e94f0272571  vendor/test-only/libsshhs_client.so.1' | sha256sum --strict -c -
```

2. **Same terminal.** Run `python3 -B tools/verify.py` and press Enter. Use a normal unprivileged user process with an accessible home directory and loopback interface. The tests exercise package hooks in disposable directories, terminal guidance and real localhost sessions. Expect the status `passed` in `test-results/verification.json`.
