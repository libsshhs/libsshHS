#!/usr/bin/env python3
"""Build the explicitly local native extension; never overwrite a release asset.

The normal source build requires Rust/Cargo 1.100.1, the exact Cargo.lock,
Debian amd64, gcc, libssl-dev, pkg-config, binutils and dpkg-deb. --offline uses
an existing Cargo cache. --reuse-runtime changes only package metadata and
maintainer guards, using the explicitly pinned previous .so and test client.
SOURCE_DATE_EPOCH fixes metadata. No previously published package is modified.
"""
import argparse
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
from contextlib import ExitStack

ROOT = Path(__file__).resolve().parents[1]
VERSION = '0.12.0~beta.3+hotstone.2-1'
BASE = 'libsshhs-server1_0.12.0~beta.3-1_amd64.deb'
BASE_SHA = 'fc0be1155a9636a6c39e0cf6af84088591ab4882b71760ad7f32bbbeb290d2d8'
PREVIOUS = 'libsshhs-server1_0.12.0~beta.3+hotstone.1-1_amd64.deb'
PREVIOUS_SHA = '00a50f401d689f7fdadea95f2b950985efe76812efbd90e0924659d2bb520a67'
DSO_SHA = '778b6dbbff82fe2f34f8136260c6c2f672ed67b62d2510ce688e874b520936d1'
CLIENT_SHA = '363793c0f13a4fd581577f8fb89fa6611c25bc0f85f655f5487e763fa9f875cb'
EPOCH = 1797206400


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(args):
    original = ROOT / 'vendor' / BASE
    if sha(original) != BASE_SHA:
        raise ValueError('The immutable upstream baseline was changed')
    with ExitStack() as temporary:
        target = args.target.resolve()
        env = {**os.environ, 'SOURCE_DATE_EPOCH': str(EPOCH), 'CARGO_TARGET_DIR': str(target),
               'RUSTFLAGS': '-C link-arg=-Wl,-z,relro,-z,now -C debuginfo=0'}
        if args.reuse_runtime:
            previous = ROOT / 'vendor' / PREVIOUS
            client_source = ROOT / 'vendor/test-only/libsshhs_client.so.1'
            if sha(previous) != PREVIOUS_SHA or sha(client_source) != CLIENT_SHA:
                raise ValueError('The immutable previous runtime or test client was changed')
            extracted = Path(temporary.enter_context(tempfile.TemporaryDirectory(prefix='hotstone-native-previous-')))
            sp.run(['dpkg-deb', '-x', previous, extracted], check=True)
            library = extracted / 'usr/lib/x86_64-linux-gnu/libsshhs_server.so.1'
            if sha(library) != DSO_SHA:
                raise ValueError('The previous runtime DSO does not match its pin')
            rustc = cargo = None
        else:
            command = [args.cargo, 'build', '--locked', '--release', '-p', 'sshhs-server', '-p', 'sshhs-client']
            if args.offline:
                command.append('--offline')
            sp.run(command, cwd=ROOT / 'native', env=env, check=True)
            library = target / 'release/libsshhs_server.so'
            client_source = target / 'release/libsshhs_client.so'
            rustc = sp.check_output([os.environ.get('RUSTC', 'rustc'), '--version'], text=True).strip()
            cargo = sp.check_output([args.cargo, '--version'], text=True).strip()
        if ctypes.CDLL(str(library)).libsshHS_server_privsep_version() != 1:
            raise ValueError('The required native broker extension is missing')
        args.output.mkdir(parents=True, exist_ok=True)
        # Test-only client for multiple channels on one actual SSH connection.
        test_client = args.output / 'test-only/libsshhs_client.so.1'
        test_client.parent.mkdir(parents=True, exist_ok=True)
        if client_source.resolve() != test_client.resolve():
            shutil.copyfile(client_source, test_client)
        if not args.reuse_runtime:
            sp.run(['strip', '--strip-unneeded', test_client], check=True)
        test_client.chmod(0o644)
        os.utime(test_client, (EPOCH, EPOCH))
        destination = args.output / f'libsshhs-server1_{VERSION}_amd64.deb'
        name = temporary.enter_context(tempfile.TemporaryDirectory(prefix='hotstone-native-build-'))
        stage = Path(name) / 'package'
        sp.run(['dpkg-deb', '-R', original, stage], check=True)
        so = stage / 'usr/lib/x86_64-linux-gnu/libsshhs_server.so.1'
        shutil.copyfile(library, so)
        if not args.reuse_runtime:
            sp.run(['strip', '--strip-unneeded', so], check=True)
        control = stage / 'DEBIAN/control'
        text = control.read_text().replace('Version: 0.12.0~beta.3-1', 'Version: ' + VERSION)
        text = text.replace('Description: ', 'Description: Local HotStone broker preview: ', 1)
        text = text.replace('Depends: ', 'Pre-Depends: python3 (>= 3.11)\nDepends: ', 1)
        control.write_text(text)
        for script in ('preinst', 'prerm', 'postinst', 'postrm'):
            shutil.copyfile(ROOT / 'packaging/native-DEBIAN' / script, stage / 'DEBIAN' / script)
        (stage / 'DEBIAN/shlibs').write_text(f'libsshhs_server 1 libsshhs-server1 (>= {VERSION})\n')
        docs = stage / 'usr/share/doc/libsshhs-server1'
        (docs / 'HOTSTONE-LOCAL-PREVIEW.txt').write_text(
            'Local opt-in broker extension 1: events 52/53/54, Policy.flags bit 4.\n'
            'Neutral SSH identification. No upstream or official signing claim.\n'
            'Complete modified sources and pinned Cargo.lock are in source/native.\n'
            'Existing ABI 1 callers remain opt-out compatible.\n'
            'Package revision hotstone.2 guards live HotStone runtime replacement.\n'
            'Python Pre-Depends permits the guard before unpacking.\n'
            'Separate native transition marker; no automatic service restart.\n')
        changelog = (f'libsshhs ({VERSION}) unstable; urgency=medium\n\n'
                     '  * Guard native runtime replacement while HotStone is active.\n'
                     '  * Seal upgrade/downgrade transitions with a separate durable marker.\n'
                     '  * Runtime and test-client bytes unchanged from hotstone.1.\n'
                     '  * Original published package retained without changes.\n\n'
                     ' -- HotStone local preview <info@libsshhs.org>  Mon, 14 Dec 2026 00:00:00 +0000\n')
        (docs / 'changelog.Debian.gz').write_bytes(gzip.compress(changelog.encode(), mtime=0))
        files = sorted(p for p in stage.rglob('*') if p.is_file() and 'DEBIAN' not in p.relative_to(stage).parts)
        (stage / 'DEBIAN/md5sums').write_text(''.join(
            f'{hashlib.md5(p.read_bytes()).hexdigest()}  {p.relative_to(stage).as_posix()}\n' for p in files))
        for path in [*stage.rglob('*'), stage]:
            if path.is_symlink():
                raise ValueError('Unexpected link in the native runtime package')
            executable = path.parent.name == 'DEBIAN' and path.name in ('preinst', 'prerm', 'postinst', 'postrm')
            path.chmod(0o755 if path.is_dir() or executable else 0o644)
            os.utime(path, (EPOCH, EPOCH))
        if sha(so) != DSO_SHA or sha(test_client) != CLIENT_SHA:
            raise ValueError('This metadata-only revision requires the unchanged reviewed runtime bytes')
        sp.run(['dpkg-deb', '--root-owner-group', '--uniform-compression', '-Zxz', '--build', stage, destination],
               env=env, check=True)
        info = {'version': VERSION, 'sha256': sha(destination), 'dso_sha256': sha(so),
                'upstream_sha256': BASE_SHA, 'source_date_epoch': EPOCH,
                'rustc': rustc, 'cargo': cargo,
                'cargo_lock_sha256': sha(ROOT / 'native/Cargo.lock'),
                'source_manifest_sha256': sha(ROOT / 'native/SHA256SUMS'),
                'test_client_sha256': sha(test_client),
                'build_mode': 'pinned-runtime-repackaging' if args.reuse_runtime else 'source-rebuild',
                'runtime_rebuilt': not args.reuse_runtime,
                'runtime_matches_previous': True, 'previous_package': PREVIOUS,
                'previous_package_sha256': PREVIOUS_SHA,
                'maintainer_scripts_sha256': {script: sha(stage / 'DEBIAN' / script)
                    for script in ('preinst', 'prerm', 'postinst', 'postrm')},
                'root': False, 'signed_with_official_release_key': False}
    (args.output / 'native-build.json').write_text(json.dumps(info, indent=2) + '\n')
    print(json.dumps(info, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cargo', default='cargo')
    parser.add_argument('--target', type=Path, default=ROOT / 'native-target')
    parser.add_argument('--output', type=Path, default=ROOT / 'vendor')
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--reuse-runtime', action='store_true',
        help='Reuse the pinned hotstone.1 DSO and test client; only package metadata/guards change')
    build(parser.parse_args())
