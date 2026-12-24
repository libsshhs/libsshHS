#!/usr/bin/env python3
"""Build the explicitly local native extension; never overwrite a release asset.

Revision hotstone.3 rebuilds the runtime from the frozen Preview 12-2 native
tree (pinned SHA256SUMS and Cargo.lock) plus exactly docs/native-f01.patch, which
accepts the empty terminal name OpenSSH sends when TERM is unset (F-01).
The source build requires Rust/Cargo 1.100.1, Debian 13 amd64, gcc, libssl-dev,
pkg-config, binutils and dpkg-deb. --offline uses an existing Cargo cache. Path
prefixes are remapped so the bytes do not depend on the build directory.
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
VERSION = '0.12.0~beta.3+hotstone.3-1'
BASE = 'libsshhs-server1_0.12.0~beta.3-1_amd64.deb'
BASE_SHA = 'fc0be1155a9636a6c39e0cf6af84088591ab4882b71760ad7f32bbbeb290d2d8'
PREVIOUS = 'libsshhs-server1_0.12.0~beta.3+hotstone.2-1_amd64.deb'
PREVIOUS_SHA = '9dc47559c0052c905ed6a51a45bb80537ef8f9650c5114b57730c74ddec7bbdb'
PREVIOUS_DSO_SHA = '778b6dbbff82fe2f34f8136260c6c2f672ed67b62d2510ce688e874b520936d1'
FROZEN_LOCK_SHA = '7fba307bb41c065fcb60928938b50b5be0059246ad06cd794f7e3b38123c6ccc'
FROZEN_MANIFEST_SHA = 'fa52b82636fe9eeafdda68c43bb430e96067b231cb0e05b84f71a0cc37b53430'
PATCH = 'docs/native-f01.patch'
PATCH_SHA = 'c4bed8768c1ad92d07f6e7aa8d22a40131d63f1265acf0c3f62bed121a638d59'
# Reproduced bit for bit by two independent builds on Debian 13 (Rust 1.100.1).
DSO_SHA = 'e01706fb2d6dc5f2545a578f261ae69b7c76503f8c2888a425e904644818f110'
CLIENT_SHA = 'fd44df375db4d2bd339fb9ad5cb0ad81639fbcef800bcc754c929e94f0272571'
EPOCH = 1797292800


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frozen_source(args):
    source = getattr(args, "source", None)
    if source is None:
        source = ROOT.parents[1] / 'HotStone-Linux-Setup-Preview12-2/source/native'
    source = source.resolve()
    manifest = source / 'SHA256SUMS'
    if (not manifest.is_file() or sha(manifest) != FROZEN_MANIFEST_SHA
            or sha(source / 'Cargo.lock') != FROZEN_LOCK_SHA):
        raise ValueError('Pass --source with the unmodified Preview 12-2 native tree.')
    sp.run(['sha256sum', '--quiet', '--strict', '-c', 'SHA256SUMS'], cwd=source, check=True)
    if sha(ROOT / PATCH) != PATCH_SHA:
        raise ValueError('The reviewed F-01 patch was changed')
    return source


def build(args):
    # This package number names a runtime rebuilt from the frozen tree plus F-01.
    source = frozen_source(args)
    original = ROOT / 'vendor' / BASE
    if sha(original) != BASE_SHA:
        raise ValueError('The immutable upstream baseline was changed')
    previous = ROOT / 'vendor' / PREVIOUS
    if sha(previous) != PREVIOUS_SHA:
        raise ValueError('The previous hotstone.2 package was changed')
    with ExitStack() as temporary:
        target = args.target.resolve()
        work = Path(temporary.enter_context(tempfile.TemporaryDirectory(prefix='hotstone-native-source-')))
        tree = work / 'native'
        shutil.copytree(source, tree)
        sp.run(['patch', '-p1', '--forward', '--batch', '-i', str(ROOT / PATCH)], cwd=tree, check=True)
        cargo_home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')).resolve()
        env = {**os.environ, 'SOURCE_DATE_EPOCH': str(EPOCH), 'CARGO_TARGET_DIR': str(target),
               'RUSTFLAGS': ('-C link-arg=-Wl,-z,relro,-z,now -C debuginfo=0'
                             f' --remap-path-prefix={tree}=/build/native'
                             f' --remap-path-prefix={cargo_home}=/cargo')}
        command = [args.cargo, 'build', '--locked', '--release', '-p', 'sshhs-server', '-p', 'sshhs-client']
        if args.offline:
            command.append('--offline')
        sp.run(command, cwd=tree, env=env, check=True)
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
        sp.run(['strip', '--strip-unneeded', test_client], check=True)
        test_client.chmod(0o644)
        os.utime(test_client, (EPOCH, EPOCH))
        destination = args.output / f'libsshhs-server1_{VERSION}_amd64.deb'
        name = temporary.enter_context(tempfile.TemporaryDirectory(prefix='hotstone-native-build-'))
        stage = Path(name) / 'package'
        sp.run(['dpkg-deb', '-R', original, stage], check=True)
        so = stage / 'usr/lib/x86_64-linux-gnu/libsshhs_server.so.1'
        shutil.copyfile(library, so)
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
            'Package revision hotstone.3 accepts an empty PTY terminal name (F-01).\n'
            'Python Pre-Depends permits the guard before unpacking.\n'
            'Separate native transition marker; no automatic service restart.\n')
        changelog = (f'libsshhs ({VERSION}) unstable; urgency=medium\n\n'
                     '  * Accept the empty terminal name in pty-req, as OpenSSH sshd does (F-01).\n'
                     '  * Rebuilt from the frozen Preview 12-2 tree plus docs/native-f01.patch.\n'
                     '  * Guards and transition marker unchanged from hotstone.2.\n\n'
                     ' -- HotStone local preview <info@libsshhs.org>  Wed, 16 Dec 2026 00:00:00 +0000\n')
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
        measured = {'dso_sha256': sha(so), 'test_client_sha256': sha(test_client)}
        if sha(so) == PREVIOUS_DSO_SHA:
            raise ValueError('The F-01 patch did not change the runtime')
        if (DSO_SHA, CLIENT_SHA) != (None, None) and (sha(so), sha(test_client)) != (DSO_SHA, CLIENT_SHA):
            raise ValueError('Rebuilt runtime differs from the reviewed hotstone.3 bytes: ' + json.dumps(measured))
        sp.run(['dpkg-deb', '--root-owner-group', '--uniform-compression', '-Zxz', '--build', stage, destination],
               env=env, check=True)
        info = {'version': VERSION, 'sha256': sha(destination), 'dso_sha256': sha(so),
                'upstream_sha256': BASE_SHA, 'source_date_epoch': EPOCH,
                'rustc': rustc, 'cargo': cargo,
                'cargo_lock_sha256': sha(source / 'Cargo.lock'),
                'source_manifest_sha256': sha(source / 'SHA256SUMS'),
                'patch': PATCH, 'patch_sha256': PATCH_SHA,
                'test_client_sha256': sha(test_client),
                'build_mode': 'source-rebuild-frozen-tree-plus-f01',
                'runtime_rebuilt': True, 'runtime_pinned': DSO_SHA is not None,
                'runtime_matches_previous': False, 'previous_package': PREVIOUS,
                'previous_package_sha256': PREVIOUS_SHA,
                'maintainer_scripts_sha256': {script: sha(stage / 'DEBIAN' / script)
                    for script in ('preinst', 'prerm', 'postinst', 'postrm')},
                'root': False, 'signed_with_official_release_key': False}
    (args.output / 'native-build.json').write_text(json.dumps(info, indent=2) + '\n')
    print(json.dumps(info, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, help='Unmodified Preview 12-2 native tree')
    parser.add_argument('--cargo', default='cargo')
    parser.add_argument('--target', type=Path, default=ROOT / 'native-target')
    parser.add_argument('--output', type=Path, default=ROOT / 'vendor')
    parser.add_argument('--offline', action='store_true')
    build(parser.parse_args())
