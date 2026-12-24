#!/usr/bin/env python3
"""Build a reproducible Debian preview and self-checking offline bundle.

Does not install packages, sign artifacts, contact GitHub or run a system service.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
VERSION = '0.1.0~preview.12-5'
NATIVE = 'libsshhs-server1_0.12.0~beta.3+hotstone.3-1_amd64.deb'
NATIVE_SHA = 'a1ddbe438e69c8cc350625902be2028132c931ea2ffac3c23b2ecbc68f52044f'
EPOCH = int(datetime(2026, 12, 24, 0, 0, tzinfo=timezone.utc).timestamp())

def sha(path, name='sha256'):
    return hashlib.new(name, path.read_bytes()).hexdigest()

def copytree(source, target):
    shutil.copytree(source, target, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '*.pyo'))

def normalize(root):
    for path in sorted(root.rglob('*')) + [root]:
        if path.is_symlink():
            raise ValueError(f'Unexpected symlink in build tree: {path}')
        mode = 0o755 if path.is_dir() or path.suffix == '.sh' or path.parent.name == 'bin' else 0o644
        if path.name in ('postinst', 'postrm', 'preinst', 'prerm', 'hotstone-package-guard'):
            mode = 0o755
        path.chmod(mode)
        os.utime(path, (EPOCH, EPOCH))

def manifests(root):
    files = sorted(p for p in root.rglob('*') if p.is_file() and p.name not in ('SHA256SUMS', 'SHA512SUMS'))
    for algorithm, name in [('sha256', 'SHA256SUMS'), ('sha512', 'SHA512SUMS')]:
        (root / name).write_text(''.join(f'{sha(p, algorithm)}  {p.relative_to(root).as_posix()}\n' for p in files))

def build(output):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    package_root = output / 'package-root'
    bundle = output / f'hotstone-server-setup_{VERSION}_debian13-amd64'
    for directory in (package_root, bundle):
        if directory.exists():
            shutil.rmtree(directory)
        directory.mkdir()
    copytree(ROOT / 'src/hotstone-login', package_root / 'usr/lib/hotstone-login')
    copytree(ROOT / 'packaging/systemd', package_root / 'usr/lib/systemd')
    copytree(ROOT / 'packaging/sysusers.d', package_root / 'usr/lib/sysusers.d')
    copytree(ROOT / 'packaging/pam.d', package_root / 'etc/pam.d')
    copytree(ROOT / 'packaging/dpkg', package_root / 'etc/dpkg/dpkg.cfg.d')
    shutil.copy2(ROOT / 'packaging/hotstone-package-guard', package_root / 'usr/lib/hotstone-login/hotstone-package-guard')
    copytree(ROOT / 'packaging/bin', package_root / 'usr/bin')
    copytree(ROOT / 'packaging/DEBIAN', package_root / 'DEBIAN')
    documentation = package_root / 'usr/share/doc/hotstone-login'
    documentation.mkdir(parents=True)
    for filename in ('README.md', 'CHANGELOG.md', 'PROVENANCE.json'):
        shutil.copy2(ROOT / filename, documentation / filename)
    shutil.copy2(ROOT / 'docs/original-r8/copyright', documentation / 'copyright')
    control = (package_root / 'DEBIAN/control').read_text()
    if f'Version: {VERSION}\n' not in control:
        raise ValueError('Unexpected base version in Debian control file')
    (package_root / 'DEBIAN/control').write_text(control)
    regular = sorted(p for p in package_root.rglob('*') if p.is_file() and 'DEBIAN' not in p.relative_to(package_root).parts)
    (package_root / 'DEBIAN/md5sums').write_text(''.join(f'{sha(p, "md5")}  {p.relative_to(package_root).as_posix()}\n' for p in regular))
    normalize(package_root)
    app = bundle / f'hotstone-login_{VERSION}_amd64.deb'
    subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '--build', str(package_root), str(app)], check=True,
                   env={**os.environ, 'SOURCE_DATE_EPOCH': str(EPOCH)})
    if sha(ROOT / 'vendor' / NATIVE) != NATIVE_SHA:
        raise ValueError('Local native preview does not match the reviewed build')
    shutil.copy2(ROOT / 'vendor' / NATIVE, bundle / NATIVE)
    copytree(ROOT / 'vendor/rollback', bundle / 'rollback')
    for filename in ('select-language.py',):
        shutil.copy2(ROOT / 'scripts' / filename, bundle / filename)
    # These are generated from the same functions used on the installer screen.
    sys.path.insert(0, str(ROOT / 'src/hotstone-login'))
    from setup_guidance import key_script
    from setup_i18n import set_language
    from setup_windows import SESSION_FILE, session_source
    windows = bundle / 'client/windows'
    windows.mkdir(parents=True)
    (windows / SESSION_FILE).write_bytes(session_source().encode('ascii'))
    for platform in ('linux', 'macos'):
        directory = bundle / 'client' / platform
        directory.mkdir(parents=True)
        for language in ('de', 'en'):
            set_language(language)
            for create in (True, False):
                name = ('create-key-' if create else 'existing-key-') + language
                script = '#!/bin/sh\n' + key_script(platform, create) + '\n'
                (directory / (name + '.sh')).write_text(script, encoding='utf-8')
    (bundle / 'ui').mkdir()
    for filename in ('setup_ui.py', 'setup_i18n.py'):
        shutil.copy2(ROOT / 'src/hotstone-login' / filename, bundle / 'ui' / filename)
    for filename in ('README.md', 'CHANGELOG.md', 'PROVENANCE.json'):
        shutil.copy2(ROOT / filename, bundle / filename)
    packages = sorted(bundle.glob('*.deb')) + sorted((bundle / 'rollback').glob('*.deb'))
    hashes = ''.join(f'{sha(p)}  {p.relative_to(bundle).as_posix()}\n' for p in packages).rstrip()
    script = (ROOT / 'scripts/install.sh').read_text()
    if script.count('@PACKAGE_HASHES@') != 1:
        raise ValueError('Bootstrap must contain exactly one package manifest placeholder')
    (bundle / 'install.sh').write_text(script.replace('@PACKAGE_HASHES@', hashes))
    normalize(bundle)
    manifests(bundle)
    normalize(bundle)
    archive = output / (bundle.name + '.tar.gz')
    with archive.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=EPOCH) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for path in [bundle, *sorted(bundle.rglob('*'))]:
                info = tar.gettarinfo(str(path), arcname=str(path.relative_to(output)))
                info.uid = info.gid = 0
                info.uname = info.gname = 'root'
                info.mtime = EPOCH
                if path.is_file():
                    with path.open('rb') as stream:
                        tar.addfile(info, stream)
                else:
                    tar.addfile(info)
    result = {'version': VERSION, 'native_version': '0.12.0~beta.3+hotstone.3-1',
              'native_sha256': NATIVE_SHA, 'bundle': str(bundle),
              'deb_sha256': sha(app), 'tar_sha256': sha(archive), 'archive': str(archive),
              'source_date_epoch': EPOCH, 'signed': False,
              'publication': 'versioned installer and pinned Windows helper, separate from APT'}
    archive.with_name(archive.name + '.sha256').write_text(
        result['tar_sha256'] + '  ' + archive.name + '\n', encoding='ascii')
    (output / 'build-result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return result

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'dist')
    build(parser.parse_args().output)
