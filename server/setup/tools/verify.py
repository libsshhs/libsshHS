#!/usr/bin/env python3
"""Run the final local suite and bind its evidence to the exact source and build."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import unittest
from contextlib import redirect_stdout, redirect_stderr

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / 'test-results'

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def flatten(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from flatten(test)
        else:
            yield test

def main():
    RESULTS.mkdir(exist_ok=True)
    started = time.monotonic()
    record = {'started_at_utc': datetime.now(timezone.utc).isoformat(),
              'environment': {'uid': os.getuid(), 'python': platform.python_version(),
                              'kernel': platform.release(), 'machine': platform.machine(),
                              'systemd_booted': Path('/run/systemd/system').is_dir()},
              'build': json.loads((ROOT / 'dist/build-result.json').read_text()),
              'source_sha256': {str(p.relative_to(ROOT)): sha(p) for base in ('src', 'scripts', 'packaging', 'tools', 'tests', 'native')
                                for p in sorted((ROOT / base).rglob('*'))
                                if p.is_file() and '__pycache__' not in p.parts and p.suffix not in ('.pyc', '.pyo')}}
    suite = unittest.defaultTestLoader.discover(str(ROOT / 'tests'))
    record['test_inventory'] = dict(sorted(Counter(test.__class__.__module__ for test in flatten(suite)).items()))
    with (RESULTS / 'unit-tests.txt').open('w', encoding='utf-8') as stream, redirect_stdout(stream), redirect_stderr(stream):
        runner = unittest.TextTestRunner(stream=stream, verbosity=2, failfast=True)
        result = runner.run(suite)
    record['unit_tests'] = {'run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
                            'skipped': len(result.skipped), 'successful': result.wasSuccessful(),
                            'passed': result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped),
                            'skip_details': [{'test': case.id(), 'reason': reason} for case, reason in result.skipped],
                            'log': 'unit-tests.txt'}
    if result.wasSuccessful():
        smoke = subprocess.run([sys.executable, str(ROOT / 'tools/native_smoke.py')], cwd=ROOT, capture_output=True, text=True)
        record['native_smoke_returncode'] = smoke.returncode
        record['native_smoke_summary'] = smoke.stdout.strip()
        if smoke.returncode:
            record['native_smoke_error'] = smoke.stderr
        record['native_smoke'] = json.loads((RESULTS / 'native-smoke.json').read_text())
        if not smoke.returncode:
            broker = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/privsep_smoke.py')], cwd=ROOT, capture_output=True, text=True)
            (RESULTS / 'privsep-smoke.txt').write_text(broker.stdout + broker.stderr)
            record['privsep_smoke_returncode'] = broker.returncode
            if not broker.returncode:
                record['privsep_smoke'] = json.loads((RESULTS / 'privsep-smoke.json').read_text())
            if not broker.returncode:
                listener = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/managed_listener_smoke.py')],
                    cwd=ROOT, capture_output=True, text=True)
                (RESULTS / 'managed-listener-smoke.txt').write_text(listener.stdout + listener.stderr)
                record['managed_listener_smoke_returncode'] = listener.returncode
                if not listener.returncode:
                    record['managed_listener_smoke'] = json.loads((RESULTS / 'managed-listener-smoke.json').read_text())
                    admission = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/admission_smoke.py')],
                        cwd=ROOT, capture_output=True, text=True)
                    (RESULTS / 'admission-smoke.txt').write_text(admission.stdout + admission.stderr)
                    record['admission_smoke_returncode'] = admission.returncode
                    if not admission.returncode:
                        record['admission_smoke'] = json.loads((RESULTS / 'admission-smoke.json').read_text())
    else:
        record['native_smoke_returncode'] = None
    passed = (result.wasSuccessful() and record.get('native_smoke_returncode') == 0
              and record.get('privsep_smoke_returncode') == 0
              and record.get('managed_listener_smoke_returncode') == 0
              and record.get('admission_smoke_returncode') == 0)
    record['status'] = ('passed_with_skips' if result.skipped else 'passed') if passed else 'failed'
    record['finished_at_utc'] = datetime.now(timezone.utc).isoformat()
    record['duration_seconds'] = round(time.monotonic() - started, 3)
    record['limits'] = ['No privileged package installation or real account creation',
                        'No booted systemd service migration, timeout or reboot acceptance test',
                        'No native Windows PowerShell or macOS execution',
                        'Native SSH/PTY/SFTP tests did run on loopback with the real library']
    (RESULTS / 'verification.json').write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({key: record[key] for key in ('status', 'unit_tests', 'test_inventory', 'duration_seconds')}, indent=2))
    if not passed:
        print((RESULTS / 'unit-tests.txt').read_text()[-8000:])
    return 0 if passed else 1

if __name__ == '__main__':
    sys.exit(main())
