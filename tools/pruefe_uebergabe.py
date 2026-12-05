"""Prüft die mit dem libsshHS-Übergabepaket ausgelieferten Dateien."""

import hashlib
import re
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "SHA256SUMS.txt"


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    try:
        lines = MANIFEST.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError) as error:
        print(f"Prüfliste konnte nicht gelesen werden: {error}", file=sys.stderr)
        return 1

    seen = set()
    errors = []
    for line_number, line in enumerate(lines, start=1):
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            errors.append(f"Zeile {line_number}: ungültiger Prüfeintrag")
            continue
        expected, name = match.groups()
        relative = PurePosixPath(name)
        if (relative.is_absolute() or ".." in relative.parts or "\\" in name
                or ":" in name or name in seen):
            errors.append(f"Zeile {line_number}: ungültiger oder doppelter Pfad {name}")
            continue
        seen.add(name)
        try:
            candidate = (ROOT / relative).resolve()
            candidate.relative_to(ROOT)
            actual = sha256_file(candidate)
        except (OSError, ValueError, RuntimeError) as error:
            errors.append(f"{name}: {error}")
            continue
        if actual != expected:
            errors.append(f"{name}: SHA-256 weicht vom Übergabestand ab")

    if not seen:
        errors.append("Die Prüfliste enthält keine Dateieinträge.")
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print(f"SHA-256 bestätigt für {len(seen)} Dateien des Übergabestands.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
