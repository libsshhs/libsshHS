"""Reconcile P66/P67 for the frozen beta.2 delivery from the individual observations."""
import csv
import hashlib
import json
import math
import re
import shutil
import statistics
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import m5_nachweise as evidence
from m4_sftp_measure import summarize
from m5_nachweise import OUT, ROOT, sdk_hash

BETA = "0.12.0-beta.2"
OLD = "0.11.0-dev.4"
RESULTS = OUT / "acceptance"


def load(path):
    return json.loads(path.read_bytes())


def delivery():
    with tempfile.TemporaryDirectory(prefix="m5-evidence-") as temp:
        copy = Path(temp) / "m5"
        shutil.copytree(OUT, copy, ignore=shutil.ignore_patterns("acceptance"))
        with patch.object(evidence, "OUT", copy):
            evidence.references()
            evidence.performance()
            evidence.functional_results()
            evidence.delivery()
        for name in ("SHA256SUMS", "Referenzmatrix.csv", "Leistungsmessung.md", "Funktionspruefung.log"):
            assert (copy / name).read_text(encoding="utf-8") == (OUT / name).read_text(encoding="utf-8"), name
    print("M5 delivery: all six archives, four SDK headers and role binaries, seven Debian packages, frozen source files and original reports verified.")


def profiles():
    versions = {
        "3.3.0": (OUT / "profile-3.3", "8d2b22b7bb7c20c9d84452c9f13408015ec76eb025379cc70335e5315e4378d6"),
        "3.9.0": (OUT, "3dad48d4678e0de31f6332cc7674f9d7dd1805f86babf3796f41c2fd879cb812"),
    }
    for version, (previous, expected_hash) in versions.items():
        wheel = ROOT / f"build/m5/tools/ssh_audit-{version}-py3-none-any.whl"
        assert hashlib.sha256(wheel.read_bytes()).hexdigest() == expected_hash
        for role, marker in (("Client", "kex-strict-c"), ("Server", "kex-strict-s")):
            name = f"Profil-{role}.json"
            original, fresh = load(previous / name), load(RESULTS / f"profile-{version}" / name)
            if role == "Server":
                for data in (original, fresh):
                    assert re.fullmatch(r"127\.0\.0\.1:[0-9]+", data.pop("target"))
            assert original == fresh and fresh["banner"]["software"] == "HotStone_0.12.0_beta.2"
            assert not fresh["cves"]
            proposals = [entry["algorithm"] for entry in fresh["kex"]]
            assert proposals[:4] == ["mlkem768x25519-sha256", "sntrup761x25519-sha512",
                                     "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]
            assert marker in proposals and marker + "-v00@openssh.com" in proposals
            found = [(group, alg["algorithm"], level, note) for group in ("kex", "enc", "key", "mac")
                     for alg in fresh[group] for level in ("fail", "warn") for note in alg["notes"].get(level, [])]
            allowed = [("kex", marker, "fail", "using unknown algorithm")]
            if version == "3.9.0":
                allowed.append(("kex", "curve25519-sha256", "warn", "does not provide protection against post-quantum attacks"))
            assert sorted(found) == sorted(allowed), found
            print(f"P66 {version} {role}: 1 fail, {len(found) - 1} warn; all other profile fields match first run.")
    with (OUT / "Referenzmatrix.csv").open(encoding="utf-8-sig", newline="") as stream:
        matrix = list(csv.DictReader(stream, delimiter=";"))
    assert [r["Fall"] for r in matrix] == [f"L{i:02}" for i in range(1, 31)]
    assert all(r["Strict KEX"] == "ja" and r["Exitstatus"] == "23" for r in matrix)
    assert all(r["KEX"].startswith(("mlkem", "sntrup")) for r in matrix[:12])
    for platform in ("Linux", "Windows"):
        lines = (RESULTS / f"P66-{platform}-OpenSSH.log").read_text(encoding="utf-8-sig").splitlines()
        assert lines[-1] == "Both roles passed."
        for role in ("client", "server"):
            assert f"{role} {sdk_hash(platform.lower(), role)}" in lines
            common = f"{role} curve25519-sha256 aes256-gcm@openssh.com "
            assert common + "KEX 0 C2S 0 S2C 0 STRICT 0 EXCHANGES 0 RESULT -4 0 0 stdout bytes" in lines
            assert common + "KEX 8 C2S 2 S2C 2 STRICT 1 EXCHANGES 1 RESULT 0 23 7 stdout bytes" in lines
    strict = (RESULTS / "P66-Linux-Strict-Pflicht.log").read_text(encoding="utf-8-sig").splitlines()
    assert strict[-1] == "Both roles passed."
    for role in ("client", "server"):
        assert f"archived M1 {role} optional False KEX 0 C2S 0 S2C 0 STRICT 0 EXCHANGES 0 RESULT -4 0" in strict
        assert f"archived M1 {role} optional True KEX 8 C2S 2 S2C 2 STRICT 0 EXCHANGES 1 RESULT 0 23" in strict
    print("P32/P66/P71: 30/30 strict, 12/12 default hybrid; classical fallback and mandatory PQ checked in both roles on both SDK platforms.")
    print("P66 Linux: both packaged roles rejected the M1 peer without Strict KEX by default.")


def samples(run):
    summary = summarize(run["rows"], run["file_bytes"])
    assert summary == run["summary"]
    return {(r["version"], r["role"], r["delay_ms"]): r for r in summary}


def outside(row, reference):
    problems = []
    if row["peak_mib"]["max"] > 1.25 * reference["peak_mib"]["max"]:
        problems.append("peak")
    if row["role"] == "cancel":
        if row["cancel_ms"]["p95"] > 1.25 * reference["cancel_ms"]["p95"]:
            problems.append("cancel")
    else:
        for field in ("upload_mib_s", "download_mib_s"):
            if row[field]["median"] < .8 * reference[field]["median"]:
                problems.append(field)
    return problems


def transfers():
    old = OUT.parent / "m4"
    dev3 = {r["run"]: r for r in load(old / "SFTP-Leistungsmessung-2026-12-04.json")["runs"]}
    dev4 = load(old / "SFTP-Paketpruefung-0.11.0-dev.4.json")["runs"]
    deviations = []
    for platform, run, package in (("windows", "native-windows", "windows_sdk"),
                                   ("linux", "native-ubuntu", "ubuntu_sdk"), ("debian", "debian-dev3", "debian_after")):
        baseline = {**samples(dev3["m4-measure-" + run]), **samples(dev4[package])}
        current = samples(load(OUT / f"SFTP-{platform}.json"))
        assert set(current) == {(BETA, role, delay) for role in ("server", "client", "cancel") for delay in (0, 2)}
        for (_, role, delay), row in current.items():
            assert row["n"] == (20 if role == "cancel" else 7)
            reference = baseline[(OLD if role == "server" else "0.11.0-dev.3", role, delay)]
            deviations.extend((platform, role, delay, field) for field in outside(row, reference))
    assert deviations == [("windows", "server", 0, "upload_mib_s")], deviations
    print("P67 original series: 12 transfer and 6 cancellation profiles; only Windows server upload at 0 ms below historical limit.")
    windows = dev4["windows_sdk"]
    baseline = samples(windows)
    full = load(OUT / "SFTP-windows.json")
    combined = []
    for i, order in enumerate(((OLD, BETA), (BETA, OLD), (OLD, BETA)), 1):
        run = load(RESULTS / f"P67-Windows-Paar-{i}.json")
        for field in ("platform", "cpu", "native_python", "server_peer", "file_sha256", "file_bytes", "block_bytes",
                      "transfer_depth", "warmup_repeat"):
            assert run[field] == windows[field] == full[field], field
        for version, ref in ((OLD, windows), (BETA, full)):
            for field in ("libraries_sha256", "server_examples_sha256"):
                assert run[field][version] == ref[field][version]
        cases = [(v, "server", delay) for v in order for delay in (0, 2)]
        expected = [(v, role, d, r) for r in range(8) for v, role, d in (reversed(cases) if r % 2 else cases)]
        assert [(r["version"], r["role"], r["delay_ms"], r["repeat"]) for r in run["rows"]] == expected
        for (_, role, delay), row in samples(run).items():
            assert not outside(row, baseline[OLD, role, delay]), (i, row)
        combined.extend(run["rows"])
    for row in summarize(combined, full["file_bytes"]):
        assert row["n"] == 21 and not outside(row, baseline[OLD, "server", row["delay_ms"]])
        print(f"P67 Windows {row['version']} {row['delay_ms']} ms n=21: "
              f"up {row['upload_mib_s']['median']:.3f}, down {row['download_mib_s']['median']:.3f} MiB/s, "
              f"peak {row['peak_mib']['max']:.3f} MiB.")
    ariane = load(OUT / "SFTP-ariane.json")
    assert ariane["hostname"].split(".")[0] == "ariane-1-de-dev-sax"
    target = samples(ariane)
    for delay in (0, 2):
        current, previous = (target[v, "server", delay] for v in (BETA, OLD))
        assert current["n"] == previous["n"] == 7 and not outside(current, previous)
    print("P67 ariane: 28 measured round trips; both directions and memory within limits.")


def logins():
    for platform in ("Linux", "Windows"):
        default = load(OUT / f"Handshake-{platform.lower()}.json")
        classical = load(RESULTS / f"P67-M1-{platform}.json")
        assert default["version"] == BETA and default["reference"] == classical["reference"]
        for role, field in (("client", "server_auth_ns"), ("server", "client_auth_ns")):
            key = field[:-3] + "_ms"
            assert classical["libraries"][BETA][role]["library_sha256"] == default["libraries"][role]
            for report, cases in ((default, (("hotstone-" + role, role), ("openssh", "reference"))),
                                  (classical, (("0.2.0", role), (BETA, role), ("OpenSSH", "reference")))):
                p95 = {}
                for case, direction in cases:
                    if report is default:
                        rows = [r for r in report["rows"] if r["case"] == case]
                        published = report["summary"][case][field]
                        med, tail = published["p50_ms"], published["p95_ms"]
                    else:
                        side = role if direction == role else "openssh"
                        rows = [r for r in report["rows"] if (r["version"], r["role"]) == (case, side)]
                        published = next(r for r in report["summary"] if (r["version"], r["role"]) == (case, side))[key]
                        med, tail = published["p50"], published["p95"]
                    assert sorted(r["repeat"] for r in rows) == list(range(21))
                    values = sorted(r[field] / 1e6 for r in rows if r["repeat"])
                    assert statistics.median(values) == med and values[math.ceil(.95 * len(values)) - 1] == tail
                    p95[case] = tail
                candidate, control = ("hotstone-" + role, "openssh") if report is default else (BETA, "OpenSSH")
                assert p95[candidate] <= max(100, 2 * p95[control])
            print(f"P67 {platform} {role}: default and classical login p95 within reference budgets.")


if __name__ == "__main__":
    delivery()
    profiles()
    transfers()
    logins()
