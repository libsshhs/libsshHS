"""Reconcile the M5 OpenSSH matrix, SFTP and login measurements against the delivered SDKs."""
import csv
import hashlib
import json
import re
import statistics
import zipfile
from pathlib import Path

import m0

ROOT = m0.ROOT
OUT = ROOT / "docs/m5"
RELEASE = m0.source_version()


def load(path):
    return json.loads(path.read_bytes())


def sdk_hash(platform, role):
    win = platform == "windows"
    lib = f"bin/sshhs_{role}.dll" if win else f"lib/libsshhs_{role}.so.1"
    folder = m0.ROLES[role]/"packages"/m0.sdk_milestone(RELEASE)/("windows-x64" if win else "linux-x64")
    return hashlib.sha256((folder/lib).read_bytes()).hexdigest()


def references():
    with (ROOT/"docs/planning/tables/Referenzlaeufe.csv").open(encoding="utf-8-sig",newline="") as stream:
        plan = list(csv.DictReader(stream,delimiter=";"))
    assert len(plan) == 30
    procedures = {1:"mlkem768x25519-sha256",2:"sntrup761x25519-sha512",4:"sntrup761x25519-sha512@openssh.com",8:"curve25519-sha256"}
    ciphers = {1:"chacha20-poly1305@openssh.com",2:"aes256-gcm@openssh.com"}
    with (OUT/"Referenzmatrix.csv").open("w",encoding="utf-8",newline="") as out:
        table = csv.writer(out,delimiter=";",lineterminator="\n")
        table.writerow(["Fall","HotStone-Rolle","HotStone-System","Gegenstelle","Archivstand","Programmversion","KEX","AEAD","Strict KEX","Austausche","Exitstatus","SHA256 HotStone","Beleg"])
        for case in plan:
            n = int(case["Lauf"][1:])
            platform = "windows" if case["HotStone-System"].startswith("Windows") else "linux"
            role = case["HotStone-Rolle"].lower()
            if n < 29:
                mode = "default" if n <= 12 else "pairs"
                path = Path("references")/f"{platform}-{case['Version']}-{mode}.log"
                lines = (OUT/path).read_text().splitlines()
                ver = lines[0].split()[1].rstrip(",")
                pair = "default default" if mode == "default" else case["Vorgegebenes Profil"].replace(" / "," ")
                assert f"{role} {sdk_hash(platform,role)}" in lines and lines[-1] == "Both roles passed."
                result = next(s for s in lines if s.startswith(f"{role} {pair} KEX ") and " RESULT 0 23 " in s
                              and (mode == "default" or int(s.split(" EXCHANGES ")[1].split()[0]) >= 2))
            else:
                other = "windows" if n == 29 else "linux"
                path = Path("references")/f"{other}-client-eigenverbund.log"
                lines = (OUT/path).read_text().splitlines()
                assert len(lines) == 2 and lines[0].split()[1:] == lines[1].split()[1:]
                result = next(s for s in lines if s.startswith(role+" "))
                ver = RELEASE
            found = re.search(r"KEX (\d+) C2S (\d+) S2C (\d+) STRICT 1 EXCHANGES (\d+) RESULT 0 23",result)
            assert found and found[2] == found[3]
            table.writerow([case["Lauf"],case["HotStone-Rolle"],case["HotStone-System"],case["Gegenstelle"],case["Version"],
                            ver,procedures[int(found[1])],ciphers[int(found[2])],"ja",found[4],23,sdk_hash(platform,role),path.as_posix()])


def de(value):
    return f"{value:.2f}".replace(".",",")


def spread(d):
    return f"{de(d['median'])} ({de(d['min'])}–{de(d['max'])})"


def windows_comparison(full, previous):
    pair = load(OUT / "SFTP-windows-gepaart.json")
    repeat = load(OUT / "SFTP-windows-wiederholung.json")
    beta1 = load(OUT / "SFTP-windows-beta1.json")
    for data in (pair, repeat):
        assert data["libraries_sha256"][RELEASE] == full["libraries_sha256"][RELEASE]
        assert data["file_sha256"] == full["file_sha256"]
    assert pair["libraries_sha256"]["0.11.0-dev.4"]["server"] == previous["libraries_sha256"]["0.11.0-dev.4"]["server"]
    def server(dataset, version, delay):
        return next(r for r in dataset["summary"] if (r["version"], r["role"], r["delay_ms"]) == (version, "server", delay))
    lines = ["", "## Wiederholung des Windows-Serveruploads", "",
             "Jede Reihe verwendet dasselbe Dateiabbild und dieselbe Blockgröße. Die erste Beta unterschritt beide historischen Uploadgrenzen. Im gepaarten Lauf wechselten sich dev.4 und beta.2 in umgekehrter Reihenfolge je Wiederholung ab. Die vollständige beta.2-Reihe wurde nach den instrumentierten Läufen auf demselben Rechner wiederholt. Beide vollständigen Reihen sind einzeln und zusammen ausgewiesen. Alle Durchsätze in MiB/s.", "",
             "| Wartezeit | Historische 80-%-Grenze | beta.1 | dev.4 gepaart | beta.2 gepaart | beta.2 vollständig | beta.2 Wiederholung | Median aller 14 vollständigen Uploads |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for delay in (0, 2):
        cap = server(previous, "0.11.0-dev.4", delay)["upload_mib_s"]["median"] * .8
        combined = [data["file_bytes"] / 2**20 * 1e9 / r["upload_ns"] for data in (full,repeat)
                    for r in data["rows"] if r["role"] == "server" and r["delay_ms"] == delay and r["repeat"] > 0]
        assert len(combined) == 14
        samples = [(beta1,"0.12.0-beta.1"), (pair,"0.11.0-dev.4"), (pair,RELEASE), (full,RELEASE), (repeat,RELEASE)]
        medians = [de(server(data,version,delay)["upload_mib_s"]["median"]) for data,version in samples]
        lines.append("| " + " | ".join([f"{delay} ms", de(cap), *medians, de(statistics.median(combined))]) + " |")
    lines.extend(["", "[Erste Beta](SFTP-windows-beta1.json) · [Gepaarte Einzelmessungen](SFTP-windows-gepaart.json) · [Erste vollständige Reihe](SFTP-windows.json) · [Wiederholung](SFTP-windows-wiederholung.json)", ""])
    return lines


def performance():
    base = load(ROOT/"docs/m4/SFTP-Leistungsmessung-2026-12-04.json")
    previous = load(ROOT/"docs/m4/SFTP-Paketpruefung-0.11.0-dev.4.json")["runs"]
    text = ["# P67 · Leistung des Betapakets", "",
            "Messstand vom 4. Dezember 2026 auf demselben AMD Ryzen 7 9800X3D. Die Rollen liefen nativ auf Windows 11 x64, in Ubuntu 24.04.5 oder in der privaten Debian-13.8-Paketinstallation. Die Plattformprotokolle enthalten sämtliche Einzelwerte und Prüfsummen.", "",
            "## SSH-Anmeldung", "",
            "Zeit in Millisekunden ab dem ersten SSH-Identifikationsbyte bis zum bestätigten Public-Key-Login. Je Paarung wurden ein Aufwärmlauf und 20 weitere Anmeldungen durchgeführt. Die Referenz ist OpenSSH 10.6p2 auf beiden Seiten. Für den HotStone-Client zählt die Bestätigung des Servers, für den HotStone-Server die Bestätigung des Clients. Die Rohdaten führen Startzeit, Schlüsselaustausch und Streuung separat.", "",
            "| HotStone-System | Rolle | p50 | p95 | Minimum–Maximum | Referenz-p95 | Budget | Ergebnis |",
            "|---|---|---:|---:|---:|---:|---:|---|"]
    for platform, label in (("linux","Ubuntu"),("windows","Windows")):
        report = load(OUT/f"Handshake-{platform}.json")
        for role,marker in (("client","server_auth_ns"),("server","client_auth_ns")):
            assert report["libraries"][role] == sdk_hash(platform,role)
            data = report["summary"]["hotstone-"+role][marker]
            ref = report["summary"]["openssh"][marker]["p95_ms"]
            budget = max(100,ref*2)
            result = "eingehalten" if data["p95_ms"] <= budget else "überschritten"
            text.append(f"| {label} | {role.capitalize()} | {de(data['p50_ms'])} | {de(data['p95_ms'])} | {de(data['min_ms'])}–{de(data['max_ms'])} | {de(ref)} | {de(budget)} | {result} |")
    text.extend(["","[Ubuntu-Rohdaten](Handshake-linux.json) · [Windows-Rohdaten](Handshake-windows.json) · [Messverfahren](../../tests/m5_handshake.py)","",
        "## SFTP", "",
        "Durchsatz in MiB/s als Median mit Minimum und Maximum aus sieben gewerteten Übertragungen je Richtung. Der Prozessspeicher ist die höchste gemessene Prozessspitze in MiB. Der Referenzwert für den Client und die Verzeichnisabbrüche stammt aus dev.3, für den korrigierten Server aus dev.4. Für beide Richtungen gelten mindestens 80 % des historischen Durchsatzes und für den Speicher höchstens 125 % der historischen Spitze. Verglichen wird vor dem Runden.", "",
        "| System | Rolle | Zusatzwartezeit | Upload | Download | M4 Upload / Download | Spitze | Ergebnis |",
        "|---|---|---:|---:|---:|---:|---:|---|"])
    cancels = []
    for platform,label,run,package in (("windows","Windows","m4-measure-native-windows","windows_sdk"),
            ("linux","Ubuntu","m4-measure-native-ubuntu","ubuntu_sdk"),("debian","Debian","m4-measure-debian-dev3","debian_after")):
        current = load(OUT/f"SFTP-{platform}.json")
        ref_client = next(r for r in base["runs"] if r["run"] == run)
        assert len(current["rows"]) == 74 and current["file_sha256"] == ref_client["file_sha256"] == previous[package]["file_sha256"]
        if platform != "debian":
            assert all(current["libraries_sha256"][RELEASE][r] == sdk_hash(platform,r) for r in ("server","client"))
        for sample in current["summary"]:
            role,delay = sample["role"],sample["delay_ms"]
            old = previous[package] if role == "server" else ref_client
            version = "0.11.0-dev.4" if role == "server" else "0.11.0-dev.3"
            ref = next(r for r in old["summary"] if (r["version"],r["role"],r["delay_ms"]) == (version,role,delay))
            peak = sample["peak_mib"]["max"]
            fail = ["Speicher"] if peak > 1.25*ref["peak_mib"]["max"] else []
            if role == "cancel":
                actual = sample["cancel_ms"]
                cap = 1.25*ref["cancel_ms"]["p95"]
                if actual["p95"] > cap:
                    fail.append("Latenz")
                cancels.append(f"| {label} | {delay} ms | {de(actual['median'])} | {de(actual['p95'])} | {de(actual['min'])}–{de(actual['max'])} | {de(cap)} | {de(peak)} | {', '.join(fail) or 'eingehalten'} |")
            else:
                for key,name in (("upload_mib_s","Upload"),("download_mib_s","Download")):
                    if sample[key]["median"] < .8*ref[key]["median"]:
                        fail.append(name)
                status = ", ".join(fail)+" außerhalb" if fail else "eingehalten"
                text.append(f"| {label} | {role.capitalize()} | {delay} ms | {spread(sample['upload_mib_s'])} | {spread(sample['download_mib_s'])} | {de(ref['upload_mib_s']['median'])} / {de(ref['download_mib_s']['median'])} | {de(peak)} | {status} |")
    text.extend(["","## Abbruch einer Verzeichnisauflistung","",
        "Je Profil wurden nach dem Aufwärmlauf 20 Abbrüche bei 1.536 Einträgen, vier ausstehenden Anfragen und einem Kanalfenster von 1.024 Byte gemessen. Die Zeitwerte stehen in Millisekunden. Das Budget beträgt 125 % des M4-p95 für dieselbe Plattform und Wartezeit.", "",
        "| System | Zusatzwartezeit | p50 | p95 | Minimum–Maximum | Budget | Spitze in MiB | Ergebnis |",
        "|---|---:|---:|---:|---:|---:|---:|---|",*cancels,"",
        "[Windows](SFTP-windows.json) · [Ubuntu](SFTP-linux.json) · [Debian nach Upgrade](SFTP-debian.json) · [Debian vor Upgrade](SFTP-debian-rc5.json) · [Messverfahren](../../tests/m4_sftp_measure.py)",""])
    text.extend(windows_comparison(load(OUT/"SFTP-windows.json"), previous["windows_sdk"]))
    (OUT/"Leistungsmessung.md").write_text("\n".join(text),encoding="utf-8")


def functional_results():
    logs = ROOT / "build/interactive"
    records = [f"libsshHS {RELEASE} | ABI 1 | 2026-12-04"]
    def collect(name, command, pattern, minimum=1):
        source = (logs / f"m5b2-{name}.log").read_text(encoding="utf-8-sig")
        lines = [line for line in source.splitlines() if re.match(pattern, line)]
        if len(lines) < minimum or "Traceback (most recent call last)" in source:
            raise ValueError(f"Incomplete test record: {name}")
        records.extend(["", f"[{name}] {command}", *lines])
    for platform, extra in (("linux", ""), ("windows", " --windows")):
        collect(f"core-{platform}", "cargo test --release --workspace --locked",
                r"test (result: ok\. [1-9]|.*(early_kex_packet|probes_require|negotiated_ping).* ok$)", 9)
        collect(f"build-{platform}", "python tools/m1_build.py", r"P35 (client|server).*OK$", 6)
        for name in ("m4_interactive", "m4_parallel_exec", "m4_account_sessions", "m4_sftp_accounts",
                     "m4_directory_cancel", "sftp_pipeline", "sftp_client", "sftp_subsystem"):
            role = "client" if name == "sftp_client" else "server"
            lib = f"bin/sshhs_{role}.dll" if extra else f"lib/libsshhs_{role}.so.1"
            if name in ("sftp_client", "sftp_subsystem"):
                base = m0.ROLES[role].relative_to(ROOT).as_posix() + f"/packages/m5/{RELEASE}/{platform}-x64/"
                subdir = "bin" if extra and role == "server" else "examples"
                script = "hotstone-sk-client.py" if role == "client" else "hotstone-testserver.py"
                opts = (extra if role == "client" else "") + f' --library "{base}{lib}" --driver "{base}{subdir}/{script}"'
            else:
                opts = extra + (" --file-operations" if name == "m4_sftp_accounts" else "")
            collect(f"{name}-{platform}", f"python -B tests/{name}.py{opts}", r"(P\d+|A09|TXT-SFTP)")
        collect(f"instrumentiert-{platform}", "python -B tools/sanitizer_korpus.py --output <Prüfbuild> --seconds 300",
                r"P6[345] .* (Done \d+ runs in \d+ second\(s\)|runs=\d+, 32 fixture seeds, RSS limit 512 MiB)$", 6)
    roots = {r: m0.ROLES[r].relative_to(ROOT).as_posix() + f"/packages/m5/{RELEASE}/linux-x64/lib/libsshhs_{r}.so.1"
             for r in ("server", "client")}
    server = f' --library "{roots["server"]}"'
    for name, options, pattern, count in (
            ("m5_forward", "", r"HotStone (client|server)", 8), ("m5_agents", "", r"P(59|61)", 2),
            ("m5_agent_protocol", "", r"P60", 1), ("tcp_forward", server, r"TXT-FWD", 2),
            ("agent_forward", server + f' --client-library "{roots["client"]}"', r"TXT-AGENT", 2)):
        collect(name + "-linux", f"python -B tests/{name}.py{options}", pattern, count)
    collect("windows-endpoints", "python -B tests/m5_windows_endpoints.py", r"HotStone|P58", 3)
    collect("winsshd", "python -B tests/m5_winsshd.py --sshd <OpenSSH-Win64>/sshd.exe", r"P32|HotStone", 3)
    collect("dropbear", "python3 -B tests/m5_dropbear.py --source build/m5/tools/dropbear_2025.89.orig.tar.bz2",
            r"P32|client KEX|server KEX", 3)
    for suffix, version, out in (("33","3.3.0","docs/m5/profile-3.3"), ("39","3.9.0","docs/m5")):
        collect(f"profil{suffix}", f"python3 -B tests/m5_audit.py --wheel build/m5/tools/ssh_audit-{version}-py3-none-any.whl --out {out}",
                r"P33/P66")
    collect("upgrade", f"sh tests/debian_sftp_upgrade.sh <Debian-13.8-Rootfs> {RELEASE} build/m5/debian-b2 --full",
            r"Candidate ZIP|Debian 13|OpenSSH_10|7 upgraded|[^ ]+ 0\.12\.0~beta\.2-1 installed$|P2[34]|PASS:", 16)
    (OUT / "Funktionspruefung.log").write_text("\n".join(records) + "\n", encoding="utf-8")


def delivery():
    sdk = ROOT / "output/sdk" / RELEASE
    header = (ROOT / "include/libsshHS.h").read_bytes()
    archives = []
    for line in (sdk / "SHA256SUMS").read_text().splitlines():
        expected, filename = line.split("  ", 1)
        path = sdk / filename
        role = "server" if "-server-" in filename else "client"
        windows = "-windows-x64" in filename
        member = f"bin/sshhs_{role}.dll" if windows else f"lib/libsshhs_{role}.so.1"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected
        with zipfile.ZipFile(path) as archive:
            assert archive.testzip() is None and archive.read("include/libsshHS.h") == header
            assert hashlib.sha256(archive.read(member)).hexdigest() == sdk_hash("windows" if windows else "linux", role)
        archives.append(path)
    assert len(archives) == 4
    deb = ROOT / f"docs/debian-13-amd64/libsshHS-{RELEASE}-Debian-13-amd64.zip"
    sources = ROOT / f"output/verification/{RELEASE}/libsshHS-{RELEASE}-Pruefquellen.zip"
    for path in (deb, sources):
        with zipfile.ZipFile(path) as archive:
            assert archive.testzip() is None
            checked = set()
            for record in archive.read("SHA256SUMS").decode().splitlines():
                digest, name = record.split("  ", 1)
                data = archive.read(name)
                assert name not in checked and hashlib.sha256(data).hexdigest() == digest
                if path == sources:
                    assert data == (ROOT / name).read_bytes(), name
                checked.add(name)
            assert checked == set(archive.namelist()) - {"SHA256SUMS"}
            if path == deb:
                assert len(checked) == 7 and all(name.endswith(".deb") for name in checked)
            else:
                assert {"core/src/transport.rs", "include/libsshHS.h", "Cargo.lock", "tests/m5_winsshd.py"} <= checked
        archives.append(path)
    digest = hashlib.sha256(deb.read_bytes()).hexdigest()
    apt = (OUT / "Funktionspruefung.log").read_text(encoding="utf-8")
    assert "Candidate ZIP SHA-256 " + digest in apt
    install = (ROOT / "build/interactive/m5b2-upgrade.log").read_text(encoding="utf-8-sig")
    for version, filename in ((RELEASE, "SFTP-debian.json"), ("0.10.0-rc.5", "SFTP-debian-rc5.json")):
        run = load(OUT / filename)
        assert {r["version"] for r in run["rows"]} == {version}
        for role, value in run["libraries_sha256"][version].items():
            assert f"{value}  /usr/lib/x86_64-linux-gnu/libsshhs_{role}.so.1" in install
        assert f"{run['server_examples_sha256'][version]}  /usr/bin/hotstone-testserver" in install
    rows = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(ROOT).as_posix()}" for p in archives]
    (OUT / "SHA256SUMS").write_text("\n".join(rows) + "\n", encoding="ascii", newline="\n")


if __name__ == "__main__":
    references()
    performance()
    functional_results()
    delivery()
