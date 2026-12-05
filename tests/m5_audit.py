"""P33/P66: inspect both local default proposals and scan diagnostics for synthetic secrets."""
import argparse
import getpass
import hashlib
import json
import os
import socket
import subprocess as sp
import sys
import tempfile
import time
import uuid
from pathlib import Path

from m3_host_identity import listening
from m4_parallel_exec import ROOT, child, sdk
from m5_forward import port
from sdk_paths import generate, m0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    # ssh-audit 3.3.0 binds its client-audit listener to all interfaces.
    # The fixture runs in a private namespace containing only loopback.
    assert {name for _, name in socket.if_nameindex()} == {"lo"}, "use a private network namespace"
    env = {**os.environ,"PYTHONPATH":str(args.wheel.resolve())}
    audit = [sys.executable, "-B", "-m", "ssh_audit", "-4", "-j", "--skip-rate-test", "-t", "5"]
    with tempfile.TemporaryDirectory(prefix=".hs-audit-", dir=Path.home()) as tmp:
        work = Path(tmp)
        marker = "HS-QA-" + uuid.uuid4().hex
        for key in ("host", "user", "other"):
            generate(work, key, "ssh-keygen")
        # A real encrypted test key is opened through the adapter's passphrase prompt.
        sp.run(["ssh-keygen","-p","-P","","-N",marker,"-f",work/"host"],capture_output=True,check=True)
        (work/"known").write_text("audit-peer " + (work/"host.pub").read_text())
        client = sdk("client",False)/"beispiel/client"
        server_lib = sdk("server",False)/"lib/libsshhs_server.so"
        p = port()
        server = [sys.executable, "-B", ROOT/"Server Bibliothek/beispiel/hotstone-testserver.py", "--library",server_lib,
                  "--public-key",work/"user.pub","--host-key",work/"host","--port",str(p),"--ask-passphrase"]
        diags = []
        with listening(server, work, passphrase=marker):
            cmd = ["ssh","-F","none","-vvv","-o","BatchMode=yes","-o","IdentitiesOnly=yes","-o","IdentityAgent=none",
                   "-o","HostKeyAlias=audit-peer","-o","GlobalKnownHostsFile=none","-o",f"UserKnownHostsFile={work/'known'}",
                   "-p",str(p)]
            wrong = sp.run([*cmd,"-i",work/"other","hotstone@127.0.0.1","hotstone-test"],capture_output=True,timeout=10, check=False)
            assert wrong.returncode != 0
            ok = sp.run([*cmd,"-i",work/"user","hotstone@127.0.0.1","hotstone-test"],capture_output=True,timeout=10,check=True)
            diags += [wrong.stderr,ok.stderr]
        conf = work / "sshd_config"
        conf.write_text(f"HostKey {work}/other\nAuthorizedKeysFile {work}/user.pub\nAllowUsers {getpass.getuser()}\n"
                        "AuthenticationMethods publickey\nPermitRootLogin no\nPermitUserRC no\nDisableForwarding yes\n"
                        "ForceCommand printf 'M1-OUT\\n'; exit 23\n")
        trace = work / "sshd.log"
        with trace.open("wb") as daemon_log, child(["/usr/sbin/sshd","-i","-ddd","-e","-f",conf],
                stdin=sp.PIPE,stdout=sp.PIPE,stderr=daemon_log) as daemon:
            peer = sp.run([client,getpass.getuser(),"hotstone-m1","stdio","other.pub.raw"],cwd=work,
                          env={**os.environ,"HS_M2":"1"},stdin=daemon.stdout,stdout=daemon.stdin,
                          stderr=sp.PIPE,timeout=12, check=False)
            assert peer.returncode == 23 and (work/"remote.stdout").read_bytes() == b"M1-OUT\n"
        server_diagnostics = trace.read_bytes()
        assert b"Accepted publickey" in server_diagnostics
        diags.extend([peer.stderr,server_diagnostics])
        with listening(server, work, passphrase=marker):
            result = sp.run([*audit,f"127.0.0.1:{p}"],env=env,capture_output=True,timeout=35, check=False)
            save(args.out/"Profil-Server.json",result.stdout, result.stderr)
        p = port()
        with child([*audit,"-c","-p",str(p)], env=env,stdout=sp.PIPE,stderr=sp.PIPE) as auditor:
            until = time.monotonic()+8
            while f"{p:04X} " not in Path("/proc/net/tcp").read_text():
                assert auditor.poll() is None and time.monotonic()<until
                time.sleep(.025)
            rejected = sp.run([client,"hotstone","hotstone-m1",str(p),"host.pub.raw"],cwd=work,
                              env={**os.environ,"HS_M2":"1"},capture_output=True,timeout=12, check=False)
            assert rejected.returncode != 0, rejected
            output,err = auditor.communicate(timeout=10)
            save(args.out/"Profil-Client.json",output,err)
            diags += [rejected.stderr,(work/"client.trace").read_bytes()]
        forbidden = [marker.encode(), b"-----BEGIN OPENSSH PRIVATE KEY-----", b"-----BEGIN PRIVATE KEY-----"]
        for name in ("user","other","host"):
            forbidden.extend((work/name).read_bytes().splitlines()[1:-1][:1])
        assert all(token not in blob for blob in diags for token in forbidden)
        selected = sorted({label + " " + line.decode(errors="replace").strip() for label, blob in
                           (("ssh -vvv",ok.stderr),("sshd -ddd",server_diagnostics)) for line in blob.splitlines()
                           if b"kex: algorithm:" in line or b"cipher:" in line and b"server->client" in line})
        (args.out/"Diagnose.txt").write_text("P33: valid login, refused identity, interrupted handshake; synthetic passphrase and private key markers absent.\n"
            + "\n".join(selected)+"\n", encoding="utf-8")
        print("P33/P66",m0.source_version(),args.wheel.name,hashlib.sha256(args.wheel.read_bytes()).hexdigest())


def save(path, data, err):
    try:
        obj=json.loads(data)
    except ValueError as exc:
        raise ValueError(f"No algorithm inventory: {err[:250]!r} {data[:300]!r}") from exc
    assert obj.get("kex") and obj.get("enc") and obj.get("key"), obj.keys()
    path.write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n",encoding="utf-8")


if __name__ == "__main__":
    main()
