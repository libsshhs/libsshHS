"""P32. Both Linux SDK roles against a pinned Dropbear source release on loopback."""
import argparse
import getpass
import hashlib
import os
import subprocess as sp
import tarfile
import tempfile
from pathlib import Path

from m4_parallel_exec import child, sdk
from m5_forward import port, wait_for
from sdk_paths import generate, m0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    digest = hashlib.sha256(args.source.read_bytes()).hexdigest()
    assert digest == "0d1f7ca711cfc336dc8a85e672cab9cfd8223a02fe2da0a4a7aeb58c9e113634"
    with tempfile.TemporaryDirectory(prefix=".hs-dropbear-",dir=Path.home()) as tmp:
        work = Path(tmp)
        with tarfile.open(args.source) as archive:
            archive.extractall(work,filter="data")
        src = work/"dropbear-2025.89"
        with (work/"build.log").open("wb") as log:
            sp.run([src/"configure","--disable-zlib"],cwd=src,stdout=log,check=True)
            sp.run(["make","-j4","PROGRAMS=dropbear dbclient dropbearconvert"],cwd=src,stdout=log,check=True)
        version = sp.run([src/"dropbear","-V"],capture_output=True,check=True,text=True).stderr.strip()
        env = dict(os.environ, HOME=str(work), HS_M2="1")
        env.pop("SSH_AUTH_SOCK", None)
        for name in ("host", "user"):
            generate(work,name,"ssh-keygen")
            sp.run([src/"dropbearconvert","openssh","dropbear",work/name,work/(name+".db")],check=True,capture_output=True)
        keys = work/"keys"
        keys.mkdir(mode=0o700)
        (keys/"authorized_keys").write_bytes((work/"user.pub").read_bytes())
        (keys/"authorized_keys").chmod(0o600)
        p = port()
        forced = "printf 'M1-OUT\\n'; printf 'M1-ERR\\n' >&2; exit 23"
        cmd = [src/"dropbear","-F","-E","-m","-s","-w","-j","-k","-D",keys,"-r",work/"host.db",
               "-c",forced,"-p",f"127.0.0.1:{p}","-P",work/"pid"]
        with child(cmd,cwd=work,stderr=sp.PIPE) as daemon:
            wait_for((work/"pid").is_file,daemon)
            result = sp.run([sdk("client",False)/"beispiel/client",getpass.getuser(),"hotstone-m1",str(p),"host.pub.raw"],
                            cwd=work,env=env,capture_output=True,timeout=10, check=False)
            assert result.returncode == 23 and (work/"remote.stdout").read_bytes() == b"M1-OUT\n" and (work/"remote.stderr").read_bytes() == b"M1-ERR\n", (result,(work/"client.trace").read_text())
        p = port()
        sshhome = work/".ssh"
        sshhome.mkdir(mode=0o700)
        # dbclient 2025.89 looks up the host name independently of its port.
        host_fields = (work/"host.pub").read_bytes().split()[:2]
        (sshhome/"known_hosts").write_bytes(b"127.0.0.1 " + b" ".join(host_fields) + b"\n")
        with child([sdk("server",False)/"beispiel/server","hotstone","hotstone-m1",str(p),"host.pub.raw"],
                   cwd=work,env=env,stdout=sp.PIPE) as server:
            assert int(server.stdout.readline()) == p
            result = sp.run([src/"dbclient","-o","StrictHostKeyChecking=yes","-o","BatchMode=yes","-T","-p",str(p),
                             "-i",work/"user.db","hotstone@127.0.0.1","hotstone-m1"],cwd=work,env=env,
                             stdin=sp.DEVNULL,capture_output=True,timeout=10, check=False)
            assert result.returncode == 23 and result.stdout == b"M1-OUT\n" and b"M1-ERR\n" in result.stderr, result
            server_exit = server.wait(5)
            final = (work/"server.trace").read_text().splitlines()
            # dbclient may close its transport immediately after delivering
            # the command status, without acknowledging CHANNEL_CLOSE.
            assert "EXEC" in final and (server_exit,final[-1]) in ((23,"RESULT 0 23"),(125,"RESULT -9 0")), (server_exit,final)
        print("P32",version,"source SHA256",digest,"HotStone",m0.source_version(),flush=True)
        for role in ("client","server"):
            print(role," ".join((work/f"{role}.trace").read_text().splitlines()[-2:]))


if __name__ == "__main__":
    main()
