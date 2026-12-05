"""P60: exercise the local application signer via ssh-add, including an SK-format software fixture."""
import base64
import hashlib
import os
import runpy
import socket
import struct
import subprocess as sp
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

module = runpy.run_path(str(Path(__file__).resolve().parents[1]/"Client Bibiliothek/beispiel/agent_protocol.py"))
Agent, Identity, field = (module[n] for n in ("Agent","Identity","field"))


def fixture(sk, label):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    name = b"sk-ssh-ed25519@openssh.com" if sk else b"ssh-ed25519"
    app = b"ssh:libsshhs-test"
    blob = field(name)+field(public)+(field(app) if sk else b"")
    def sign(data):
        if not sk:
            return field(key.sign(data))
        flags = b"\x01" + struct.pack(">I",1)
        signed = hashlib.sha256(app).digest()+flags+hashlib.sha256(data).digest()
        return field(key.sign(signed))+flags
    return Identity(blob,label,sign), name+b" "+base64.b64encode(blob)+b" "+label+b"\n"


def main():
    keys = [fixture(False,b"ordinary"),fixture(True,b"software-format")]
    agent = Agent([k for k,_ in keys])
    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as listener:
        work = Path(tmp)
        path = work/"agent.sock"
        listener.bind(str(path))
        os.chmod(path,0o600)
        listener.listen(1)
        listener.settimeout(.1)
        stop = threading.Event()
        def server():
            while not stop.is_set():
                try: conn,_ = listener.accept()
                except TimeoutError: continue
                with conn, conn.makefile("rwb") as stream:
                    conn.settimeout(4)
                    agent.serve(stream)
        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(server)
            try:
                env = {**os.environ,"SSH_AUTH_SOCK":str(path)}
                listed = sp.check_output(["ssh-add","-L"],env=env,timeout=5).splitlines()
                for i,(_,public) in enumerate(keys):
                    assert public.strip() in listed
                    location=work/f"identity-{i}.pub"
                    location.write_bytes(public)
                    sp.run(["ssh-add","-T",location],env=env,timeout=5,check=True)
                foreign, _ = fixture(False,b"unknown")
                for blob,flags in ((foreign.blob,0),(keys[0][0].blob,1)):
                    assert agent.reply(b"\x0d"+field(blob)+field(b"test")+struct.pack(">I",flags))==b"\x05"
            finally:
                stop.set()
                worker.result(timeout=5)
        print("P60 OpenSSH ssh-add -L/-T: two identities and verified signatures; unknown identity and unsupported flags refused. SK framing used a software fixture.")


if __name__=="__main__":
    main()
