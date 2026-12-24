"""Verify the bundled handle-based SFTP adapter on Windows x64 and Linux x64."""
import io
import os
import runpy
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path


ADAPTER = Path(__file__).resolve().parents[1] / "server/setup/src/hotstone-login/sftp_root.py"


class SftpAdapter(unittest.TestCase):
    def test_client_upload_listing_download_and_name_collision(self):
        client = runpy.run_path(str(ADAPTER.parents[4] / "client/login/file_transfer.py"))
        api = runpy.run_path(str(ADAPTER))
        with (tempfile.TemporaryDirectory() as local, tempfile.TemporaryDirectory() as remote,
              closing(api["Root"](Path(remote))) as root, closing(api["Files"](root)) as server):
            def drive(operation):
                bridge = client["Transfer"](operation)
                for _ in range(100):
                    request = bridge.event(20, 0, b"")
                    if not request:
                        return
                    bridge.event(21, 0, server.reply(request))
                self.fail("Transfer did not finish")
            original, restored = Path(local) / "original", Path(local) / "restored"
            content = bytes(range(256)) * 300 + b"END"
            original.write_bytes(content)
            drive(client["upload"](original, "sample", False))
            with redirect_stdout(io.StringIO()) as stream:
                drive(client["listing"]("."))
                self.assertIn("sample", stream.getvalue())
            original.write_bytes(b"replacement")
            with self.assertRaises(client["Status"]):
                drive(client["upload"](original, "sample", False))
            self.assertEqual(list(Path(remote).iterdir()), [Path(remote) / "sample"])
            drive(client["download"]("sample", restored))
            self.assertEqual(restored.read_bytes(), content)
            with self.assertRaises(client["Status"]):
                drive(client["download"]("missing", restored))
            self.assertEqual(restored.read_bytes(), content)

    def test_create_enumerate_rename_and_remove(self):
        api = runpy.run_path(str(ADAPTER))
        with tempfile.TemporaryDirectory() as folder, closing(api["Root"](Path(folder))) as root:
            root.mkdir(b"dir", 0o700)
            with api["owned"](root.file(b"dir/old", 2 | 8 | 32, 0o600)) as fd:
                self.assertEqual(os.write(fd, b"hotstone"), 8)
            with api["owned"](root.directory(b"dir")) as fd:
                self.assertEqual(list(api["entries"](fd)), [b"old"])
            root.change_entry(b"dir/old", destination=b"dir/new")
            self.assertFalse((Path(folder) / "dir/old").exists())
            self.assertEqual((Path(folder) / "dir/new").read_bytes(), b"hotstone")
            with self.assertRaises(FileNotFoundError):
                root.attributes(b"dir/old")
            root.change_entry(b"dir/new", directory=False)
            root.change_entry(b"dir", directory=True)
            self.assertEqual(list(Path(folder).iterdir()), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
