"""Recovery negatives in an isolated filesystem; no real systemd or dpkg calls."""
import base64
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hotstone-login"))
import setup_recovery as recovery


SERVICE = b"[Unit]\nDescription=OpenSSH\n[Service]\nExecStart=/usr/sbin/sshd -D\n"
SOCKET = b"[Socket]\nListenStream=22\n[Install]\nWantedBy=sockets.target\n"


class RecoveryPlanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.calls = []
        self.write("/usr/lib/systemd/system/ssh.service", SERVICE)
        self.write("/usr/lib/systemd/system/ssh.socket", SOCKET)
        self.write("/usr/sbin/sshd", b"verified-sshd", 0o755)
        self.write("/usr/lib/openssh/sshd-session", b"verified-session", 0o755)
        self.states = {"ssh.service": {"enabled": "enabled", "active": True},
                       "ssh.socket": {"enabled": "disabled", "active": False}}
        for name, value in (("_ROOT", self.root), ("_OWNER", os.getuid()), ("ctl", self.ctl)):
            context = patch.object(recovery, name, value)
            context.start()
            self.addCleanup(context.stop)
        self.plan = recovery.capture(self.states)
        self.calls.clear()

    def path(self, logical):
        return self.root / str(logical).lstrip("/")

    def write(self, logical, data, mode=0o644):
        path = self.path(logical)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def show(self, unit):
        fragment, state = "", "not-found"
        for directory in recovery.SEARCH_PATHS:
            candidate = self.path(f"{directory}/{unit}")
            if candidate.exists() or candidate.is_symlink():
                fragment = f"{directory}/{unit}"
                state = "loaded"
                if candidate.is_symlink() and os.readlink(candidate) == "/dev/null":
                    fragment, state = "/dev/null", "masked"
                break
        drops = {}
        aliases = [unit.rsplit(".", 1)[1] + ".d"]
        if unit == "ssh.service":
            aliases.append("sshd.service.d")
        aliases.append(unit + ".d")
        for alias in aliases:
            for directory in reversed(recovery.SEARCH_PATHS):
                folder = self.path(directory) / alias
                if folder.exists():
                    for child in folder.glob("*.conf"):
                        drops[child.name] = child
        live = ["/" + str(child.relative_to(self.root)) for name, child in sorted(drops.items())
                if not (child.is_symlink() and os.readlink(child) == "/dev/null")]
        return {"FragmentPath": fragment, "DropInPaths": " ".join(live), "LoadState": state}

    def ctl(self, *args, **kwargs):
        self.calls.append(args)
        if args == ("daemon-reload",):
            return ""
        if args[0] == "show":
            return "\n".join(k + "=" + v for k, v in self.show(args[1]).items())
        raise AssertionError("Unexpected system mutation or package command: " + repr(args))

    def backups(self):
        directory = self.path("/var/lib/hotstone-login/openssh-recovery") / self.plan["id"]
        return [json.loads(path.read_text()) for path in directory.glob("*.json")]

    def test_capture_is_read_only_and_contains_required_service_dependency(self):
        plan = recovery.capture({"ssh.socket": self.states["ssh.socket"]})
        self.assertEqual(set(plan["unit_files"]), {"ssh.service", "ssh.socket"})
        self.assertEqual(base64.b64decode(plan["unit_files"]["ssh.service"]["data"]), SERVICE)
        self.assertIn("/usr/lib/openssh/sshd-session", plan["executables"])
        self.assertFalse(self.path("/var").exists())
        self.assertFalse(any(call[0] != "show" for call in self.calls))

    def test_unchanged_recovery_does_not_rewrite_any_unit(self):
        before = {path: (path.read_bytes(), path.stat().st_ino) for path in self.root.rglob("*") if path.is_file()}
        result = recovery.prepare_restore(self.plan, self.states)
        self.assertFalse(result["definitions_restored"])
        self.assertEqual(before, {path: (path.read_bytes(), path.stat().st_ino) for path in self.root.rglob("*") if path.is_file()})

    def test_new_unit_dropin_is_preserved_and_masked_before_recovery(self):
        source = self.write("/etc/systemd/system/ssh.service.d/site.conf", b"[Service]\nExecStart=/opt/foreign\n")
        result = recovery.prepare_restore(self.plan, self.states)
        self.assertTrue(result["definitions_restored"])
        self.assertTrue(source.is_symlink())
        self.assertEqual(os.readlink(source), "/dev/null")
        preserved = source.with_name(source.name + ".hotstone-backup-" + self.plan["id"])
        self.assertIn(b"/opt/foreign", preserved.read_bytes())
        self.assertEqual(self.show("ssh.service")["DropInPaths"], "")
        self.assertTrue(any("/opt/foreign" in base64.b64decode(item.get("data", "")).decode() for item in self.backups()))

    def test_global_dropin_is_ignored_for_openssh_without_changing_other_services(self):
        source = self.write("/etc/systemd/system/service.d/global.conf", b"[Service]\nNice=9\n")
        recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(source.read_bytes(), b"[Service]\nNice=9\n")
        self.assertFalse(source.is_symlink())
        self.assertEqual(self.show("ssh.service")["DropInPaths"], "")
        self.assertIn("global.conf", self.show("unrelated.service")["DropInPaths"])

    def test_high_priority_control_dropin_is_preserved_and_disabled(self):
        source = self.write("/run/systemd/system.control/ssh.service.d/50-unsafe.conf", b"[Service]\nExecStart=/opt/foreign\n")
        recovery.prepare_restore(self.plan, self.states)
        self.assertFalse(source.exists())
        self.assertTrue(source.with_name(source.name + ".hotstone-backup-" + self.plan["id"]).exists())
        recovery.verify_current(self.plan, self.states)

    def test_replaced_vendor_definition_is_restored_from_snapshot(self):
        source = self.write("/usr/lib/systemd/system/ssh.service", b"[Service]\nExecStart=/opt/foreign\n")
        recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(source.read_bytes(), SERVICE)
        self.assertTrue(any("/opt/foreign" in base64.b64decode(item.get("data", "")).decode() for item in self.backups()))

    def test_new_override_unit_never_runs_its_changed_execstart(self):
        source = self.write("/etc/systemd/system/ssh.service", b"[Service]\nExecStart=/opt/foreign\n")
        recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(source.read_bytes(), SERVICE)
        self.assertEqual(self.show("ssh.service")["FragmentPath"], "/etc/systemd/system/ssh.service")
        self.assertFalse(any(call[0] in ("start", "restart") for call in self.calls))

    def test_missing_unit_definition_can_be_reconstituted(self):
        self.path("/usr/lib/systemd/system/ssh.service").unlink()
        recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(self.path("/etc/systemd/system/ssh.service").read_bytes(), SERVICE)

    def test_new_root_owned_unit_mask_is_preserved_and_recovered(self):
        target = self.path("/etc/systemd/system/ssh.service")
        target.parent.mkdir(parents=True)
        target.symlink_to("/dev/null")
        recovery.prepare_restore(self.plan, self.states)
        self.assertFalse(target.is_symlink())
        self.assertEqual(target.read_bytes(), SERVICE)
        self.assertTrue(any(item.get("symlink") == "/dev/null" for item in self.backups()))

    def test_mask_in_higher_priority_unit_directory_is_recovered(self):
        target = self.path("/run/systemd/system.control/ssh.service")
        target.parent.mkdir(parents=True)
        target.symlink_to("/dev/null")
        recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(target.read_bytes(), SERVICE)
        recovery.verify_current(self.plan, self.states)

    def test_unit_specific_symlink_dropin_is_preserved_without_following_it(self):
        target = self.write("/opt/site-overrides/ssh.conf", b"[Service]\nNice=9\n")
        link = self.path("/etc/systemd/system/ssh.service.d/site.conf")
        link.parent.mkdir(parents=True)
        link.symlink_to(target)
        recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(target.read_bytes(), b"[Service]\nNice=9\n")
        self.assertEqual(os.readlink(link), "/dev/null")
        saved = link.with_name(link.name + ".hotstone-backup-" + self.plan["id"])
        self.assertEqual(os.readlink(saved), str(target))

    def test_changed_binary_does_not_execute_or_mutate_a_service(self):
        self.write("/usr/sbin/sshd", b"changed", 0o755)
        with self.assertRaisesRegex(PermissionError, "different binary"):
            recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(self.calls, [])
        self.assertFalse(self.path("/etc").exists())

    def test_missing_split_openssh_helper_is_not_silently_ignored(self):
        self.path("/usr/lib/openssh/sshd-session").unlink()
        with self.assertRaises(FileNotFoundError):
            recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(self.calls, [])

    def test_corrupted_snapshot_or_target_is_rejected_before_mutation(self):
        for mutate in (
            lambda p: p["unit_files"]["ssh.service"].update(sha256="0" * 64),
            lambda p: p["unit_files"].update({"foreign.service": p["unit_files"]["ssh.service"]}),
            lambda p: p["executables"].update({"/tmp/evil": "0" * 64}),
            lambda p: p["unit_files"]["ssh.service"].update(fragment="/tmp/ssh.service"),
            lambda p: p.update(id="../escaped"),
        ):
            with self.subTest(mutation=mutate):
                plan = deepcopy(self.plan)
                mutate(plan)
                with self.assertRaises(ValueError):
                    recovery.prepare_restore(plan, self.states)
                self.assertEqual(self.calls, [])

    def test_changed_plan_does_not_cancel_real_file_permissions(self):
        source = self.path("/usr/lib/systemd/system/ssh.service")
        source.chmod(0o666)
        with self.assertRaises(PermissionError):
            recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(source.stat().st_mode & 0o777, 0o666)

    def test_writable_parent_rejected(self):
        self.path("/usr/sbin").chmod(0o777)
        with self.assertRaises(PermissionError):
            recovery.prepare_restore(self.plan, self.states)
        self.assertEqual(self.calls, [])

    def test_private_journal_rejects_symlink_hardlink_and_public_permissions(self):
        record = self.write("/var/lib/hotstone-login/pending.json", b'{"units":{}}', 0o600)
        self.assertEqual(recovery.read_pending(record), {"units": {}})
        link = record.with_name("link.json")
        link.symlink_to(record)
        with self.assertRaises(OSError):
            recovery.read_pending(link)
        os.link(record, record.with_name("hardlink.json"))
        with self.assertRaises(PermissionError):
            recovery.read_pending(record)
        record.with_name("hardlink.json").unlink()
        record.chmod(0o644)
        with self.assertRaises(PermissionError):
            recovery.read_pending(record)

    def test_repeat_recovery_is_idempotent(self):
        self.write("/etc/systemd/system/ssh.service.d/site.conf", b"[Service]\nNice=10\n")
        recovery.prepare_restore(self.plan, self.states)
        before = self.backups()
        result = recovery.prepare_restore(self.plan, self.states)
        self.assertFalse(result["definitions_restored"])
        self.assertEqual(self.backups(), before)
        recovery.verify_current(self.plan, self.states)

    def test_confirmation_detects_late_dropin_without_changing_it(self):
        source = self.write("/etc/systemd/system/ssh.service.d/site.conf", b"[Service]\nNice=10\n")
        with self.assertRaisesRegex(ValueError, "differs"):
            recovery.verify_current(self.plan, self.states)
        self.assertEqual(source.read_bytes(), b"[Service]\nNice=10\n")
        self.assertFalse(self.path("/var").exists())


if __name__ == "__main__":
    unittest.main()
