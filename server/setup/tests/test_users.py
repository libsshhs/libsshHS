"""Stateful account tests: no system users or system configuration are changed."""
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hotstone-login"))
import setup_users as users


class FakeSystem:
    def __init__(self, base):
        self.base = base
        self.base.mkdir(mode=0o700)
        self.journal_owner = os.geteuid()
        self.uid = 0
        self.next_uid = 2000
        self.users = {}
        self.groups = {"sudo": SimpleNamespace(gr_gid=27, gr_mem=[])}
        self.calls = []
        self.stdin = None
        self.stdin_at_call = None
        self.failure = None
        self.after_failure = False
        self.interrupt = False
        self.active = False
        self.missing = set()

    def effective_uid(self):
        return self.uid

    def account(self, name):
        return self.users.get(name)

    def accounts(self):
        return list(self.users.values())

    def group(self, name):
        return self.groups.get(name)

    def home(self, name):
        return self.base / name

    def home_owner(self, account):
        return os.geteuid()

    def mail_paths(self, name):
        return [self.base / (name + ".mail")]

    def executable(self, name):
        return None if name in self.missing else "/fake/bin/" + name

    def has_processes(self, uid):
        return self.active

    def existing(self, name="alice", *, uid=2001, admin=False, shell="/bin/bash"):
        self.home(name).mkdir(mode=0o700)
        self.users[name] = SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=uid,
                                          pw_dir=str(self.home(name)), pw_shell=shell,
                                          pw_gecos="Existing user")
        self.groups[name] = SimpleNamespace(gr_gid=uid, gr_mem=[])
        if admin:
            self.groups["sudo"].gr_mem.append(name)
        return self.users[name]

    def _fail(self, command):
        if self.failure == command:
            if self.interrupt:
                raise KeyboardInterrupt()
            raise users.AccountError("Simulated account command failure")

    def run(self, argv, *, input=None):
        self.calls.append(tuple(argv))
        command = argv[0]
        if not self.after_failure:
            self._fail(command)
        if command == "useradd":
            name = argv[-1]
            home = Path(argv[argv.index("--home-dir") + 1])
            if name in self.users or home.exists():
                raise users.AccountError("Duplicate test user")
            home.mkdir(mode=0o700)
            (home / ".profile").write_text("# skeleton\n")
            (home / ".cache").mkdir(mode=0o700)
            (home / ".cache" / "welcome").write_text("initial\n")
            self.users[name] = SimpleNamespace(pw_name=name, pw_uid=self.next_uid,
                                              pw_gid=self.next_uid, pw_dir=str(home),
                                              pw_shell=argv[argv.index("--shell") + 1],
                                              pw_gecos=argv[argv.index("--comment") + 1])
            self.groups[name] = SimpleNamespace(gr_gid=self.next_uid, gr_mem=[])
            self.next_uid += 1
        elif command == "chpasswd":
            self.stdin = input
            self.stdin_at_call = bytes(input)
        elif command == "usermod":
            self.groups["sudo"].gr_mem.append(argv[-1])
        elif command == "gpasswd":
            self.groups["sudo"].gr_mem.remove(argv[-2])
        elif command == "userdel":
            del self.users[argv[-1]]
            self.groups.pop(argv[-1], None)
        else:
            raise AssertionError("Unexpected command: " + command)
        if self.after_failure:
            self._fail(command)


class AccountTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.system = FakeSystem(self.path / "homes")
        self.journal = self.path / "state" / "account.json"

    def apply(self, plan=None):
        return users.apply(plan or users.AccountPlan("newuser", create=True),
                           self.journal, backend=self.system)

    def rollback(self):
        return users.rollback(self.journal, backend=self.system)

    def record(self):
        return json.loads(self.journal.read_text())

    def rewrite_record(self, **values):
        data = self.record()
        data.update(values)
        self.journal.write_text(json.dumps(data))

    def test_planning_and_validation_make_no_changes(self):
        plan = users.AccountPlan("newuser", create=True, admin=True, password="private-value")
        before = list(self.path.rglob("*"))
        users.validate_plan(plan, backend=self.system)
        self.assertEqual(list(self.path.rglob("*")), before)
        self.assertEqual(self.system.calls, [])
        self.assertNotIn("private-value", repr(plan))
        self.assertFalse(self.journal.exists())

    def test_new_normal_account_has_home_shell_and_no_admin(self):
        result = self.apply()
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["created"])
        self.assertEqual(result["name"], "newuser")
        self.assertEqual(result["uid"], 2000)
        self.assertEqual(result["home"], str(self.system.home("newuser")))
        self.assertFalse(result["admin"])
        self.assertEqual([call[0] for call in self.system.calls], ["useradd"])
        self.assertEqual(self.system.account("newuser").pw_shell, "/bin/bash")
        self.assertTrue(self.system.home("newuser").is_dir())
        self.assertEqual(self.journal.stat().st_mode & 0o777, 0o600)

    def test_admin_password_only_via_stdin_and_cleared(self):
        secret = "Local:secret-value"
        plan = users.AccountPlan("newuser", create=True, admin=True, password=secret)
        self.apply(plan)
        self.assertIsNone(plan.password)
        self.assertEqual(self.system.stdin_at_call, b"newuser:Local:secret-value\n")
        self.assertIsInstance(self.system.stdin, bytearray)
        self.assertEqual(set(self.system.stdin), {0})
        self.assertNotIn(secret, self.journal.read_text())
        self.assertNotIn(secret, repr(self.system.calls))
        self.assertTrue(users.has_admin("newuser", backend=self.system))

    def test_password_cleared_after_validation_or_command_failure(self):
        for fail in ("invalid-name", "chpasswd"):
            with self.subTest(fail=fail):
                name = "Bad User" if fail == "invalid-name" else "newuser"
                plan = users.AccountPlan(name, create=True, admin=True, password="private-value")
                self.system.failure = fail
                with self.assertRaises((ValueError, users.AccountError)):
                    self.apply(plan)
                self.assertIsNone(plan.password)

    def test_subprocess_failure_never_exposes_password_or_output(self):
        backend = users.SystemBackend()
        payload = bytearray(b"newuser:private-value\n")
        result = SimpleNamespace(returncode=1, stdout=b"private-value", stderr=b"private-value")
        with patch.object(backend, "executable", return_value="/fake/chpasswd"), \
                patch.object(users.subprocess, "run", return_value=result) as process:
            with self.assertRaises(users.AccountError) as error:
                backend.run(["chpasswd"], input=payload)
        self.assertNotIn("private-value", str(error.exception))
        self.assertEqual(process.call_args.args[0], ["/fake/chpasswd"])
        self.assertIs(process.call_args.kwargs["input"], payload)

    def test_home_inventory_failure_keeps_created_account_for_recovery(self):
        plan = users.AccountPlan("newuser", True, True, "private-value")
        with patch.object(users, "_home_manifest", side_effect=users.AccountError("unsafe inventory")):
            with self.assertRaisesRegex(users.AccountError, "inventoried"):
                self.apply(plan)
        self.assertIsNone(plan.password)
        self.assertTrue(self.journal.exists())
        self.assertIsNone(self.record()["manifest"])
        self.assertEqual(self.rollback()["status"], "manual_recovery")
        self.assertIsNotNone(self.system.account("newuser"))

    def test_nonroot_cannot_apply_or_recover(self):
        self.system.uid = 1000
        plan = users.AccountPlan("newuser", create=True, password="private-value")
        with self.assertRaises(PermissionError):
            self.apply(plan)
        self.assertIsNone(plan.password)
        with self.assertRaises(PermissionError):
            self.rollback()
        self.assertEqual(self.system.calls, [])

    def test_root_name_root_uid_and_invalid_names_rejected(self):
        for name in ("root", "-option", "a b", "a/b", "1name", "Name", "x" * 33):
            with self.subTest(name=name), self.assertRaises(ValueError):
                users.validate_plan(users.AccountPlan(name, create=True), backend=self.system)
        self.system.existing("alias", uid=0)
        with self.assertRaises(ValueError):
            users.plan_existing("alias", backend=self.system)

    def test_existing_users_never_receive_password_changes(self):
        self.system.existing()
        with self.assertRaises(ValueError):
            users.validate_plan(users.AccountPlan("alice", password="private-value"), backend=self.system)
        self.assertEqual(self.system.calls, [])

    def test_existing_home_or_symlink_prevents_user_creation(self):
        home = self.system.home("newuser")
        for kind in ("directory", "symlink"):
            with self.subTest(kind=kind):
                if kind == "directory":
                    home.mkdir()
                else:
                    home.symlink_to(self.path / "nonexistent")
                with self.assertRaises(ValueError):
                    self.apply()
                if kind == "directory":
                    home.rmdir()
                else:
                    home.unlink()
        self.assertEqual(self.system.calls, [])

    def test_duplicate_group_rejected_without_mutation(self):
        self.system.groups["newuser"] = SimpleNamespace(gr_gid=3000, gr_mem=[])
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.system.calls, [])

    def test_existing_mailbox_prevents_account_creation(self):
        self.system.mail_paths("newuser")[0].write_text("foreign mail")
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.system.calls, [])

    def test_new_mailbox_is_retained_and_reported_after_rollback(self):
        self.apply()
        mailbox = self.system.mail_paths("newuser")[0]
        mailbox.write_text("new mail")
        result = self.rollback()
        self.assertEqual(result["status"], "manual_recovery")
        self.assertEqual(mailbox.read_text(), "new mail")
        self.assertTrue(self.journal.exists())

    def test_symlink_home_parent_prevents_creation(self):
        old = self.system.base.with_name("original-homes")
        self.system.base.rename(old)
        self.system.base.symlink_to(old, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.system.calls, [])

    def test_useradd_overrides_implicit_supplementary_groups(self):
        self.apply()
        command = self.system.calls[0]
        self.assertEqual(command[command.index("--groups") + 1], "")
        self.assertNotIn("CREATE_MAIL_SPOOL=no", command)

    def test_new_admin_requires_nonempty_safe_password_and_sudo(self):
        for password in (None, "", "x", "12345678901", "ä" * 11, "bad\nvalue", "bad\rvalue", "bad\0value"):
            with self.subTest(password=repr(password)), self.assertRaises(ValueError):
                users.validate_plan(users.AccountPlan("newuser", True, True, password), backend=self.system)
        self.system.missing.add("sudo")
        with self.assertRaises(ValueError):
            users.validate_plan(users.AccountPlan("newuser", True, True, "valid-passphrase"), backend=self.system)

    def test_password_minimum_counts_unicode_characters_before_mutation(self):
        for password in ("123456789012", "ä" * 12, "🔐" * 12):
            with self.subTest(password_length=len(password)):
                users.validate_plan(users.AccountPlan("newuser", True, True, password), backend=self.system)
                self.assertEqual(self.system.calls, [])
        with self.assertRaises(ValueError):
            users.validate_plan(users.AccountPlan("newuser", True, True, "a" * 12 + "\ud800"), backend=self.system)

    def test_account_list_filters_root_system_and_nologin(self):
        self.system.existing("normal")
        self.system.existing("admin", uid=2002, admin=True)
        self.system.existing("root", uid=0)
        self.system.existing("daemon", uid=999)
        self.system.existing("locked", uid=2003, shell="/usr/sbin/nologin")
        result = users.list_accounts(backend=self.system)
        self.assertEqual([item["name"] for item in result], ["admin", "normal"])
        self.assertTrue(result[0]["admin"])
        self.assertFalse(result[1]["admin"])

    def test_existing_admin_rights_are_never_implicitly_removed(self):
        self.system.existing(admin=True)
        self.assertTrue(users.plan_existing("alice", backend=self.system).admin)
        self.apply(users.AccountPlan("alice", admin=False))
        self.assertEqual(self.system.calls, [])
        result = self.rollback()
        self.assertEqual(result["status"], "completed")
        self.assertTrue(users.has_admin("alice", backend=self.system))
        self.assertIsNotNone(self.system.account("alice"))
        self.assertTrue(self.system.home("alice").exists())

    def test_explicit_sudo_addition_can_be_rolled_back(self):
        self.system.existing()
        self.apply(users.AccountPlan("alice", admin=True))
        self.assertTrue(self.record()["sudo_added"])
        self.assertTrue(users.has_admin("alice", backend=self.system))
        result = self.rollback()
        self.assertEqual(result["status"], "completed")
        self.assertFalse(users.has_admin("alice", backend=self.system))
        self.assertIsNotNone(self.system.account("alice"))
        self.assertNotIn("userdel", [call[0] for call in self.system.calls])

    def test_unchanged_new_account_rolls_back_without_recursive_userdel(self):
        self.apply()
        result = self.rollback()
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["account_removed"])
        self.assertTrue(result["home_removed"])
        self.assertIsNone(self.system.account("newuser"))
        self.assertFalse(self.system.home("newuser").exists())
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.system.calls[-1], ("userdel", "--", "newuser"))

    def test_finish_removes_pending_journal_but_keeps_account(self):
        self.apply()
        result = users.finish(self.journal, backend=self.system)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["operation"], "finish")
        self.assertTrue(result["created"])
        self.assertIsNotNone(self.system.account("newuser"))
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.rollback()["status"], "completed")
        self.assertIsNotNone(self.system.account("newuser"))

    def test_pending_journal_prevents_second_apply(self):
        self.system.existing()
        self.apply(users.AccountPlan("alice"))
        before = self.journal.read_bytes()
        with self.assertRaises(users.AccountError):
            self.apply()
        self.assertEqual(self.journal.read_bytes(), before)
        self.assertIsNone(self.system.account("newuser"))

    def test_creation_failure_before_changes_recovers_cleanly(self):
        self.system.failure = "useradd"
        with self.assertRaises(users.AccountError):
            self.apply()
        self.assertEqual(self.record()["phase"], "creating")
        self.assertEqual(self.rollback()["status"], "completed")
        self.assertFalse(self.journal.exists())

    def test_interrupted_creation_keeps_ambiguously_recorded_account(self):
        self.system.failure = "useradd"
        self.system.after_failure = True
        self.system.interrupt = True
        with self.assertRaises(KeyboardInterrupt):
            self.apply()
        result = self.rollback()
        self.assertEqual(result["status"], "manual_recovery")
        self.assertIsNotNone(self.system.account("newuser"))
        self.assertTrue(self.system.home("newuser").exists())
        self.assertTrue(self.journal.exists())

    def test_chpasswd_failure_can_recover_new_account(self):
        self.system.failure = "chpasswd"
        plan = users.AccountPlan("newuser", True, True, "private-value")
        with self.assertRaises(users.AccountError):
            self.apply(plan)
        self.assertIsNone(plan.password)
        self.assertEqual(self.rollback()["status"], "completed")
        self.assertIsNone(self.system.account("newuser"))

    def test_ambiguous_sudo_change_retains_membership(self):
        self.system.existing()
        self.system.failure = "usermod"
        self.system.after_failure = True
        with self.assertRaises(users.AccountError):
            self.apply(users.AccountPlan("alice", admin=True))
        self.assertEqual(self.rollback()["status"], "manual_recovery")
        self.assertTrue(users.has_admin("alice", backend=self.system))

    def test_account_identity_change_prevents_deletion(self):
        self.apply()
        self.system.account("newuser").pw_uid += 1
        result = self.rollback()
        self.assertEqual(result["status"], "manual_recovery")
        self.assertIsNotNone(self.system.account("newuser"))
        self.assertNotIn("userdel", [call[0] for call in self.system.calls])

    def test_active_processes_prevent_account_deletion(self):
        self.apply()
        self.system.active = True
        self.assertEqual(self.rollback()["status"], "manual_recovery")
        self.assertIsNotNone(self.system.account("newuser"))
        self.assertTrue(self.system.home("newuser").exists())

    def test_changed_home_data_is_retained_and_never_deleted(self):
        self.apply()
        new_file = self.system.home("newuser") / "important-data"
        new_file.write_text("retain me")
        self.assertEqual(self.rollback()["status"], "manual_recovery")
        self.assertEqual(new_file.read_text(), "retain me")
        self.assertIsNotNone(self.system.account("newuser"))
        self.assertNotIn("userdel", [call[0] for call in self.system.calls])

    def test_replaced_home_symlink_is_not_followed(self):
        self.apply()
        home = self.system.home("newuser")
        moved = home.with_name("moved")
        home.rename(moved)
        outside = self.path / "outside"
        outside.mkdir()
        (outside / "data").write_text("retain me")
        home.symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.rollback()["status"], "manual_recovery")
        self.assertEqual((outside / "data").read_text(), "retain me")
        self.assertTrue(moved.exists())

    def test_replaced_home_file_symlink_is_not_followed(self):
        self.apply()
        home_file = self.system.home("newuser") / ".profile"
        outside = self.path / "outside"
        outside.write_text("retain me")
        home_file.unlink()
        home_file.symlink_to(outside)
        self.assertEqual(self.rollback()["status"], "manual_recovery")
        self.assertEqual(outside.read_text(), "retain me")

    def test_world_readable_journal_and_symlink_are_rejected(self):
        self.apply()
        self.journal.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.rollback()
        self.journal.chmod(0o600)
        target = self.journal.with_name("real.json")
        self.journal.rename(target)
        self.journal.symlink_to(target)
        with self.assertRaises(OSError):
            self.rollback()
        self.assertIsNotNone(self.system.account("newuser"))

    def test_symlink_journal_parent_is_rejected(self):
        linked = self.path / "linked"
        linked.symlink_to(self.path / "homes", target_is_directory=True)
        with self.assertRaises(PermissionError):
            users.apply(users.AccountPlan("newuser", create=True), linked / "account.json", backend=self.system)
        self.assertEqual(self.system.calls, [])

    def test_journal_exists_before_first_system_change(self):
        original = self.system.run
        def guarded_run(argv, **kwargs):
            record = self.record()
            self.assertEqual(record["phase"], "creating")
            self.assertFalse(self.system.home("newuser").exists())
            self.assertNotIn("password", record)
            return original(argv, **kwargs)
        self.system.run = guarded_run
        self.apply()

    def test_account_deletion_failure_keeps_journal_and_home(self):
        self.apply()
        self.system.failure = "userdel"
        self.assertEqual(self.rollback()["status"], "manual_recovery")
        self.assertTrue(self.journal.exists())
        self.assertTrue(self.system.home("newuser").exists())
        self.assertIsNotNone(self.system.account("newuser"))

    def test_existing_uid_change_prevents_sudo_revocation(self):
        self.system.existing()
        self.apply(users.AccountPlan("alice", admin=True))
        self.system.account("alice").pw_uid += 1
        self.assertEqual(self.rollback()["status"], "manual_recovery")
        self.assertTrue(users.has_admin("alice", backend=self.system))

    def test_commit_marker_prevents_late_account_rollback(self):
        self.apply()
        self.rewrite_record(phase="committed")
        self.assertEqual(self.rollback()["status"], "retained")
        self.assertIsNotNone(self.system.account("newuser"))

    def test_incomplete_operation_cannot_be_committed(self):
        self.apply()
        self.rewrite_record(phase="setting-password")
        with self.assertRaises(users.AccountError):
            users.finish(self.journal, backend=self.system)
        self.assertTrue(self.journal.exists())

    def test_partial_home_cleanup_does_not_report_success(self):
        self.apply()
        with patch.object(users, "_remove_manifest_home", side_effect=OSError("Simulated cleanup failure")):
            result = self.rollback()
        self.assertEqual(result["status"], "manual_recovery")
        self.assertIsNone(self.system.account("newuser"))
        self.assertTrue(self.system.home("newuser").exists())
        self.assertEqual(self.record()["phase"], "account-deleted")
        self.assertEqual(self.rollback()["status"], "completed")
        self.assertFalse(self.system.home("newuser").exists())


if __name__ == "__main__":
    unittest.main()
