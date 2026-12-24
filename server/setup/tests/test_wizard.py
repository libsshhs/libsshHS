"""Deterministic wizard tests: choices are drafts, never system mutations."""
from base64 import b64encode
from collections import deque
from dataclasses import replace
from pathlib import Path
import os
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "hotstone-login"))
import setup_users
import setup_wizard as wizard
from setup_config import Settings
from setup_i18n import get_language, set_language
from setup_ui import Navigation


PUBLIC = "ssh-ed25519 " + b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))).decode() + " test-key"


class FakeUI:
    def __init__(self, *answers):
        self.answers = deque(answers)
        self.pages, self.questions, self.notices, self.logs = [], [], [], []
        self.syntax_flags = []

    def page(self, step, title, lines, **kwargs):
        self.pages.append((step, title, list(lines), kwargs))

    def answer(self, method):
        expected, answer = self.answers.popleft()
        if expected != method:
            raise AssertionError(f"Expected {expected}, got {method}")
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def choose(self, options, **kwargs):
        self.questions.append(("choose", options, kwargs))
        answer = self.answer("choose")
        if answer not in {key for key, _ in options}:
            raise AssertionError("An unavailable option was selected")
        return answer

    def ask(self, label, default="", **kwargs):
        self.questions.append(("ask", label, {"default": default, **kwargs}))
        return self.answer("ask")

    def yes(self, label, default=False, **kwargs):
        self.questions.append(("yes", label, {"default": default, **kwargs}))
        return self.answer("yes")

    def notice(self, value):
        self.notices.append(value)

    def log_view(self, text, title, syntax=False):
        self.logs.append((text, title))
        self.syntax_flags.append(syntax)

    def copy_panel(self, text, title, prompt, **kwargs):
        self.logs.append((text, title))
        return "READY" if kwargs.get("answers") else ""

    def set_language(self, language):
        set_language(language)


class PlanningBackend(setup_users.SystemBackend):
    def __init__(self, base):
        self.base, self.journal_owner = base, os.geteuid()
        self.users = {"alice": SimpleNamespace(pw_name="alice", pw_uid=2001, pw_gid=2001,
                                               pw_dir=str(base / "alice"), pw_shell="/bin/bash",
                                               pw_gecos="Alice")}
        self.sudo = SimpleNamespace(gr_gid=27, gr_mem=[])

    def account(self, name):
        return self.users.get(name)

    def accounts(self):
        return list(self.users.values())

    def group(self, name):
        return self.sudo if name == "sudo" else None

    def home(self, name):
        return self.base / name

    def mail_paths(self, name):
        return [self.base / (name + ".mail")]

    def executable(self, name):
        return "/fake/bin/" + name

    def run(self, *args, **kwargs):
        raise AssertionError("The wizard must not mutate accounts")


def known_openssh():
    return {"session_software": "OpenSSH", "confidence": "high", "explanation": "Verified fixture",
            "services": [{"name": "ssh.service", "software": "OpenSSH", "active": True,
                          "enabled": True, "supported": True},
                         {"name": "ssh.socket", "software": "OpenSSH", "active": False,
                          "enabled": False, "supported": True}]}


class WizardTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.addCleanup(set_language, "en")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.backend = PlanningBackend(self.base)
        self.settings = Settings("", "192.0.2.10", 2223, Path("/"), banner="", destination="server.example")
        patchers = [patch.object(wizard, "CONFIG", self.base / "server.toml"),
                    patch.object(wizard, "validate_plan", side_effect=lambda p: setup_users.validate_plan(p, backend=self.backend)),
                    patch.object(wizard, "plan_existing", side_effect=lambda name: setup_users.plan_existing(name, backend=self.backend)),
                    patch.object(wizard, "list_accounts", side_effect=lambda: setup_users.list_accounts(backend=self.backend)),
                    patch.object(wizard, "has_admin", side_effect=lambda name: setup_users.has_admin(name, backend=self.backend)),
                    patch.object(wizard.pwd, "getpwnam", side_effect=lambda name: self.backend.users[name]),
                    patch.object(wizard, "access_guard"),
                    patch.object(wizard, "handover_ready"),
                    patch.object(setup_users, "apply", side_effect=AssertionError("No apply before confirmation"))]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def new_draft(self, *, admin=False):
        return wizard.Draft(replace(self.settings, user="newuser", authorized_key=Path("/home/newuser/.config/hotstone-login/authorized_key.pub")),
                            setup_users.AccountPlan("newuser", create=True, admin=admin,
                                                    password="private-value" if admin else None),
                            PUBLIC, {"client": "SHA256:fixture", "previous": ""})

    def test_language_is_an_early_explicit_choice(self):
        ui = FakeUI(("choose", "1"))
        self.assertEqual(wizard.language_step(ui), "de")
        self.assertEqual(ui.pages[0][0], 1)
        self.assertFalse(ui.questions[0][2]["allow_back"])
        self.assertEqual(get_language(), "de")

    def test_new_normal_user_is_a_plan_and_admin_defaults_to_no(self):
        ui = FakeUI(("choose", "1"), ("ask", "newuser"), ("yes", False))
        draft = wizard.Draft(self.settings)
        before = list(self.base.iterdir())
        wizard.account_step(ui, draft)
        self.assertEqual(list(self.base.iterdir()), before)
        self.assertTrue(draft.account.create)
        self.assertFalse(draft.account.admin)
        self.assertIsNone(draft.account.password)
        self.assertEqual(draft.settings.user, "newuser")
        self.assertEqual(draft.settings.authorized_key, Path("/home/newuser/.config/hotstone-login/authorized_key.pub"))
        admin_question = next(q for q in ui.questions if q[0] == "yes")
        self.assertFalse(admin_question[2]["default"])

    def test_new_admin_requires_matching_double_password_entry(self):
        ui = FakeUI(("choose", "1"), ("ask", "newuser"), ("yes", True),
                    ("ask", "first-secret"), ("ask", "mismatch"),
                    ("ask", "matching-secret"), ("ask", "matching-secret"))
        draft = wizard.Draft(self.settings)
        wizard.account_step(ui, draft)
        self.assertTrue(draft.account.admin)
        self.assertEqual(draft.account.password, "matching-secret")
        self.assertTrue(ui.notices)
        self.assertTrue(all(q[2].get("secret") for q in ui.questions if q[0] == "ask" and q[1] != "Username"))
        self.assertNotIn("matching-secret", repr(draft))

    def test_matching_short_admin_password_is_reprompted(self):
        ui = FakeUI(("choose", "1"), ("ask", "newuser"), ("yes", True),
                    ("ask", "ä" * 11), ("ask", "ä" * 11),
                    ("ask", "ä" * 12), ("ask", "ä" * 12))
        draft = wizard.Draft(self.settings)
        wizard.account_step(ui, draft)
        self.assertEqual(draft.account.password, "ä" * 12)
        self.assertTrue(any("12" in text for text in ui.notices))

    def test_existing_admin_password_and_permissions_are_preserved(self):
        self.backend.sudo.gr_mem.append("alice")
        ui = FakeUI(("choose", "2"), ("ask", "alice"))
        draft = wizard.Draft(self.settings)
        wizard.account_step(ui, draft)
        self.assertFalse(draft.account.create)
        self.assertTrue(draft.account.admin)
        self.assertIsNone(draft.account.password)
        self.assertFalse(any(q[0] == "yes" or q[2].get("secret") for q in ui.questions))

    def test_changing_user_discards_old_secret_and_key_selection(self):
        draft = self.new_draft(admin=True)
        previous = draft.account
        ui = FakeUI(("choose", "2"), ("ask", "alice"), ("yes", False))
        wizard.account_step(ui, draft)
        self.assertIsNone(previous.password)
        self.assertEqual(draft.source, "")
        self.assertIsNone(draft.comparison)
        self.assertEqual(draft.settings.user, "alice")

    def test_invalid_username_is_reported_then_retried(self):
        ui = FakeUI(("choose", "1"), ("ask", "bad name"), ("ask", "newuser"), ("yes", False))
        draft = wizard.Draft(self.settings)
        wizard.account_step(ui, draft)
        self.assertTrue(ui.notices)
        self.assertEqual(draft.account.name, "newuser")

    def test_local_os_is_not_preselected_and_selects_the_correct_instructions(self):
        for choice, platform in (("1", "windows"), ("2", "linux"), ("3", "macos")):
            with self.subTest(platform=platform):
                draft = self.new_draft()
                preparation = [("ask", "")] if platform == "windows" else []
                ui = FakeUI(("choose", choice), ("choose", "1"), *preparation, ("ask", PUBLIC), ("yes", True))
                with patch.object(wizard, "key_script", return_value="LOCAL COMMANDS") as commands:
                    wizard.key_step(ui, draft, lambda *args: self.fail("New users have no installed key to inspect"))
                self.assertIsNone(ui.questions[0][2]["default"])
                self.assertEqual(draft.settings.terminal, platform)
                if platform == "windows":
                    commands.assert_not_called()
                    self.assertEqual(len(ui.logs), 1)
                    self.assertIn("Text verified", ui.logs[0][0])
                    self.assertIn("[B | PowerShell]  New-HotStoneKey", ui.pages[-2][2])
                    self.assertIn("[B | PowerShell]  Get-HotStoneKeyFingerprint", ui.pages[-1][2])
                    self.assertTrue(ui.questions[-2][2]["secret"])
                else:
                    commands.assert_called_once_with(platform, True)
                    self.assertEqual(ui.syntax_flags, [True])
                self.assertEqual(draft.source, PUBLIC)
                self.assertTrue(draft.comparison["client"].startswith("SHA256:"))

    def test_keep_fido2_and_decline_switch_to_software(self):
        from login_keys import public_line, SecurityKey, fingerprint
        key = SecurityKey(bytes(range(32)))
        saved = self.base / "key.pub"
        saved.write_bytes(public_line(key))
        settings = replace(self.settings, user="alice", authorized_key=saved, require_fido2=True)
        draft = wizard.Draft(settings, setup_users.AccountPlan("alice", create=False))
        ui = FakeUI(("choose", "1"), ("choose", "2"), ("ask", ""), ("ask", PUBLIC),
                    ("yes", True), ("yes", True), ("yes", False),
                    ("choose", "5"), ("ask", ""), ("yes", True))
        def inspect(account, settings, source):
            return {"client": fingerprint(wizard.public_key(source.encode()) if source else key),
                    "previous": fingerprint(key)}
        wizard.key_step(ui, draft, inspect)
        self.assertEqual(ui.questions[1][2]["default"], "5")
        self.assertIn("[B | PowerShell]  Use-HotStoneKey -Fido2", ui.pages[-2][2])
        self.assertTrue(draft.settings.require_fido2)
        self.assertEqual(draft.source, "")
        self.assertTrue(any("Remove required FIDO2" in str(label) for _,label,_ in ui.questions))

    def test_fido2_new_and_existing_keys_bind_the_reviewed_mode(self):
        from login_keys import public_line, SecurityKey
        line = public_line(SecurityKey(bytes(range(32)))).decode().strip()
        for choice, command in (("3", "New-HotStoneKey"), ("4", "Use-HotStoneKey")):
            draft = self.new_draft()
            ui = FakeUI(("choose", "1"), ("choose", choice), ("ask", ""), ("ask", line), ("yes", True))
            wizard.key_step(ui, draft, None)
            self.assertTrue(draft.settings.require_fido2)
            self.assertGreaterEqual(draft.settings.auth_timeout, 90)
            self.assertEqual(draft.source, line)
            self.assertIn("[B | PowerShell]  " + command + " -Fido2", ui.pages[-2][2])
            self.assertTrue(ui.questions[-2][2]["secret"])
            self.assertIsNone(ui.questions[1][2]["default"])
            self.assertIn("PIN", " ".join(ui.pages[-2][2]))

    def test_fido2_does_not_accept_ordinary_public_key_or_downgrade(self):
        from login_keys import public_line, SecurityKey
        line = public_line(SecurityKey(bytes(range(32)))).decode().strip()
        draft = self.new_draft()
        ui = FakeUI(("choose", "1"), ("choose", "3"), ("ask", ""), ("ask", PUBLIC),
                    ("ask", "M"), ("choose", "2"), ("ask", line), ("choose", "4"), ("ask", line), ("yes", True))
        wizard.key_step(ui, draft, None)
        self.assertTrue(draft.settings.require_fido2)
        self.assertEqual(draft.source, line)
        self.assertIn("requires a FIDO2 key", str(ui.pages))
        self.assertEqual(len(ui.notices), 1)

    def test_bad_fido_paste_can_reuse_verified_session_and_credential(self):
        from login_keys import public_line, SecurityKey, fingerprint
        key = SecurityKey(bytes(range(32)))
        line = public_line(key).decode().strip()
        private = "-----BEGIN OPENSSH PRIVATE KEY----- accidental"
        draft = self.new_draft()
        ui = FakeUI(("choose", "1"), ("choose", "3"), ("ask", ""),
                    ("ask", ""), ("ask", fingerprint(key)), ("ask", private),
                    ("ask", line[:-8]), ("ask", line), ("yes", True))
        wizard.key_step(ui, draft, None)
        self.assertTrue(draft.settings.require_fido2)
        self.assertEqual(draft.source, line)
        self.assertEqual(draft.comparison["client"], fingerprint(key))
        self.assertEqual(len(ui.logs), 1)
        self.assertEqual(str(ui.pages).count("New-HotStoneKey -Fido2"), 1)
        self.assertIn("field was empty", str(ui.pages))
        self.assertIn("That was a fingerprint", str(ui.pages))
        self.assertIn("Incomplete key", str(ui.pages))
        self.assertNotIn(private, str(ui.pages + ui.logs + ui.notices))
        self.assertTrue(all(q[2].get("secret") for q in ui.questions[3:-1]))

    def test_windows_rejects_bad_paste_and_unconfirmed_fingerprint_without_reloading(self):
        private = "-----BEGIN OPENSSH PRIVATE KEY----- sensitive data"
        ui = FakeUI(("choose", "1"), ("choose", "1"), ("ask", ""),
                    ("ask", private), ("choose", "2"), ("ask", PUBLIC), ("yes", False),
                    ("choose", "2"), ("ask", PUBLIC), ("yes", True))
        draft = self.new_draft()
        wizard.key_step(ui, draft, None)
        self.assertNotIn("sensitive data", repr(ui.pages) + repr(ui.notices) + repr(ui.logs))
        self.assertEqual(len(ui.logs), 1)
        self.assertEqual(sum(q[0] == "yes" for q in ui.questions), 2)
        self.assertEqual(draft.source, PUBLIC)

    def test_private_key_paste_is_rejected_without_showing_its_contents(self):
        private = "-----BEGIN OPENSSH PRIVATE KEY----- sensitive data"
        ui = FakeUI(("choose", "2"), ("choose", "1"), ("ask", private),
                    ("choose", "2"), ("ask", PUBLIC), ("yes", True))
        draft = self.new_draft()
        wizard.key_step(ui, draft, None)
        self.assertTrue(ui.notices)
        self.assertNotIn("sensitive data", repr(ui.pages) + repr(ui.notices) + repr(ui.logs))
        self.assertEqual(draft.source, PUBLIC)

    def test_unverified_fingerprint_does_not_complete_key_step(self):
        ui = FakeUI(("choose", "2"), ("choose", "1"), ("ask", PUBLIC), ("yes", False),
                    ("choose", "2"), ("ask", PUBLIC), ("yes", True))
        draft = self.new_draft()
        wizard.key_step(ui, draft, None)
        self.assertEqual(sum(q[0] == "yes" for q in ui.questions), 2)
        self.assertEqual(draft.source, PUBLIC)

    def test_optional_deactivation_keeps_autostart_and_defaults_to_preserve(self):
        draft = self.new_draft(admin=True)
        draft.settings = replace(draft.settings, autostart=False)
        ui = FakeUI(("choose", "1"), ("yes", False), ("yes", False))
        with patch.object(wizard, "detect_ssh", return_value=known_openssh()):
            wizard.service_step(ui, draft)
        self.assertEqual(ui.questions[0][2]["default"], "2")
        self.assertIn("Prepare a switch", dict(ui.questions[0][1])["1"])
        self.assertEqual(draft.settings.ssh_policy, "deactivate")
        self.assertTrue(draft.settings.autostart)
        text = " ".join(ui.pages[0][2])
        self.assertIn("All settings can be changed", text)
        self.assertIn("sshd_config stays unchanged", text)

    def test_unknown_ssh_software_has_no_deactivation_choice(self):
        draft = self.new_draft(admin=True)
        report = {"session_software": "unknown", "confidence": "unknown", "services": []}
        ui = FakeUI(("choose", "2"), ("yes", True), ("yes", False), ("yes", True))
        with patch.object(wizard, "detect_ssh", return_value=report):
            wizard.service_step(ui, draft)
        self.assertEqual({key for key, _ in ui.questions[0][1]}, {"2"})
        self.assertEqual(draft.settings.ssh_policy, "keep-active")

    def test_normal_new_user_cannot_choose_deactivation(self):
        draft = self.new_draft(admin=False)
        report = known_openssh()
        # If the unsafe option is offered, the guard must reject it and allow
        # the user to keep the current service. A UI may instead hide it.
        class GuardUI(FakeUI):
            def choose(self, options, **kwargs):
                if not self.questions and "1" not in dict(options):
                    self.answers.popleft()
                return super().choose(options, **kwargs)
        ui = GuardUI(("choose", "1"), ("choose", "2"), ("yes", True), ("yes", False), ("yes", True))
        with patch.object(wizard, "detect_ssh", return_value=report):
            wizard.service_step(ui, draft)
        self.assertEqual(draft.settings.ssh_policy, "keep-active")
        self.assertTrue(ui.notices)

    def test_review_excludes_check_only_for_new_or_privilege_changing_users(self):
        for account in (setup_users.AccountPlan("newuser", True), setup_users.AccountPlan("alice", admin=True)):
            with self.subTest(account=account):
                draft = self.new_draft()
                draft.account = account
                draft.settings = replace(draft.settings, user=account.name)
                ui = FakeUI(("ask", "CHECK"), ("ask", ""), ("ask", "INSTALL"))
                self.assertEqual(wizard.review_step(ui, draft), "apply")
                self.assertNotIn("CHECK", " ".join(ui.pages[-1][2]))
                self.assertEqual(len(ui.notices), 2)
                self.assertFalse(self.base.joinpath("server.toml").exists())

    def test_review_supports_check_only_for_unchanged_existing_account(self):
        draft = self.new_draft()
        draft.account = setup_users.AccountPlan("alice")
        draft.settings = replace(draft.settings, user="alice")
        ui = FakeUI(("ask", "CHECK"))
        self.assertEqual(wizard.review_step(ui, draft), "check")
        self.assertIn("CHECK", " ".join(ui.pages[-1][2]))

    def test_force_check_rejects_new_account_before_any_apply(self):
        draft = self.new_draft()
        with self.assertRaisesRegex(ValueError, "existing user"):
            wizard.review_step(FakeUI(), draft, force_check=True)


class NavigationTests(unittest.TestCase):
    def setUp(self):
        set_language("en")
        self.addCleanup(set_language, "en")
        self.settings = Settings("", "192.0.2.10", 2223, Path("/"), banner="", destination="server.example")
        self.plan = setup_users.AccountPlan("newuser", True, True, "private-value")
        self.seen = []

    def account(self, ui, draft):
        self.seen.append(("account", draft.settings.user))
        draft.account = self.plan
        draft.settings = replace(draft.settings, user="newuser")

    def step(self, name):
        def action(ui, draft, *unused):
            self.seen.append((name, draft.settings.user))
            if name == "key":
                draft.source = PUBLIC
                draft.comparison = {"client": "SHA256:fixture"}
        return action

    def patches(self, *, network=None, review=None):
        patchers = [patch.object(wizard, "account_step", self.account),
                    patch.object(wizard, "network_step", network or self.step("network")),
                    patch.object(wizard, "key_step", self.step("key")),
                    patch.object(wizard, "service_step", self.step("service")),
                    patch.object(wizard, "review_step", review or (lambda *a: "apply"))]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_f2_returns_one_step_and_retains_completed_values(self):
        calls = 0
        def network(ui, draft):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise Navigation("back")
            self.step("network")(ui, draft)
        self.patches(network=network)
        draft, action = wizard.dialog(FakeUI(), self.settings, None)
        self.assertEqual(self.seen[:2], [("account", ""), ("account", "newuser")])
        self.assertEqual(action, "apply")
        self.assertEqual(draft.account.password, "private-value")

    def test_f1_discards_secret_and_propagates_restart(self):
        def network(ui, draft):
            raise Navigation("restart")
        self.patches(network=network)
        with self.assertRaises(Navigation) as caught:
            wizard.dialog(FakeUI(), self.settings, None)
        self.assertEqual(caught.exception.action, "restart")
        self.assertIsNone(self.plan.password)

    def test_cancel_from_review_clears_draft_secret(self):
        def review(*args):
            raise Navigation("cancel")
        self.patches(review=review)
        with self.assertRaises(Navigation) as caught:
            wizard.dialog(FakeUI(), self.settings, None)
        self.assertEqual(caught.exception.action, "cancel")
        self.assertIsNone(self.plan.password)

    def test_edit_choice_returns_to_selected_step_without_applying(self):
        actions = iter(("edit", "check"))
        self.patches(review=lambda *args: next(actions))
        draft, action = wizard.dialog(FakeUI(("choose", "3")), self.settings, None)
        self.assertEqual(action, "check")
        self.assertEqual([name for name, _ in self.seen].count("account"), 1)
        self.assertEqual([name for name, _ in self.seen].count("network"), 2)
        self.assertIs(draft.account, self.plan)

    def test_back_from_account_returns_to_language_selection(self):
        count = 0
        def account(ui, draft):
            nonlocal count
            count += 1
            if count == 1:
                raise Navigation("back")
            self.account(ui, draft)
        self.patches()
        with patch.object(wizard, "account_step", account), patch.object(wizard, "language_step") as language:
            wizard.dialog(FakeUI(), self.settings, None)
        language.assert_called_once()


class SwitchEligibilityTests(unittest.TestCase):
    def test_standard_openssh_is_eligible(self):
        self.assertTrue(wizard.switch_supported(known_openssh()))

    def test_unknown_or_multiplexed_session_is_not_eligible(self):
        for software, confidence in (("unknown", "unknown"), ("OpenSSH", "medium")):
            report = known_openssh()
            report.update(session_software=software, confidence=confidence)
            self.assertFalse(wizard.switch_supported(report))

    def test_custom_active_openssh_is_not_eligible(self):
        report = known_openssh()
        report["services"][0]["supported"] = False
        self.assertFalse(wizard.switch_supported(report))

    def test_parallel_foreign_ssh_service_is_not_eligible(self):
        for software in ("Dropbear", "unknown"):
            with self.subTest(software=software):
                report = known_openssh()
                report["services"].append({"name": "custom-ssh.service", "software": software,
                                           "active": True, "enabled": True, "supported": False})
                self.assertFalse(wizard.switch_supported(report))

    def test_custom_loaded_socket_is_not_eligible_even_when_inactive(self):
        report = known_openssh()
        report["services"][1]["supported"] = False
        self.assertFalse(wizard.switch_supported(report))


if __name__ == "__main__":
    unittest.main()
