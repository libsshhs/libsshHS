"""Meaningful PAM lifecycle regressions without creating privileged sessions."""
import ctypes as C
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "src" / "hotstone-login"
sys.path.insert(0, str(SOURCE))
import pam_session as pam


class FakePam:
    def __init__(self, fail=None, environment=None):
        self.fail = fail or {}
        self.environment = environment or {}
        self.calls = []
        self.items = {}
        self.username = C.create_string_buffer(b"alice")

    def conversation(self, *_):
        return pam.PAM_CONV_ERR

    def start(self, service, user, conversation, out):
        self.calls.append(("start", service, user))
        self.username = C.create_string_buffer(user)
        self.conversation_pointer = C.cast(conversation, C.POINTER(pam.PamConversation))
        C.cast(out, C.POINTER(C.c_void_p))[0] = C.c_void_p(42)
        return self.fail.get("start", 0)

    def set_item(self, handle, kind, value):
        self.calls.append(("set_item", kind))
        self.items[kind] = C.string_at(value)
        return self.fail.get("set_item", 0)

    def get_item(self, handle, kind, out):
        self.calls.append(("get_item", kind))
        C.cast(out, C.POINTER(C.c_void_p))[0] = C.cast(self.username, C.c_void_p)
        return self.fail.get("get_item", 0)

    def acct_mgmt(self, handle, flags):
        self.calls.append(("acct_mgmt", flags))
        if "remap" in self.fail:
            self.username = C.create_string_buffer(self.fail["remap"])
        return self.fail.get("acct_mgmt", 0)

    def setcred(self, handle, flags):
        raise AssertionError("The auth-deny PAM service cannot establish or delete credentials")

    def authenticate(self, *_):
        raise AssertionError("SSH authentication must not use a permissive PAM authentication stack")

    def open_session(self, handle, flags):
        self.calls.append(("open_session", flags))
        if "remap_session" in self.fail:
            self.username = C.create_string_buffer(self.fail["remap_session"])
        return self.fail.get("open_session", 0)

    def close_session(self, handle, flags):
        self.calls.append(("close_session", flags))
        if self.fail.get("raise_close"):
            raise OSError("test teardown error")
        return self.fail.get("close_session", 0)

    def end(self, handle, status):
        self.calls.append(("end", status))
        return self.fail.get("end", 0)

    def getenv(self, handle, name):
        self.calls.append(("getenv", name))
        return self.environment.get(name)

    def strerror(self, handle, status):
        return b"Denied by test policy"


class PamLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.stack = []
        for target, attribute, value in ((pam.os, "getresuid", (0, 0, 0)),
                                         (pam.os, "getresgid", (0, 0, 0))):
            context = patch.object(target, attribute, return_value=value)
            context.start()
            self.addCleanup(context.stop)
        lookup = patch.object(pam.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1000))
        lookup.start()
        self.addCleanup(lookup.stop)

    def transaction(self, api=None, **kwargs):
        return pam.PamSession("alice", rhost="192.0.2.7", _api=api or FakePam(), **kwargs)

    @staticmethod
    def names(api):
        return [call[0] for call in api.calls]

    def test_account_policy_check_opens_no_session_or_credentials(self):
        api = FakePam()
        pam.check_account("alice", rhost="192.0.2.7", _api=api)
        self.assertIn("acct_mgmt", self.names(api))
        self.assertNotIn("open_session", self.names(api))
        self.assertNotIn("establish_cred", self.names(api))
        self.assertEqual(self.names(api)[-1], "end")
        self.assertEqual(api.items[pam.PAM_TTY], b"ssh")

    def test_session_runs_account_check_before_session_without_auth_credentials(self):
        api = FakePam()
        with self.transaction(api, tty="/dev/pts/17"):
            self.assertEqual(api.items[pam.PAM_RHOST], b"192.0.2.7")
            self.assertEqual(api.items[pam.PAM_TTY], b"/dev/pts/17")
            self.assertEqual(api.items[pam.PAM_RUSER], b"alice")
            self.assertEqual(api.calls[0], ("start", b"hotstone-login", b"alice"))
        actions = self.names(api)
        self.assertLess(actions.index("acct_mgmt"), actions.index("open_session"))
        self.assertNotIn("setcred", actions)
        self.assertEqual(actions[-2:], ["close_session", "end"])

    def test_expired_account_is_rejected_without_session(self):
        api = FakePam({"acct_mgmt": pam.PAM_ACCT_EXPIRED})
        with self.assertRaises(pam.PamError) as caught:
            self.transaction(api).open()
        self.assertEqual(caught.exception.status, pam.PAM_ACCT_EXPIRED)
        self.assertNotIn("open_session", self.names(api))
        self.assertNotIn("establish_cred", self.names(api))
        self.assertEqual(api.calls[-1], ("end", pam.PAM_ACCT_EXPIRED))

    def test_password_renewal_requirement_is_denied(self):
        api = FakePam({"acct_mgmt": pam.PAM_NEW_AUTHTOK_REQD})
        with self.assertRaises(pam.PamError) as caught:
            pam.check_account("alice", rhost="192.0.2.7", _api=api)
        self.assertEqual(caught.exception.status, pam.PAM_NEW_AUTHTOK_REQD)
        self.assertEqual(self.names(api)[-1], "end")
        self.assertNotIn("open_session", self.names(api))

    def test_pam_access_denial_is_propagated(self):
        api = FakePam({"acct_mgmt": pam.PAM_PERM_DENIED})
        with self.assertRaises(pam.PamError):
            self.transaction(api).open()
        self.assertEqual(api.calls[-1], ("end", pam.PAM_PERM_DENIED))

    def test_authenticate_and_setcred_are_never_called_for_verified_ssh_login(self):
        api = FakePam()  # Both forbidden methods raise immediately if invoked.
        with self.transaction(api):
            self.assertIn("open_session", self.names(api))
        self.assertEqual(self.names(api)[-2:], ["close_session", "end"])

    def test_real_runtime_validates_local_policy_before_loading_pam(self):
        with patch.object(pam, 'validate_pam_policy', side_effect=PermissionError('unsafe local policy')), \
                patch.object(pam, 'LibPam') as load:
            with self.assertRaisesRegex(PermissionError, 'unsafe local policy'):
                pam.PamSession('alice', rhost='127.0.0.1').open()
            load.assert_not_called()

    def test_real_runtime_proceeds_only_after_successful_local_policy_validation(self):
        api = FakePam()
        with patch.object(pam, 'validate_pam_policy') as validate, \
                patch.object(pam, 'LibPam', return_value=api):
            with pam.PamSession('alice', rhost='127.0.0.1'):
                validate.assert_called_once_with()
                self.assertIn('open_session', self.names(api))

    def test_partial_open_failure_still_closes_then_ends(self):
        api = FakePam({"open_session": 14})
        with self.assertRaises(pam.PamError):
            self.transaction(api).open()
        self.assertEqual(self.names(api)[-2:], ["close_session", "end"])
        self.assertEqual(api.calls[-1], ("end", 14))

    def test_start_failure_with_partial_handle_is_ended(self):
        api = FakePam({"start": 3})
        with self.assertRaises(pam.PamError):
            self.transaction(api).open()
        self.assertEqual(self.names(api), ["start", "end"])

    def test_set_item_failure_is_ended(self):
        api = FakePam({"set_item": 3})
        with self.assertRaises(pam.PamError):
            self.transaction(api).open()
        self.assertNotIn("acct_mgmt", self.names(api))
        self.assertEqual(self.names(api)[-1], "end")

    def test_modules_cannot_change_verified_account(self):
        for key in ("remap", "remap_session"):
            with self.subTest(stage=key):
                api = FakePam({key: b"mallory"})
                with self.assertRaises(pam.PamError):
                    self.transaction(api).open()
                self.assertEqual(self.names(api)[-1], "end")

    def test_end_runs_even_when_teardown_returns_errors(self):
        api = FakePam({"close_session": 14})
        transaction = self.transaction(api).open()
        with self.assertRaises(pam.PamError):
            transaction.close()
        self.assertEqual(self.names(api)[-2:], ["close_session", "end"])
        self.assertFalse(transaction._handle.value)
        count = len(api.calls)
        transaction.close()
        self.assertEqual(len(api.calls), count)

    def test_original_exception_is_preserved_despite_cleanup_failure(self):
        api = FakePam({"raise_close": True})
        original = RuntimeError("command startup failed")
        with self.assertRaises(RuntimeError) as caught:
            with self.transaction(api):
                raise original
        self.assertIs(caught.exception, original)
        self.assertTrue(original.__notes__)
        self.assertEqual(self.names(api)[-2:], ["close_session", "end"])

    def test_reopening_or_reusing_transaction_is_refused(self):
        transaction = self.transaction().open()
        with self.assertRaises(RuntimeError):
            transaction.open()
        transaction.close()
        with self.assertRaises(RuntimeError):
            transaction.open()

    def test_uid_zero_alias_is_rejected(self):
        with patch.object(pam.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=0)):
            api = FakePam()
            with self.assertRaises(pam.PamError):
                self.transaction(api).open()
            self.assertEqual(api.calls, [])

    def test_unknown_unix_account_is_rejected(self):
        with patch.object(pam.pwd, "getpwnam", side_effect=KeyError("alice")):
            api = FakePam()
            with self.assertRaises(pam.PamError) as caught:
                self.transaction(api).open()
            self.assertEqual(caught.exception.status, pam.PAM_USER_UNKNOWN)
            self.assertEqual(api.calls, [])

    def test_unprivileged_monitor_is_rejected_before_loading_pam(self):
        for ids in ((1000, 1000, 1000), (1000, 0, 0), (0, 0, 1000)):
            with self.subTest(ids=ids), patch.object(pam.os, "getresuid", return_value=ids):
                api = FakePam()
                with self.assertRaises(PermissionError):
                    self.transaction(api).open()
                self.assertEqual(api.calls, [])

    def test_monitor_must_remain_privileged_for_cleanup(self):
        transaction = self.transaction().open()
        with patch.object(pam.os, "getresuid", return_value=(1000, 1000, 1000)):
            with self.assertRaises(PermissionError):
                transaction.close()
        transaction.close()

    def test_environment_cannot_override_trusted_identity_or_loaders(self):
        api = FakePam(environment={b"LANG": b"de_DE.UTF-8", b"XDG_SESSION_ID": b"c42",
                                   b"HOME": b"/attack", b"PATH": b"/attack",
                                   b"LD_PRELOAD": b"/attack.so", b"SSH_CONNECTION": b"forged"})
        with self.transaction(api) as transaction:
            self.assertEqual(transaction.environment(), {"LANG": "de_DE.UTF-8", "XDG_SESSION_ID": "c42"})

    def test_environment_is_unavailable_outside_open_session(self):
        transaction = self.transaction()
        with self.assertRaises(RuntimeError):
            transaction.environment()
        transaction.open().close()
        with self.assertRaises(RuntimeError):
            transaction.environment()

    def test_invalid_identity_peer_and_terminal_are_rejected(self):
        for username in ("root", "", "a\x00b", "alice\n", "/etc/pam.d/login"):
            with self.subTest(username=username), self.assertRaises(ValueError):
                pam.PamSession(username, rhost="192.0.2.7")
        for remote in ("host.example", "192.0.2.7\n", "fe80::1%eth0"):
            with self.subTest(remote=remote), self.assertRaises(ValueError):
                pam.PamSession("alice", rhost=remote)
        for terminal in ("/dev/tty0", "/dev/pts/1\n", "../../etc/shadow", "pts/1"):
            with self.subTest(terminal=terminal), self.assertRaises(ValueError):
                self.transaction(tty=terminal)


class NativeConversationTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = pam.LibPam()
        except OSError as error:
            self.skipTest(f"Linux-PAM is unavailable: {error}")

    def conversation(self, styles):
        messages = [pam.PamMessage(style, b"Never expose this PAM text") for style in styles]
        pointers = (C.POINTER(pam.PamMessage) * len(messages))(*(C.pointer(message) for message in messages))
        responses = C.POINTER(pam.PamResponse)()
        callback = pam.ConversationCallback(self.api.conversation)
        code = callback(len(messages), pointers, C.byref(responses), None)
        return code, responses

    def test_native_abi_load_and_informational_memory_ownership(self):
        code, responses = self.conversation([pam.PAM_TEXT_INFO, pam.PAM_ERROR_MSG])
        try:
            self.assertEqual(code, pam.PAM_SUCCESS)
            self.assertTrue(responses)
            for index in range(2):
                self.assertFalse(responses[index].resp)
                self.assertEqual(responses[index].resp_retcode, 0)
        finally:
            if responses:
                self.api.libc.free(C.cast(responses, C.c_void_p))

    def test_native_callback_rejects_password_and_username_prompts(self):
        for style in (1, 2, 0, 5, 100):
            with self.subTest(style=style):
                code, responses = self.conversation([pam.PAM_TEXT_INFO, style])
                self.assertEqual(code, pam.PAM_CONV_ERR)
                self.assertFalse(responses)

    def test_zero_and_excess_message_counts_are_refused(self):
        for styles in ([], [pam.PAM_TEXT_INFO] * 33):
            code, responses = self.conversation(styles)
            self.assertEqual(code, pam.PAM_CONV_ERR)
            self.assertFalse(responses)

    def test_fixed_packaged_policy_applies_account_and_session_checks(self):
        text = (SOURCE.parents[1] / "packaging/pam.d/hotstone-login").read_text()
        for expected in ("pam_nologin.so", "pam_access.so", "@include common-account",
                         "pam_loginuid.so", "pam_limits.so", "@include common-session", "pam_lastlog2.so"):
            self.assertIn(expected, text)
        self.assertNotIn("common-auth", text)
        self.assertNotIn("common-password", text)
        self.assertIn("auth       required     pam_deny.so", text)
        self.assertNotIn("pam_permit.so", text)

    def test_native_pam_authenticate_rejects_the_packaged_auth_policy(self):
        start = getattr(self.api.dll, 'pam_start_confdir', None)
        if start is None:
            self.skipTest('Linux-PAM pam_start_confdir is required for an isolated auth policy')
        start.argtypes = [C.c_char_p, C.c_char_p, C.POINTER(pam.PamConversation),
                          C.c_char_p, C.POINTER(C.c_void_p)]
        start.restype = C.c_int
        authenticate = self.api.dll.pam_authenticate
        authenticate.argtypes, authenticate.restype = [C.c_void_p, C.c_int], C.c_int
        policy = (SOURCE.parents[1] / 'packaging/pam.d/hotstone-login').read_text()
        auth_lines = [line for line in policy.splitlines() if line.startswith('auth ')]
        with tempfile.TemporaryDirectory(prefix='hotstone-pam-deny-fixture-') as name:
            (Path(name) / 'hotstone-auth-fixture').write_text('\n'.join(auth_lines) + '\n')
            (Path(name) / 'hotstone-positive-control').write_text('auth required pam_permit.so\n')

            def invoke(service):
                handle = C.c_void_p()
                callback = pam.ConversationCallback(self.api.conversation)
                conversation = pam.PamConversation(callback, None)
                code = start(service, b'fixture', C.byref(conversation),
                             os.fsencode(name), C.byref(handle))
                self.assertEqual(code, pam.PAM_SUCCESS)
                try:
                    return authenticate(handle, pam.PAM_SILENT)
                finally:
                    self.api.end(handle, code)

            # Some restricted containers reject even pam_permit at the PAM
            # dispatcher/audit boundary. Such an environment cannot prove
            # that the service itself denied authentication.
            positive = invoke(b'hotstone-positive-control')
            if positive != pam.PAM_SUCCESS:
                self.skipTest(f'Isolated PAM positive control is blocked (status {positive}); '
                              'full PAM dispatcher denial needs a supported host')
            self.assertEqual(invoke(b'hotstone-auth-fixture'), 7)

    def test_native_pam_deny_module_returns_auth_error(self):
        candidates = [Path('/usr/lib/x86_64-linux-gnu/security/pam_deny.so'),
                      Path('/lib/x86_64-linux-gnu/security/pam_deny.so')]
        target = next((path for path in candidates if path.is_file()), None)
        if target is None:
            self.skipTest('The native Debian/amd64 pam_deny module is unavailable')
        module = C.CDLL(str(target))
        deny = module.pam_sm_authenticate
        deny.argtypes = [C.c_void_p, C.c_int, C.c_int, C.POINTER(C.c_char_p)]
        deny.restype = C.c_int
        # pam_deny never reads a handle or starts a session: every caller is
        # rejected. This is native module evidence, not a root PAM login.
        self.assertEqual(deny(None, pam.PAM_SILENT, 0, None), 7)


if __name__ == "__main__":
    unittest.main()
