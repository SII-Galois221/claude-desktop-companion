import unittest
import subprocess
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from watchdog_core import GuardState, Process, Targets, ROOT, CODE_BASE, request_sigterm, OneShotSignaller
from watchdog_core import probe_pinned_listener


class ProbeCancellationTests(unittest.TestCase):
    def test_slow_handshake_can_succeed_and_timeout_reports_completed_stages(self):
        for result, code, ok, stage in [
            ('200 200 0.01 3.42', 0, True, 'https_response'),
            ('000 200 0.02 0.00', 28, False, 'tls_handshake'),
            ('000 200 0.00 0.00', 28, False, 'tls_handshake'),
            ('000 000 0.00 0.00', 28, False, 'connect_stage_unconfirmed'),
            ('000 000 0.00 0.00', 7, False, 'local_listener_connect'),
            ('000 000 0.02 0.00', 28, False, 'proxy_connect'),
            ('000 200 0.01 1.20', 28, False, 'response_headers')
        ]:
            with self.subTest(result=result):
                proc = Mock(returncode=code)
                proc.communicate.return_value = (result, None)
                report = Mock()
                with patch('watchdog_core.subprocess.Popen', return_value=proc) as launch:
                    self.assertEqual(probe_pinned_listener(report=report), ok)
                args = launch.call_args.args[0]
                self.assertEqual(float(args[args.index('--connect-timeout') + 1]), 5)
                self.assertEqual(float(args[args.index('--max-time') + 1]), 6)
                self.assertEqual(report.call_args.args[0]['stage'], stage)

    def test_pause_terminates_only_owned_curl(self):
        cancelled = threading.Event()
        class FakeCurl:
            returncode = None
            terminated = False
            def communicate(self, timeout):
                cancelled.set()
                raise subprocess.TimeoutExpired('curl', timeout)
            def poll(self): return self.returncode
            def terminate(self):
                self.terminated = True
                self.returncode = -15
            def wait(self, timeout): return self.returncode
        child = FakeCurl()
        with patch('watchdog_core.subprocess.Popen', return_value=child) as launch:
            self.assertFalse(probe_pinned_listener(cancel_event=cancelled))
        self.assertTrue(child.terminated)
        args = launch.call_args.args[0]
        self.assertEqual(args[:2], ['/usr/bin/curl', '--disable'])
        self.assertIn('--head', args)
        self.assertNotIn('--insecure', args)

    def test_already_paused_starts_no_curl(self):
        cancelled = threading.Event()
        cancelled.set()
        with patch('watchdog_core.subprocess.Popen') as launch:
            self.assertFalse(probe_pinned_listener(cancel_event=cancelled))
            launch.assert_not_called()


class TestGuard(unittest.TestCase):
    def test_start_unverified_and_two_failures_latch(self):
        s = GuardState()
        self.assertFalse(s.verified)
        s.probe_result(False, 0)
        self.assertIsNone(s.fault)
        s.probe_result(False, 5)
        self.assertEqual(s.fault, 'egress_probe_failed')
        s.probe_result(True, 10)
        self.assertFalse(s.verified)  # No automatic unlatch/relaunch.

    def test_success_resets_consecutive_failures(self):
        s = GuardState()
        s.probe_result(False, 0)
        s.probe_result(True, 5)
        s.probe_result(False, 10)
        self.assertIsNone(s.fault)
        self.assertTrue(s.verified)

    def test_fast_fault_and_stale_health(self):
        s = GuardState()
        s.probe_result(True, 0)
        s.stale_check(17)
        self.assertEqual(s.fault, 'health_stale')
        s = GuardState()
        s.fast_result(False)
        self.assertEqual(s.fault, 'local_guard_failed')


class TestOwnership(unittest.TestCase):
    def test_pause_cancellation_does_not_consume_one_shot(self):
        old = self.fixture()[0]
        checks, calls = iter([True, False]), []
        helper = OneShotSignaller()
        helper.request([old], apply=True, allowed=lambda: next(checks),
                       read_process=lambda _: old, send=lambda *args: calls.append(args))
        self.assertNotIn(old.identity, helper.sent)
        helper.request([old], apply=True, allowed=lambda: True,
                       read_process=lambda _: old, send=lambda *args: calls.append(args))
        self.assertEqual(len(calls), 1)

    def fixture(self):
        return [
            Process(1, 0, 501, (1, 0), ROOT),
            Process(2, 1, 501, (1, 0), '/Applications/Claude.app/Contents/Helpers/disclaimer'),
            Process(3, 2, 501, (1, 0), CODE_BASE + '/2.1.321/build/claude.app/Contents/MacOS/claude'),
            Process(4, 1, 501, (1, 0), '/bin/bash'),
            Process(5, 0, 501, (1, 0), '/opt/homebrew/bin/claude'),
            Process(6, 99, 501, (1, 0), '/Applications/Claude.app/Contents/Helpers/chrome-native-host'),
            Process(7, 0, 502, (1, 0), ROOT),
        ]

    def test_descendants_only_and_no_unrelated_cli(self):
        self.assertEqual({p.pid for p in Targets(501).update(self.fixture())}, {1, 2, 3})

    def test_tracked_orphan_remains_but_pid_reuse_does_not(self):
        t = Targets(501)
        t.update(self.fixture())
        old = self.fixture()[2]
        orphan = Process(old.pid, 0, old.uid, old.started, old.path)
        self.assertEqual([p.pid for p in t.update([orphan])], [3])
        reused = Process(old.pid, 0, old.uid, (9, 0), old.path)
        self.assertEqual(t.update([reused]), [])

    def test_dry_run_and_identity_recheck(self):
        old = self.fixture()[0]
        calls = []
        fake_send = lambda *args: calls.append(args)
        request_sigterm([old], read_process=lambda _: old, send=fake_send)
        self.assertEqual(calls, [])
        reused = Process(old.pid, old.ppid, old.uid, (2, 0), old.path)
        request_sigterm([old], apply=True, read_process=lambda _: reused, send=fake_send)
        self.assertEqual(calls, [])
        request_sigterm([old], apply=True, read_process=lambda _: old, send=fake_send)
        self.assertEqual(len(calls), 1)  # Stub only, no signal sent.

    def test_signed_native_cli_is_independent_of_shell_tmux_and_desktop(self):
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            binary = root/'claude.exe'
            binary.touch()
            entry = root/'claude'
            entry.symlink_to(binary)
            records = [
                Process(10, 1, 501, (1, 0), '/bin/zsh'),
                Process(11, 10, 501, (1, 0), str(binary)),
                Process(12, 1, 501, (1, 0), '/opt/homebrew/bin/tmux'),
                Process(13, 12, 501, (1, 0), '/bin/zsh'),
                Process(14, 13, 501, (1, 0), str(binary)),
                Process(15, 1, 502, (1, 0), str(binary)),
                Process(16, 14, 501, (1, 0), '/usr/bin/ssh'),
                Process(17, 10, 501, (1, 0), '/tmp/claude.exe'),
            ]
            with (patch('watchdog_core.CLI_ENTRY_POINTS', (entry,)),
                  patch('watchdog_core.cli_signing_hash', return_value=b'hash'),
                  patch('watchdog_core.cli_signature_valid', return_value=True) as verify):
                self.assertFalse(Targets(501).update(records))
                targets = Targets(501, include_cli=True)
                matches = targets.update(records)
                self.assertEqual([p.pid for p in matches], [11, 14])
                self.assertTrue(all(p.cli_cdhash == b'hash' for p in matches))
                self.assertEqual(targets.cli_identities, {p.identity for p in matches})
                entry.unlink()
                targets.update(records)
                self.assertEqual(len(targets.cli_identities), 2)
                verify.assert_called_once_with(11)
                self.assertEqual(targets.update([]), [])
                self.assertEqual(targets.cli_identities, set())

    def test_unverifiable_cli_is_retried_and_signature_changes_require_new_verification(self):
        process = Process(20, 1, 501, (7, 0), '/example/claude')
        targets = Targets(501, include_cli=True)
        with (patch('watchdog_core.cli_entry_paths', return_value={process.path}),
              patch('watchdog_core.cli_signing_hash', return_value=b'first') as live_hash,
              patch('watchdog_core.cli_signature_valid', side_effect=[False, True, False]) as verify):
            self.assertFalse(targets.update([process]))
            self.assertEqual([p.pid for p in targets.update([process])], [20])
            live_hash.return_value = b'replacement'
            self.assertFalse(targets.update([process]))
            self.assertEqual(verify.call_count, 3)

    def test_orca_only_signed_versioned_claude_for_this_user(self):
        root = Path('/example/orca/agent-runtimes/claude')
        def process(pid, subpath, uid=501):
            return Process(pid, 1, uid, (7, 0), str(root / subpath))
        records = [process(40, '2.1.358/claude'), process(41, '2.2.0-beta.1/claude'),
                   process(42, '2.1.358/claude', 502), process(43, 'dev/claude'),
                   process(44, '2.1.358/orca-provider-exec'), process(45, '2.1.358/tool/claude'),
                   process(46, '2.1.358/claude.exe'), process(47, '2.0.0/claude'),
                   process(48, '/tmp/orca/agent-runtimes/claude/2.1.358/claude')]
        with (patch('watchdog_core.ORCA_CLI_VERSIONS', root),
              patch('watchdog_core.cli_entry_paths', return_value=set()),
              patch('watchdog_core.cli_signing_hash', side_effect=lambda pid: bytes([pid])),
              patch('watchdog_core.cli_signature_valid', side_effect=lambda pid: pid != 47)):
            self.assertFalse(Targets(501).update(records))
            targets = Targets(501, include_cli=True)
            selected = targets.update(records)
            self.assertEqual([p.pid for p in selected], [40, 41])
            self.assertEqual(targets.cli_identities, {p.identity for p in selected})
            self.assertEqual(targets.update([]), [])

    def test_running_older_official_native_release_survives_guard_restart(self):
        process = Process(30, 1, 501, (5, 0), '/example/versions/2.1.228')
        other = Process(31, 1, 501, (5, 0), '/example/versions/node')
        with (patch('watchdog_core.CLI_VERSIONS', Path('/example/versions')),
              patch('watchdog_core.cli_entry_paths', return_value={'/example/versions/2.1.229'}),
              patch('watchdog_core.cli_signing_hash', return_value=b'old'),
              patch('watchdog_core.cli_signature_valid', return_value=True)):
            self.assertEqual([p.pid for p in Targets(501, include_cli=True).update([process, other])], [30])

    def test_read_only_audit_evidence_only_reuses_exact_pid_birth_and_live_hash(self):
        p = Process(30, 1, 501, (5, 0), '/example/cli')
        adjacent = Process(31, 1, 501, p.started, p.path)
        with (patch('watchdog_core.cli_entry_paths', return_value={p.path}),
              patch('watchdog_core.cli_signing_hash', return_value=b'digest') as live_hash,
              patch('watchdog_core.cli_signature_valid', return_value=False) as verify):
            recent = {(p.pid, p.started, b'digest'), (adjacent.pid, (4, 0), b'digest')}
            tracker = Targets(501, include_cli=True)
            self.assertEqual([q.pid for q in tracker.update([p, adjacent], recent_cli=recent)], [p.pid])
            verify.assert_called_once_with(adjacent.pid)
            live_hash.return_value = b'replaced'
            self.assertFalse(tracker.update([p], recent_cli=recent))
            verify.assert_called_with(p.pid)

    def test_cli_rechecks_running_code_before_signal_even_if_path_and_pid_stay_the_same(self):
        process = Process(40, 1, 501, (1, 0), '/example/claude', cli_cdhash=b'first')
        send = Mock()
        with patch('watchdog_core.cli_signing_hash', return_value=b'second'):
            self.assertEqual(request_sigterm([process], apply=True, read_process=lambda _: process,
                                             send=send), (0, 0))
        send.assert_not_called()

    def test_one_shot_prevents_second_term_abrupt_exit(self):
        old = self.fixture()[0]
        calls = []
        helper = OneShotSignaller()
        for _ in range(3):
            helper.request([old], apply=True, read_process=lambda _: old,
                           send=lambda *args: calls.append(args))
        self.assertEqual(len(calls), 1)


if __name__ == '__main__':
    unittest.main()
