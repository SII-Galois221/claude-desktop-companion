"""Regression coverage for the 07:53 mixed controller/scutil timeout sequence."""
from concurrent.futures import Future
from types import SimpleNamespace
from unittest.mock import Mock, patch
import subprocess
import unittest
import daemon as d


class LocalReviewTests(unittest.TestCase):
    def setUp(self):
        log = patch('daemon.log')
        self.events = log.start()
        self.addCleanup(log.stop)
        self.s = d.State('tun', pinned=True)
        self.s.control(d.Control(False, 1, 'epoch'))
        self.s.local(None, 0)
        self.s.result(True, 0)
        self.cfg = SimpleNamespace(proxy='http://127.0.0.1:17897',expected_exit='192.0.2.1')
        self.pending = Future()
        self.pool = Mock()
        self.pool.submit.return_value = self.pending

    def local(self, fault, t):
        self.s.local(fault, t)
        self.s.review.tick(self.s, self.cfg, self.pool, t)
        return self.s.fault

    def test_actual_incident_timeline_repeated_soft_timeouts_with_proof(self):
        self.assertIsNone(self.local('controller_unavailable',0))
        self.assertEqual(self.pool.submit.call_args.args[:3],
                         (d.verify_exit,self.cfg.proxy,self.cfg.expected_exit))
        self.pending.set_result(True)
        self.assertIsNone(self.local('system_proxy_check_failed',3))
        self.assertEqual(self.s.name(True, now=3),'local_exit_verified')
        self.assertFalse(self.s.healthy_verified(True,now=3))
        second = self.pool.submit.return_value = Future()
        self.assertIsNone(self.local('system_proxy_check_failed',12))
        self.assertEqual(self.pool.submit.call_count,2)
        second.set_result(True)
        self.assertIsNone(self.local('local_proxy_check_failed',18))
        self.assertIsNone(self.local(None,19))
        self.assertIsNone(self.s.review.started)

    def test_persistent_failure_needs_failed_review_too(self):
        self.local('controller_unavailable',1)
        self.pending.set_result('egress_identity_unavailable')
        self.assertIsNone(self.local('system_proxy_check_failed',2))
        self.assertEqual(self.local('system_proxy_check_failed',3),'local_exit_unverified')

    def test_mismatch_immediate_even_if_diagnostics_recover(self):
        self.local('system_proxy_check_failed',1)
        self.pending.set_result('egress_ip_changed')
        self.assertEqual(self.local(None,2),'egress_ip_changed')

    def test_hung_review_has_deadline(self):
        for t in [0,1,2,3,14]:
            self.assertIsNone(self.local('tun_route_check_failed',t))
        self.assertEqual(self.local('controller_unavailable',15),'local_exit_unverified')
        self.assertTrue(self.pending.cancelled())

    def test_verified_ip_does_not_replace_policy_indefinitely(self):
        self.local('controller_unavailable',0)
        for t in range(1,61):
            if not self.pool.submit.return_value.done():
                self.pool.submit.return_value.set_result(True)
            self.pool.submit.return_value=Future()
            result=self.local('configuration_check_failed',t)
            self.assertEqual(result,'local_checks_unavailable' if t==60 else None)

    def test_no_stale_green_when_recovered_before_review(self):
        self.local('controller_unavailable',1)
        self.assertIsNone(self.local(None,2))
        self.assertTrue(self.pending.cancelled())
        self.assertFalse(self.s.healthy_verified(True,now=2))

    def test_pause_cancels_pending_exit_probe(self):
        self.local('controller_unavailable',0)
        cancel = self.s.review.cancel
        self.s.control(d.Control(True,2,'pause'))
        self.assertTrue(cancel.is_set())
        self.assertIsNone(self.s.review.started)
        self.assertIsNone(self.s.fault)

    def test_hard_fault_takes_precedence(self):
        self.local('system_proxy_check_failed',0)
        self.pending.set_result(True)
        self.assertEqual(self.local('uplink_lost',1),'uplink_lost')

    def test_unreadable_scutil_does_not_mask_refused_listener_or_tun_off(self):
        config = Mock(network_mode='tun', expected_exit=self.cfg.expected_exit, next_rule_check=0)
        config.uplink.check.return_value=None
        with patch('daemon.subprocess.run',side_effect=subprocess.TimeoutExpired('scutil',1)), \
             patch('daemon.socket.create_connection', side_effect=ConnectionRefusedError):
            self.assertEqual(d.fast_check(config),'local_proxy_unavailable')
        with patch('daemon.subprocess.run',side_effect=subprocess.TimeoutExpired('scutil',1)), \
             patch('daemon.socket.create_connection'), \
             patch('daemon.tun_controller_check',return_value=('tun_disabled',None)):
            self.assertEqual(d.fast_check(config),'tun_disabled')
