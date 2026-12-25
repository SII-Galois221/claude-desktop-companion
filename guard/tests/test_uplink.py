import subprocess
import unittest
from unittest.mock import Mock

from uplink import Uplink, _read, links_confirm_down, physical_path


def device(name, status, flags='UP,BROADCAST,RUNNING'):
    return f'{name}: flags=8843<{flags}> mtu 1500\n\tstatus: {status}\n'


TUN = 'utun1024: flags=8051<UP,POINTOPOINT,RUNNING> mtu 1500\n\tinet 198.18.0.1 netmask 0xfffe0000\n'
OFF = device('en0', 'inactive') + device('en7', 'inactive') + TUN
WIFI_UP = device('en0', 'active') + device('en7', 'inactive') + TUN
USB_UP = device('en0', 'inactive') + device('en7', 'active') + TUN
NO_PHYSICAL = 'Network information\nNetwork interfaces: utun1024\n'
WIFI = 'Network information\nNetwork interfaces: utun1024 en0\n'
USB = 'Network information\nNetwork interfaces: en7 utun1024\n'


class UplinkTests(unittest.TestCase):
    def sample(self, monitor, nwi, links, when):
        results = [nwi, links]
        read = Mock(side_effect=results)
        fault = monitor.check(read, lambda: when)
        self.assertTrue(all(call.args[0][0] in ('/sbin/ifconfig', '/usr/sbin/scutil')
                            for call in read.call_args_list))
        return fault

    def test_down_requires_two_fresh_hardware_observations_despite_live_tun(self):
        m = Uplink()
        self.assertIsNone(self.sample(m, WIFI, WIFI_UP, 5))
        self.assertIsNone(self.sample(m, NO_PHYSICAL, OFF, 6))
        self.assertEqual(self.sample(m, NO_PHYSICAL, OFF, 7), 'uplink_lost')
        self.assertIsNone(self.sample(m, WIFI, WIFI_UP, 8))
        self.assertEqual(m.generation, 1)

    def test_usb_handover_and_one_missing_sample_are_not_an_outage(self):
        m = Uplink()
        for t, (nwi, links) in enumerate([(WIFI, WIFI_UP), (NO_PHYSICAL, OFF), (USB, USB_UP), (USB, USB_UP)]):
            self.assertIsNone(self.sample(m, nwi, links, t))
        self.assertEqual(m.path, ('en7',))
        self.assertEqual(m.generation, 1)

    def test_same_wifi_after_short_link_drop_requests_revalidation(self):
        m = Uplink()
        for t, (nwi, links) in enumerate([(WIFI, WIFI_UP), (NO_PHYSICAL, OFF), (WIFI, WIFI_UP)]):
            self.assertIsNone(self.sample(m, nwi, links, t))
        self.assertEqual(m.generation, 1)

    def test_stale_cached_primary_cannot_hide_actual_carrier_loss(self):
        m = Uplink()
        self.assertIsNone(self.sample(m, WIFI, WIFI_UP, 5))
        self.assertIsNone(self.sample(m, WIFI, OFF, 6))
        self.assertEqual(self.sample(m, WIFI, OFF, 7), 'uplink_lost')

    def test_alternate_active_or_unknown_link_blocks_disconnect_verdict(self):
        for hardware in (device('en7', 'active'), device('bridge0', 'active'),
                         'custom0: flags=1<UP> mtu 1500\n\tinet 192.0.2.2\n'):
            with self.subTest(hardware=hardware):
                self.assertFalse(links_confirm_down(OFF + hardware))
        self.assertFalse(links_confirm_down(''))
        self.assertFalse(links_confirm_down(TUN))

    def test_aborted_and_old_checks_cannot_combine_to_stop(self):
        m = Uplink()
        for t, value in [(1, NO_PHYSICAL), (10, NO_PHYSICAL),
                         (11, subprocess.TimeoutExpired('scutil', 1)),
                         (12, NO_PHYSICAL), (13, 'unrecognized output'), (14, NO_PHYSICAL)]:
            self.assertIsNone(self.sample(m, value, OFF, t))

    def test_no_configd_network_replies_are_checked_against_hardware(self):
        from unittest.mock import patch
        empty = subprocess.CompletedProcess([], 1, 'No network information\n', '')
        with patch('uplink.subprocess.run', return_value=empty):
            self.assertEqual(_read(['/usr/sbin/scutil', '--nwi']).strip(), 'No network information')
            with self.assertRaises(subprocess.CalledProcessError):
                _read(['/sbin/ifconfig', '-a'])
        self.assertEqual(physical_path('Network interfaces: en7 en0 utun1024\n'), ('en7','en0'))
        self.assertIsNone(self.sample(Uplink(), 'No network information', OFF, 1))
