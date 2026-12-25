"""Observe the macOS underlay using local kernel/configd state only."""
import re
import subprocess
import time


_UPLINK = re.compile(r'(?:en|bridge|bond|vlan|ppp|pdp_ip)\d+$')
_AUXILIARY = re.compile(r'(?:lo|utun|gif|stf|ap|awdl|llw|anpi|pktap|ipsec)\d+$')
_NETWORK_INFO = re.compile(r'^Network interfaces:\s*([^\n]*)$', re.M)
_IFCONFIG_BLOCK = re.compile(r'^(\w+): flags=\w+<([^>]+)>[^\n]*\n((?:[ \t][^\n]*\n?)*)', re.M)


def is_uplink(name):
    return isinstance(name, str) and _UPLINK.fullmatch(name) is not None


def physical_path(nwi):
    """Preserve the OS ordering so a new primary service triggers revalidation."""
    match = _NETWORK_INFO.search(nwi)
    if not match:
        return ()
    return tuple(name for name in match[1].split() if is_uplink(name))


def links_confirm_down(ifconfig):
    """Require positive hardware evidence. Unknown or still-active links abstain."""
    observed = False
    for name, flags, details in _IFCONFIG_BLOCK.findall(ifconfig):
        if _AUXILIARY.fullmatch(name):
            continue
        if not _UPLINK.fullmatch(name):
            if 'UP' in flags.split(',') and re.search(r'^\s+inet6? ', details, re.M):
                return False
            continue
        observed = True
        if 'UP' not in flags.split(','):
            continue
        if not re.search(r'^\s*status:\s+inactive\s*$', details, re.M):
            return False
    return observed


def _read(command):
    result = subprocess.run(command, capture_output=True, timeout=1, text=True)
    if result.returncode and not (command[-1] == '--nwi' and
                                  result.stdout.strip() == 'No network information'):
        result.check_returncode()
    return result.stdout


class Uplink:
    def __init__(self):
        self.path = None
        self.generation = 0
        self.last_down = None

    def check(self, read=_read, clock=time.monotonic):
        now = clock()
        try:
            nwi = read(['/usr/sbin/scutil', '--nwi'])
            path = physical_path(nwi)
            if not (_NETWORK_INFO.search(nwi) or nwi.strip() == 'No network information'
                    or ('IPv4 network interface information' in nwi and
                        'IPv6 network interface information' in nwi)):
                self.last_down = None
                return None
            # configd can briefly retain the old primary after Wi-Fi drops.
            # Read link status even with a listed path; a live alternate USB
            # or Ethernet link vetoes a verdict about complete disconnection.
            offline = links_confirm_down(read(['/sbin/ifconfig', '-a']))
        except (OSError, subprocess.SubprocessError):
            self.last_down = None
            return None
        if not offline:
            if path:
                if self.path is not None and (path != self.path or self.last_down is not None):
                    self.generation += 1
                self.path = path
            self.last_down = None
            return None
        previous = self.last_down
        self.last_down = now
        # Never combine evidence across a pause, sleep or long gap. Tolerate
        # a single transition sample when Wi-Fi hands off to another service.
        if previous is not None and 0.35 <= now - previous <= 3.5:
            self.path = ()
            return 'uplink_lost'
        return None
