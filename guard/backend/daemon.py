#!/usr/bin/env python3
"""Local Claude residential-proxy monitor. Dry-run unless --apply is explicit.

The fixed proxy listener is the no-fallback boundary; this monitor requests
application exit after detection. It is not a firewall or immediate kill switch.
No shell commands, user messages, credentials, IP addresses, or argv are logged.
"""
from __future__ import annotations
import argparse
from collections import deque
from concurrent.futures import as_completed, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import relay_failover
from urllib.parse import quote

from config_fingerprint import FileVerifier, VerificationUnavailable, validate_entry
from flows import endpoint, integer, match_connection, read_sockets
from pinned_routes import HOUSE_NODE, SERVICE_DOMAINS, read_rule_prefix, validate_live_rules
from uplink import Uplink

from watchdog_core import (
    BUNDLE, CODE_PATTERN, PROBE_CONNECT_TIMEOUT, PROBE_TIMEOUT, ROOT,
    OneShotSignaller, Targets, probe_pinned_listener, snapshot,
    request_signal, get_process,
)

PROBE_URLS = ('https://www.gstatic.com/generate_204',
              'https://www.apple.com/library/test/success.html')
ACTIVE_PROBE_INTERVAL = 8.0
FORCED_PROBE_INTERVAL = 60.0
PRIMARY_PROBE_TIMEOUT = 3.0
MIN_CONFIRMATION_AGE = 1.0
LOCAL_CONFIRMATION_FAILURES = 3
LOCAL_EXIT_TIMEOUT = 15.0
LOCAL_REVIEW_LIMIT = 60.0
SOFT_LOCAL_FAILURES = {'system_proxy_check_failed', 'local_proxy_check_failed',
                       'controller_unavailable', 'configuration_check_failed', 'tun_route_check_failed'}
RELAY_GROUP = 'Relay'
RELAY_TYPES = {'Shadowsocks', 'ShadowsocksR', 'Vmess', 'Vless', 'Trojan', 'Hysteria',
               'Hysteria2', 'Tuic', 'Snell', 'WireGuard', 'Socks5', 'Http', 'AnyTLS', 'Mieru', 'Ssh'}
FORCE_EXIT_GRACE_SECONDS = 2.0
OWNER_SUFFIX = '/Claude 家宽保护.app/Contents/MacOS/ClaudeResidentialGuard'


class OwnerGuard:
    """Bind this monitor to one same-user menu-bar app process instance."""
    def __init__(self, pid=None, read_process=get_process, uid=None):
        self.pid = pid
        self.read_process = read_process
        self.uid = os.getuid() if uid is None else uid
        self.identity = None
        if pid is not None and type(pid) is int and pid > 0:
            process = self._read()
            if self._eligible(process):
                self.identity = process.identity

    def _read(self):
        try:
            return self.read_process(self.pid)
        except (OSError, ValueError):
            return None

    def _eligible(self, process):
        return bool(process is not None and process.uid == self.uid
                    and process.path.endswith(OWNER_SUFFIX))

    def alive(self):
        if self.pid is None:
            return True  # Optional for non-GUI/manual use.
        if self.identity is None:
            return False
        process = self._read()
        return bool(self._eligible(process) and process.identity == self.identity)


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


@dataclass(frozen=True)
class Control:
    paused: bool
    generation: str | int | None
    fingerprint: str
    error: str | None = None


def read_control(path):
    """Unreadable controls pause safely; the UI must use atomic replacement."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return Control(True, None, 'unavailable', 'control_unavailable')
    fingerprint = hashlib.sha256(raw).hexdigest()
    try:
        data = json.loads(raw)
        generation = data.get('generation')
        if data.get('schema') != 1 or type(data.get('paused')) is not bool:
            raise ValueError('invalid control')
        if generation is not None and (type(generation) not in (str, int) or
                                       isinstance(generation, str) and len(generation) > 128):
            raise ValueError('invalid generation')
        return Control(data['paused'], generation, fingerprint)
    except (ValueError, TypeError, AttributeError):
        return Control(True, None, fingerprint, 'control_invalid')


def log(event, **counts):
    # Only code-owned event strings and scalar counters; no exception text.
    print(json.dumps({'at': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
                      'event': event, **counts}, ensure_ascii=True), flush=True)


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout=.35):
        super().__init__('localhost', timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def digest(path):
    hasher = hashlib.sha256()
    with open(path, 'rb') as src:
        while part := src.read(128 * 1024):
            hasher.update(part)
    return hasher.hexdigest()


class Config:
    def __init__(self, path):
        self.path = Path(path).resolve(strict=True)
        raw = self.path.read_bytes()
        self.fingerprint = hashlib.sha256(raw).hexdigest()
        data = json.loads(raw)
        if data.get('schema') != 1:
            raise ValueError('unsupported schema')
        # Each daemon instance owns exactly one enrolled profile.
        global HOUSE_NODE, RELAY_GROUP
        HOUSE_NODE = data['house_node']
        RELAY_GROUP = data['relay_group']
        if not all(isinstance(name, str) and name for name in (HOUSE_NODE, RELAY_GROUP)):
            raise ValueError('missing route')
        self.proxy = data['proxy_url']
        self.socket = data['controller_socket']
        self.network_mode = data.get('network_mode', 'system_proxy')
        # Older manifests predate enrollment of the Clash fake-IP pool.
        pool = ipaddress.IPv4Network(data.get('fake_ip_range', '198.18.0.0/16'))
        if pool.num_addresses < 4:
            raise ValueError('fake-IP range has no usable TUN probe address')
        self.tun_probe_ip = str(pool[min(11, pool.num_addresses - 2)])
        self.uplink = Uplink()
        self.next_flow_check = 0.0
        self.flow_confirmation_start = None
        self.next_rule_check = 0.0
        self.flow_activity = FlowActivity()
        self.flow_sample = 'not_sampled'
        if self.network_mode not in ('system_proxy', 'tun'):
            raise ValueError('unknown network mode')
        if self.proxy != 'http://127.0.0.1:17897':
            raise ValueError('unexpected proxy endpoint')
        if not isinstance(self.socket, str) or not self.socket.startswith('/'):
            raise ValueError('invalid controller socket')
        self.files = data['expected_files']
        self.expected_exit = None
        self.catalog_digest = self.selected_relay = None
        if any('relay_layouts' in e for e in self.files):
            self.expected_exit = str(ipaddress.ip_address(data['expected_exit']))
            if self.network_mode != 'tun':
                raise ValueError('relay verification requires TUN')
        if not self.expected_exit:
            raise ValueError('missing enrolled exit')
        self.verifier = FileVerifier()
        self.last_failure = None
        self.reported_failure = None
        for entry in self.files:
            validate_entry(entry)
        if not isinstance(self.files, list) or not self.files:
            raise ValueError('missing trusted file manifest')
        seen = set()
        for entry in self.files:
            path = entry['path']
            expected = entry['sha256']
            if (not isinstance(path, str) or not path.startswith('/') or
                path in seen or not isinstance(expected, str) or len(expected) != 64 or
                any(c not in '0123456789abcdef' for c in expected)):
                raise ValueError('invalid file manifest')
            seen.add(path)

    def check_hashes(self):
        self.last_failure = None
        scope = {'scope': 'manifest'}
        try:
            if digest(self.path) != self.fingerprint:
                self.last_failure = {**scope, 'error_type': 'DigestMismatch'}
                return False
            for index, entry in enumerate(self.files):
                scope = {'scope': 'protected_file', 'file_index': index}
                if not self.verifier.matches(entry):
                    self.last_failure = {**scope, 'error_type': 'DigestMismatch'}
                    return False
                if 'relay_layouts' in entry:
                    self.catalog_digest = self.verifier.last_digest
            return True
        except (OSError, ValueError, VerificationUnavailable) as error:
            kind = error.kind if isinstance(error, VerificationUnavailable) else type(error).__name__
            self.last_failure = {**scope, 'error_type': kind}
            raise VerificationUnavailable(kind) from error

    def report_failure(self, reason):
        # Only ordinal and exception class: no config values, paths or secrets.
        diagnostic = {'reason': reason, **(self.last_failure or {})} if reason else None
        if diagnostic != self.reported_failure:
            if diagnostic:
                log('configuration_check_failed', **diagnostic)
            elif self.reported_failure:
                log('configuration_check_recovered')
        self.reported_failure = diagnostic


def system_proxy_fault(output, tun):
    values = dict(re.findall(r'^\s*((?:HTTP|HTTPS|SOCKS)(?:Enable|Port|Proxy)|ProxyAutoConfigEnable|ProxyAutoDiscoveryEnable)\s*:\s*(.*?)\s*$', output, re.M))
    if not values and '<dictionary>' not in output:
        return 'system_proxy_check_failed'
    if any(values.get(key, '0') != '0' for key in ('ProxyAutoConfigEnable', 'ProxyAutoDiscoveryEnable')):
        return 'system_proxy_changed'
    for proto in ('HTTP', 'HTTPS', 'SOCKS'):
        enabled = values.get(proto + 'Enable', '0')
        if enabled == '0' and (tun or proto == 'SOCKS'):
            continue
        if (enabled != '1' or values.get(proto + 'Proxy') != '127.0.0.1'
                or values.get(proto + 'Port') != '7897'):
            return 'system_proxy_changed'
    return None


def controller_json(path, endpoint, limit=65536):
    conn = UnixHTTPConnection(path, timeout=.75)
    try:
        conn.request('GET', endpoint, headers={'Connection': 'close'})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError('controller response unavailable')
        body = bytearray()
        deadline = time.monotonic() + 1.5
        while len(body) <= limit:
            if time.monotonic() >= deadline:
                raise TimeoutError('controller read deadline')
            part = response.read1(min(65536, limit + 1 - len(body)))
            if not part:
                break
            body.extend(part)
        if len(body) > limit:
            raise ValueError('controller response too large')
        result = json.loads(body)
        if not isinstance(result, dict):
            raise ValueError('invalid controller response')
        return result
    finally:
        conn.close()


class HouseHealthEvents:
    """Mihomo health is single-site and can stay false for hours. Use a new
    timestamped failure as a request for verification, never as a quit signal."""

    def __init__(self):
        self.reset(time.time())

    def reset(self, wall):
        self.latest = wall
        self.pending_until = self.cooldown_until = 0.0

    def observe(self, node, wall, mono):
        history = node.get('history')
        if not isinstance(history, list) or not history or not isinstance(history[-1], dict):
            return
        sample = history[-1]
        try:
            stamp = datetime.fromisoformat(sample['time'])
            if stamp.tzinfo is None:
                return
            timestamp = stamp.timestamp()
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            return
        if not (self.latest < timestamp <= wall and wall - timestamp <= 5):
            return
        self.latest = timestamp
        failed = node.get('alive') is False and type(sample.get('delay')) is int and sample['delay'] == 0
        self.pending_until = mono + 6 if failed and mono >= self.cooldown_until else 0.0

    def pending(self, mono):
        return self.pending_until > mono

    def handled(self, mono):
        self.pending_until = 0.0
        self.cooldown_until = mono + ACTIVE_PROBE_INTERVAL


def active_rule_prefix(path):
    conn = UnixHTTPConnection(path, timeout=.75)
    try:
        conn.request('GET', '/rules', headers={'Connection': 'close'})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError('rules unavailable')
        return read_rule_prefix(response)
    finally:
        conn.close()


def tun_controller_check(path, house_events=None, *, check_rules=True, relay_config=None):
    settings = controller_json(path, '/configs')
    tun = settings.get('tun')
    if not isinstance(tun, dict) or type(tun.get('enable')) is not bool:
        raise ValueError('TUN state unavailable')
    if not tun['enable']:
        return 'tun_disabled', None
    interface = tun.get('device')
    dns_hijack = tun.get('dns-hijack')
    if (settings.get('mode') != 'rule' or settings.get('find-process-mode') != 'always'
            or tun.get('auto-route') is not True
            or not isinstance(dns_hijack, list) or 'any:53' not in dns_hijack
            or not isinstance(interface, str) or not re.fullmatch(r'utun[0-9]+', interface)):
        return 'tun_configuration_changed', None

    def proxy(name):
        return controller_json(path, '/proxies/' + quote(name, safe=''))

    if check_rules and not validate_live_rules(active_rule_prefix(path), HOUSE_NODE):
        return 'claude_rules_unpinned', None
    node = proxy(HOUSE_NODE)
    if node.get('type') != 'Shadowsocks' or node.get('dialer-proxy') != RELAY_GROUP:
        return 'chain_selection_changed', None
    relay_group = proxy(RELAY_GROUP)
    relay = relay_group.get('now')
    if relay_group.get('type') != 'Selector' or not isinstance(relay, str) or not relay:
        return 'chain_selection_changed', None
    # Only a concrete relay transport can establish the approved two-hop chain.
    transport = proxy(relay)
    if transport.get('type') not in RELAY_TYPES:
        return 'chain_selection_changed', None
    if relay_config is not None:
        if (transport.get('dialer-proxy') or
                not re.search(r'美国|美國|🇺🇸|🇺🇲|(?:^|[^a-z])US(?:A)?(?:$|[^a-z])', relay, re.I)):
            return 'chain_selection_changed', None
        if not check_rules and relay != relay_config.selected_relay:
            if not validate_live_rules(active_rule_prefix(path), HOUSE_NODE):
                return 'claude_rules_unpinned', None
        relay_config.selected_relay = relay
    if house_events is not None:
        house_events.observe(node, time.time(), time.monotonic())
    return None, interface


def tun_route_fault(interface, fake_ip):
    # Local IPv4 routing-table lookups; they send no probe to either address.
    for sample in ('1.1.1.1', fake_ip):
        output = subprocess.run(['/sbin/route', '-n', 'get', sample], check=True,
                                capture_output=True, text=True, timeout=1).stdout
        match = re.search(r'^\s*interface:\s*(\S+)\s*$', output, re.M)
        if not match:
            return 'tun_route_check_failed'
        if match[1] != interface:
            return 'tun_route_changed'
    return None


def socket_owners(rows, active):
    """Join a bounded sample of established official TCP sockets to exact Mihomo tuples."""
    targets = {p.pid: p for p in active}
    records, ok, _ = read_sockets(list(targets), timeout=.5)
    if not ok:
        return {}
    # Exclude PID reuse while lsof ran. The caller's inventory already verified
    # the process ancestry; each surviving PID must still be the same instance.
    owners = {}
    for pid in {r['pid'] for r in records} & targets.keys():
        current = get_process(pid)
        if current and current.identity == targets[pid].identity and current.uid == targets[pid].uid:
            owners[pid] = current
    candidates = {}
    for row in rows:
        meta = row.get('metadata') if isinstance(row, dict) else None
        if isinstance(meta, dict) and str(meta.get('network', '')).lower() == 'tcp':
            candidates.setdefault(integer(meta.get('sourcePort')), []).append(row)
    matched = {}
    for record in records:
        process = owners.get(record['pid'])
        if not process or record['state'] != 'ESTABLISHED' or record['transport'] != 'TCP':
            continue
        left, arrow, right = record['name'].partition('->')
        source, peer = endpoint(left), endpoint(right)
        if not arrow or not source or not peer:
            continue
        row, _ = match_connection(record, process, source, peer, candidates.get(source['port'], ()),
                                  require_full_tuple=True)
        if row is not None:
            key = id(row)
            if key in matched and matched[key] != process:
                matched[key] = None  # One inherited socket, multiple possible owners.
            else:
                matched[key] = process
    return {key: process.path for key, process in matched.items() if process}


def attributed_service_connections(rows, active, *, lookup_sockets=None, confirming=False):
    # Targets verified each process as Desktop-owned or an independent signed
    # local CLI. Never infer attribution from a basename or domain alone.
    by_pid = {p.pid: p.path for p in active}
    paths = set(by_pid.values())
    matched = None
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('metadata'), dict):
            continue
        meta, chain = row['metadata'], row.get('chains')
        host = meta.get('host')
        if not isinstance(host, str):
            continue
        host = host.rstrip('.').lower()
        if not any(host == domain or host.endswith('.' + domain) for domain in SERVICE_DOMAINS):
            continue
        dest = meta.get('destinationIP')
        if dest and meta.get('dnsMode') != 'fake-ip':
            try:
                if not ipaddress.ip_address(dest).is_global:
                    continue
            except ValueError:
                continue
        if not isinstance(chain, list) or not chain or not all(isinstance(v, str) and v for v in chain):
            continue
        path = meta.get('processPath') or meta.get('process')
        if path is not None and not isinstance(path, str):
            continue
        if path not in paths:
            # Only pay for a local OS lookup during confirmation or to verify an
            # observed off-house route. Normal house traffic spawns no subprocess.
            if (not lookup_sockets or (path and path.startswith('/'))
                    or chain[0] in ('REJECT', 'REJECT-DROP', 'PASS')
                    or (HOUSE_NODE in chain and not confirming)):
                continue
            if matched is None:
                matched = lookup_sockets(rows, active)
            path = matched.get(id(row))
            if not path:
                continue
        if meta.get('process') not in (None, '', path, Path(path).name):
            continue
        pid = meta.get('pid')
        if pid not in (None, '', 0, '0') and (not str(pid).isdigit() or by_pid.get(int(pid)) != path):
            continue
        yield row, path, host, chain


class FlowActivity:
    """Observe downloaded bytes on the same uniquely identified house connection."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.counters = {}
        self.sampled_at = self.last_progress = None

    def sample(self, counters, now):
        # Credit the older sample time: a stopped connection cannot gain another
        # full sampling interval just because its last bytes were observed late.
        if (self.sampled_at is not None and 0 <= now - self.sampled_at <= 7
                and any(key in self.counters and total > self.counters[key]
                        for key, total in counters.items())):
            self.last_progress = self.sampled_at
        self.sampled_at, self.counters = now, counters


def observed_route_mismatch(rows, active, proxy_type, counters=None, *, lookup_sockets=None, confirming=False):
    for row, path, host, chain in attributed_service_connections(rows, active, lookup_sockets=lookup_sockets,
                                                                confirming=confirming):
        leaf = chain[0]
        if counters is not None and leaf == HOUSE_NODE:
            conn_id, download = row.get('id'), row.get('download')
            if isinstance(conn_id, str) and conn_id and type(download) is int and download >= 0:
                counters[(conn_id, path, host)] = download
        if HOUSE_NODE in chain or leaf in ('REJECT', 'REJECT-DROP', 'PASS'):
            continue
        if leaf == 'DIRECT' or proxy_type(leaf) in RELAY_TYPES:
            return True
    return False


def check_service_flows(config, active, *, final_confirmation=False):
    now = time.monotonic()
    if not active or (not final_confirmation and now < config.next_flow_check):
        return None
    confirming = final_confirmation or getattr(config, 'flow_confirmation_start', None) is not None
    config.next_flow_check = now + (1.5 if confirming else 5)
    try:
        data = controller_json(config.socket, '/connections', limit=4 * 1024 * 1024)
        rows = data.get('connections')
        if not isinstance(rows, list):
            raise ValueError('invalid connections')
        def proxy_type(leaf):
            if final_confirmation and time.monotonic() - now >= 1:
                raise TimeoutError('final flow sample deadline')
            return controller_json(config.socket, '/proxies/' + quote(leaf, safe='')).get('type')
        counters = {}
        mismatch = observed_route_mismatch(rows, active, proxy_type, counters, lookup_sockets=socket_owners,
                                          confirming=confirming)
        config.flow_activity.sample(counters, now)
        config.flow_sample = 'mismatch' if mismatch else 'sampled'
        return 'claude_route_mismatch' if mismatch else None
    except (OSError, ValueError, http.client.HTTPException):
        # Losing optional attribution cannot prove a wrong connection.
        config.flow_sample = 'unavailable'
        config.flow_activity.reset()
        return None


def fast_check(config, active=()):
    # A timeout in one diagnostic must not mask independent evidence such as
    # ECONNREFUSED on the dedicated listener, or a disabled TUN.
    pinned = config.network_mode == 'tun' and bool(getattr(config, 'expected_exit', None))
    uncertain = None
    try:
        matched = config.check_hashes()
    except VerificationUnavailable:
        config.report_failure('configuration_check_failed')
        if not pinned:
            return 'configuration_check_failed'
        uncertain = 'configuration_check_failed'
    else:
        if not matched:
            config.report_failure('configuration_changed')
            return 'configuration_changed'
        config.report_failure(None)
    started = time.monotonic()
    tun = config.network_mode == 'tun'
    try:
        sysproxy = subprocess.run(['/usr/sbin/scutil', '--proxy'], capture_output=True,
                                  text=True, timeout=1, check=True).stdout
        fault = system_proxy_fault(sysproxy, tun)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        fault = 'system_proxy_check_failed'
        log('local_check_failed', stage='system_proxy', reason=fault,
            error_type=type(error).__name__,elapsed_ms=round((time.monotonic()-started)*1000))
    if fault:
        if not pinned or fault not in SOFT_LOCAL_FAILURES:
            return fault
        uncertain = uncertain or fault
    stage = 'listener'
    started = time.monotonic()
    try:
        with socket.create_connection(('127.0.0.1', 17897), timeout=.5):
            pass
    except (OSError, ValueError) as error:
        reason = ('local_proxy_unavailable' if isinstance(error, ConnectionRefusedError)
                  else 'local_proxy_check_failed')
        log('local_check_failed', stage=stage, reason=reason, error_type=type(error).__name__,
            elapsed_ms=round((time.monotonic()-started)*1000))
        if not pinned or reason not in SOFT_LOCAL_FAILURES:
            return reason
        uncertain = uncertain or reason
    started = time.monotonic()
    stage = 'controller'
    try:
        if tun:
            fault = config.uplink.check()
            if fault:
                return fault
            check_rules = time.monotonic() >= getattr(config, 'next_rule_check', 0.0)
            options = {'relay_config': config} if getattr(config, 'expected_exit', None) else {}
            fault, interface = tun_controller_check(config.socket, getattr(config, 'house_events', None),
                                                    check_rules=check_rules, **options)
            if fault:
                return fault
            if check_rules:
                config.next_rule_check = time.monotonic() + 5
            stage = 'tun_route'
            return tun_route_fault(interface, config.tun_probe_ip) or check_service_flows(config, active) or uncertain
        if not isinstance(controller_json(config.socket, '/version').get('version'), str):
            return 'controller_unavailable'
    except (OSError, ValueError, http.client.HTTPException, subprocess.SubprocessError) as error:
        # A controller/scutil timeout says nothing about the forwarding listener.
        reason = {'controller': 'controller_unavailable', 'tun_route': 'tun_route_check_failed'}[stage]
        log('local_check_failed', stage=stage, reason=reason,
            error_type=type(error).__name__, errno=getattr(error, 'errno', None),
            elapsed_ms=round((time.monotonic()-started)*1000))
        return reason
    return uncertain


class LocalReview:
    """Independently check the pinned egress when local diagnostics time out."""
    def __init__(self):
        self.started = self.verified = self.submitted = None
        self.future = self.cancel = None
        self.failed = False

    def reset(self):
        if self.cancel is not None:
            self.cancel.set()
        if self.future is not None:
            self.future.cancel()
        self.started = self.verified = self.submitted = None
        self.future = self.cancel = None
        self.failed = False

    def tick(self, state, config, pool, now):
        if state.paused or state.fault or not state.inventory_ok:
            self.reset()
            return
        if self.future is not None and self.future.done():
            try:
                outcome = self.future.result()
            except Exception:
                outcome = 'egress_identity_unavailable'
            self.future = self.cancel = None
            self.failed = outcome is not True
            if outcome == 'egress_ip_changed':
                log('local_review_exit_mismatch')
                self.reset()
                state.local('egress_ip_changed', now)
                return
            if outcome is True:
                self.verified = now
            log('local_review_exit_result', matched=not self.failed,
                elapsed_ms=round((now-self.submitted)*1000))
        if state.local_fault not in SOFT_LOCAL_FAILURES:
            if self.started is not None:
                # Never use a pre-incident green status if the local checks
                # recovered before our independent verification completed.
                if self.verified is None or self.failed or self.future is not None:
                    state.wake()
                else:
                    self.reset()
                log('local_review_recovered')
            return
        if self.started is None:
            self.started = now
            log('local_review_started', reason=state.local_fault)
        if now-self.started >= LOCAL_REVIEW_LIMIT:
            # A pinned IP alone cannot attest to TUN and routing policy forever.
            state.fault = 'local_checks_unavailable'
        elif len(state.local_failures) >= LOCAL_CONFIRMATION_FAILURES and (
                self.failed or (self.future is not None and now-self.submitted >= LOCAL_EXIT_TIMEOUT)):
            state.fault = 'local_exit_unverified'
        if state.fault:
            log('local_review_expired', reason=state.fault, elapsed_ms=round((now-self.started)*1000))
            self.reset()
            return
        if self.future is None and not self.failed and (
                self.verified is None or now-self.verified >= ACTIVE_PROBE_INTERVAL):
            self.cancel = threading.Event()
            self.submitted = now
            self.future = pool.submit(verify_exit, config.proxy, config.expected_exit, self.cancel)


class State:
    def __init__(self, network_mode='system_proxy', *, pinned=False):
        self.network_mode = network_mode
        self.review = LocalReview() if pinned and network_mode == 'tun' else None
        self.automatic_relay = False
        self.relay_switches = 0
        self.flow_sample = 'not_sampled'
        self.confirming_probe = False
        self.local_fault = None
        self.fault = None
        self.failures = 0
        self.recovery_successes = 0
        self.last_result = None
        self.last_probe_at = None
        self.last_probe_ok = False
        self.last_passive = None
        self.last_local = None
        self.local_ok = False
        self.local_failures = deque(maxlen=LOCAL_CONFIRMATION_FAILURES)
        self.paused = True
        self.control_generation = None
        self.control_error = None
        self.control_fingerprint = None
        self.epoch = 0
        self.stopped = False
        self.inventory_ok = True

    def invalidate(self, clear_fault=False):
        if self.review is not None:
            self.review.reset()
        self.epoch += 1
        self.confirming_probe = False
        self.last_result = self.last_probe_at = self.last_local = self.last_passive = None
        self.last_probe_ok = self.local_ok = False
        self.failures = self.recovery_successes = 0
        self.local_failures.clear()
        if clear_fault:
            self.local_fault = self.fault = None

    def control(self, control):
        if control.fingerprint == self.control_fingerprint:
            return False
        self.invalidate(clear_fault=True)
        self.control_fingerprint = control.fingerprint
        self.control_generation = control.generation
        self.control_error = control.error
        self.paused = control.paused or bool(control.error)
        return True

    def local(self, fault, now=None):
        self.last_local = time.monotonic() if now is None else now
        self.local_ok = fault is None
        previous = self.local_fault
        if fault:
            self.local_fault = fault
            if fault not in SOFT_LOCAL_FAILURES:
                self.local_failures.clear()
                self.fault = fault
            else:
                self.local_failures.append(fault)
                if (self.review is None and len(self.local_failures) == LOCAL_CONFIRMATION_FAILURES
                        and self.fault is None):
                    self.fault = fault if len(set(self.local_failures)) == 1 else 'local_checks_unavailable'
            self.recovery_successes = 0
        else:
            self.local_failures.clear()
            self.local_fault = None
        if not fault and previous:
            self.recovery_successes = 0

    def current_tun_checks(self, now):
        return (self.network_mode == 'tun' and self.inventory_ok and self.local_ok
                and self.last_local is not None and 0 <= now - self.last_local <= 4)

    def confirmed_service_bytes(self, now, confirmation_started):
        # Both snapshots must postdate confirmation and the older one must still be fresh.
        return (self.current_tun_checks(now) and self.flow_sample == 'sampled'
                and self.last_passive is not None and confirmation_started is not None
                and confirmation_started <= self.last_passive <= now and now - self.last_passive <= 4)

    def result(self, ok, now, epoch=None, at=None, confirmation_started=None):
        if self.paused or (epoch is not None and epoch != self.epoch):
            return False
        self.last_result = now
        self.last_probe_at = at or utc_now()
        self.last_probe_ok = ok
        if ok:
            self.failures = 0
            if self.fault == 'egress_unavailable' and self.local_ok:
                self.fault = None
                self.recovery_successes = 0
            elif self.fault and not self.local_fault:
                self.recovery_successes += 1
                if self.recovery_successes >= 2:
                    self.fault = None
                    self.recovery_successes = 0
        else:
            self.failures += 1
            self.recovery_successes = 0
            if not self.local_fault and not self.fault:
                if self.confirmed_service_bytes(now, confirmation_started):
                    log('probe_failed_with_live_service_bytes')
                else:
                    self.fault = 'egress_unavailable'
        return True

    def wake(self):
        # A previous network timeout cannot establish current reachability after sleep.
        self.invalidate(clear_fault=self.fault == 'egress_unavailable' and not self.local_fault)

    def healthy_verified(self, active, now=None):
        now = time.monotonic() if now is None else now
        return bool(active and self.inventory_ok and not self.paused and not self.stopped and not self.fault
                    and not self.control_error and not self.confirming_probe and self.local_ok and self.last_probe_ok
                    and self.last_result is not None and 0 <= now - self.last_result <= FORCED_PROBE_INTERVAL + PROBE_TIMEOUT
                    and 0 <= now - max(self.last_result, self.last_passive or self.last_result) <= 30
                    and self.last_local is not None and 0 <= now - self.last_local <= 4)

    def name(self, active, pending=False, now=None):
        if self.stopped:
            return 'stopped'
        if self.control_error:
            return self.control_error
        if self.paused:
            return 'paused'
        if not self.inventory_ok:
            return 'process_inventory_unavailable'
        if self.fault:
            return self.fault
        if not active:
            return 'idle'
        if self.local_fault:
            if self.review is not None and self.review.verified is not None and not self.review.failed:
                return 'local_exit_verified'
            return 'local_check_retry'
        if self.healthy_verified(active, now):
            return 'healthy'
        return 'probe_retry' if self.confirming_probe or self.failures else 'checking'


def apply_probe_result(state, config, active, ok, epoch, confirmation_started, allowed):
    if epoch != state.epoch or not allowed():
        return
    now = time.monotonic()
    if (not ok and not state.fault and not state.local_fault and state.current_tun_checks(now)
            and confirmation_started is not None and not state.confirmed_service_bytes(now, confirmation_started)):
        activity = config.flow_activity
        # Only a recent, post-confirmation baseline for an existing flow could gain
        # fresh evidence. Read local counters once, without waiting or retrying.
        if (activity.counters and activity.sampled_at is not None
                and confirmation_started <= activity.sampled_at <= now and now - activity.sampled_at <= 4):
            started = now
            fault = check_service_flows(config, active, final_confirmation=True)
            now = time.monotonic()
            if epoch != state.epoch or not allowed():
                return
            if fault:
                state.local(fault, now)
            state.flow_sample = config.flow_sample
            state.last_passive = activity.last_progress
            log('final_service_flow_sample', sample=state.flow_sample,
                fresh_service_bytes=state.confirmed_service_bytes(now, confirmation_started),
                elapsed_ms=round((now - started) * 1000))
    state.result(ok, now, epoch=epoch, confirmation_started=confirmation_started)


def probe_round(proxy, cancel_event, probe=probe_pinned_listener, confirming=None,
                preferred=0, remember=None, confirmation_only=False):
    """One ordinary HEAD; after trouble, retry both providers concurrently."""
    started = time.monotonic()
    if cancel_event.is_set():
        return None

    # Both the monitor (pause/quit) and a successful sibling can stop owned curl.
    sibling_done = threading.Event()
    class Cancellation:
        def is_set(self):
            return cancel_event.is_set() or sibling_done.is_set()

    token = Cancellation()
    def attempt(index, timeout):
        def report(sample):
            if not sample['ok'] or sample['elapsed_ms'] >= 3000:
                log('probe_sample', endpoint=index, **sample)
        return probe(proxy, PROBE_URLS[index], cancel_event=token, timeout=timeout, report=report)

    if not confirmation_only:
        if attempt(preferred, PRIMARY_PROBE_TIMEOUT):
            return True if not cancel_event.is_set() else None
        # Even an instantaneous refusal must be seen again at a different moment.
        if cancel_event.wait(max(0.0, started + MIN_CONFIRMATION_AGE - time.monotonic())):
            return None
    if confirming is not None:
        confirming()
    log('probe_confirmation_started')
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix='verify-egress') as pool:
        attempts = {pool.submit(attempt, index, PROBE_TIMEOUT): index for index in range(len(PROBE_URLS))}
        try:
            for future in as_completed(attempts):
                if cancel_event.is_set():
                    return None
                if future.result():
                    endpoint = attempts[future]
                    if remember is not None and not cancel_event.is_set():
                        remember(endpoint)
                    log('probe_failure_not_confirmed', confirmation_endpoint=endpoint)
                    return True
        finally:
            sibling_done.set()
    log('probe_round_failed', failed_endpoints=len(PROBE_URLS))
    return False


def exit_sample(proxy, cancel):
    args = ['/usr/bin/curl', '-q', '-fsS', '--proto', '=https', '--proxy', proxy, '--noproxy', '',
            '--connect-timeout', '4', '--max-time', '6', '--max-filesize', '8192',
            'https://www.cloudflare.com/cdn-cgi/trace']
    deadline = time.monotonic() + 7
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                          env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}) as proc:
        try:
            while not cancel.is_set() and time.monotonic() < deadline:
                try:
                    output, _ = proc.communicate(timeout=.15)
                    return output if proc.returncode == 0 else ''
                except subprocess.TimeoutExpired:
                    continue
            return ''
        finally:
            if proc.poll() is None:
                proc.kill()


def verify_exit(proxy, expected, cancel):
    """Sample the exact pinned listener. A mismatch is conclusive; retry a lost sample once."""
    if proxy != 'http://127.0.0.1:17897':
        raise ValueError('unexpected listener')
    for _ in range(2):
        if cancel.is_set():
            return None
        try:
            output = exit_sample(proxy, cancel)
            if output:
                fields = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
                address = str(ipaddress.ip_address(fields.get('ip', '')))
                return True if address == expected and fields.get('loc') == 'US' else 'egress_ip_changed'
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    return 'egress_identity_unavailable'


def prepare_alternate(config, avoid):
    """Capture the route now. A worker must never select or change a live relay."""
    path = next(e['path'] for e in config.files if 'relay_layouts' in e)
    args = (path, config.catalog_digest, config.selected_relay, config.expected_exit,
            HOUSE_NODE, RELAY_GROUP)
    interface = config.uplink.path[0] if config.uplink.path else None
    generation = config.uplink.generation
    def fetch():
        return controller_json(config.socket, '/proxies', 8*1024*1024)['proxies']
    def resolve(host):
        return controller_json(config.socket, '/dns/query?name='+quote(host,safe='')+'&type=A')
    return lambda cancel: relay_failover.prepare(*args, fetch, avoid, cancel, resolve=resolve,
                                                interface=interface, generation=generation, report=log)


def switch_relay(config, plan, active, allowed):
    """Commit on the monitor thread only. A manual selection always takes priority."""
    if (not isinstance(plan, relay_failover.Plan) or not active or not allowed()
            or not 0 <= time.monotonic() - plan.tested_at <= 6
            or plan.current == plan.candidate or not relay_failover.US.search(plan.candidate)):
        log('standby_not_selected', reason='no_fresh_plan_or_inactive')
        return False
    try:
        config.next_rule_check = config.next_flow_check = 0
        if (fast_check(config, active) or config.catalog_digest != plan.catalog
                or config.selected_relay != plan.current
                or config.uplink.generation != plan.generation or config.uplink.last_down is not None
                or not config.uplink.path or config.uplink.path[0] != plan.interface):
            log('standby_not_selected', reason='network_or_config_changed')
            return False
        endpoint = '/proxies/' + quote(RELAY_GROUP, safe='')
        proxy = controller_json(config.socket,'/proxies/'+quote(plan.candidate,safe=''))
        group = controller_json(config.socket,endpoint)
        if (proxy.get('type') not in relay_failover.TYPES.values() or proxy.get('dialer-proxy')
                or group.get('type') != 'Selector' or group.get('now') != plan.current
                or plan.candidate not in group.get('all',()) or not allowed()
                or time.monotonic()-plan.tested_at > 6):
            log('standby_not_selected', reason='selection_changed_or_expired')
            return False
        conn = UnixHTTPConnection(config.socket,timeout=.7)
        try:
            conn.request('PUT',endpoint,body=json.dumps({'name':plan.candidate}),
                         headers={'Content-Type':'application/json'})
            response = conn.getresponse()
            if response.status not in (200,204):
                log('standby_not_selected', reason='controller_refused', status=response.status)
                return False
        finally:
            conn.close()
        matched = controller_json(config.socket,endpoint).get('now') == plan.candidate
        if not matched:
            log('standby_not_selected',reason='selection_readback_failed')
        return matched
    except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException,
            subprocess.SubprocessError, VerificationUnavailable) as e:
        log('standby_not_selected',reason='controller_error',error_type=type(e).__name__)
        return False


class ProbeWork:
    def __init__(self):
        self.future = None
        self.epoch = None
        self.cancel_event = None
        self.confirmation_started = None
        self.preferred = 0
        self.preferred_epoch = None
        self.expected_exit = None
        self.verified_epoch = None
        self.prepare = None
        self.standby = None

    def cancel(self):
        if self.cancel_event is not None:
            self.cancel_event.set()
        if self.future is not None:
            self.future.cancel()

    def start(self, pool, proxy, epoch, confirmation_only=False):
        if self.future is not None:
            return False
        self.epoch = epoch
        self.cancel_event = threading.Event()
        self.confirmation_started = None
        if self.preferred_epoch != epoch:
            self.preferred_epoch = epoch
            self.preferred = 0
        cancel = self.cancel_event
        self.standby = None
        prepare = self.prepare
        def probe():
            if self.expected_exit and self.verified_epoch != epoch:
                result = verify_exit(proxy, self.expected_exit, cancel)
                if result is not True or cancel.is_set():
                    return result
            trial = None
            def confirming():
                nonlocal trial
                self.begin_confirmation()
                if prepare and not cancel.is_set():
                    try:
                        trial = pool.submit(prepare, cancel)
                    except RuntimeError:
                        log('standby_test_unavailable')
            outcome = probe_round(proxy, cancel, confirming=confirming, preferred=self.preferred,
                                  remember=self.remember_endpoint, confirmation_only=confirmation_only)
            # Never extend a failed probe round just to wait for a backup.
            if outcome is False and trial and trial.done() and not cancel.is_set():
                try:
                    self.standby = trial.result()
                except Exception:
                    log('standby_test_failed')
            elif outcome is False and trial and not cancel.is_set():
                log('standby_not_ready_at_confirmation')
            return outcome
        self.future = pool.submit(probe)
        return True

    def begin_confirmation(self):
        self.confirmation_started = time.monotonic()

    def remember_endpoint(self, endpoint):
        self.preferred = endpoint

    def take(self, epoch):
        if self.future is None or not self.future.done():
            return None
        valid = self.epoch == epoch and not self.cancel_event.is_set()
        try:
            result = self.future.result() if valid else None
            if result is True:
                self.verified_epoch = epoch
        except Exception:
            log('probe_worker_unavailable')
            result = None
        self.cancel_event.set()
        if not valid or result is not False:
            self.standby = None
        self.future = self.cancel_event = self.epoch = None
        return result


class Shutdown:
    """Request normal quit, then SIGKILL surviving official targets after 2 s.

    Each signal kind is sent once per PID/birth/path. Signals are not evidence of
    exit; the next process inventory must confirm that the process is gone.
    """
    def __init__(self, apply, signaller=None, force_signaller=None):
        self.apply = apply
        self.signaller = signaller or OneShotSignaller()
        self.force_signaller = force_signaller or OneShotSignaller(signal.SIGKILL)
        self.reset()

    def reset(self):
        # Pause/recovery cancels pending deadlines, but never repeats SIGTERM.
        self.started = {}
        self.reported_still_running = set()

    def step(self, targets, now, allowed=lambda: True, *, cli_identities=frozenset()):
        if not allowed():
            self.reset()
            return
        targets = [p for p in targets if p.path.startswith(BUNDLE) or CODE_PATTERN.fullmatch(p.path)
                   or p.identity in cli_identities]
        live = {p.identity for p in targets}
        self.started = {key: value for key, value in self.started.items() if key in live}
        for p in targets:
            self.started.setdefault(p.identity, now)
        has_desktop = any(p.path == ROOT for p in targets)
        # Desktop closes its helpers; each independent CLI owns its own session.
        graceful = [p for p in targets if p.identity not in self.signaller.sent
                    and (not has_desktop or p.path == ROOT or p.identity in cli_identities)]
        if graceful:
            count, failed = self.signaller.request(graceful, apply=self.apply, allowed=allowed)
            log('exit_requested' if self.apply else 'would_request_exit', count=count, failed=failed)
        due = [p for p in targets if now - self.started[p.identity] >= FORCE_EXIT_GRACE_SECONDS
               and p.identity not in self.force_signaller.sent]
        if due:
            count, failed = self.force_signaller.request(due, apply=self.apply, allowed=allowed)
            log('force_exit_requested' if self.apply else 'would_request_force_exit',
                count=count, failed=failed)
        for p in targets:
            if (now - self.started[p.identity] >= FORCE_EXIT_GRACE_SECONDS + 3
                    and p.identity in self.force_signaller.sent
                    and p.identity not in self.reported_still_running):
                self.reported_still_running.add(p.identity)
                log('force_exit_not_observed', count=1)


class PersistentSignaller(OneShotSignaller):
    """Persist each signal kind separately; old TERM-only ledgers stay valid."""
    def __init__(self, path, sig=signal.SIGTERM):
        super().__init__(sig)
        self.path = Path(path)
        if self.path.exists():
            payload = json.loads(self.path.read_text())
            if payload.get('schema') != 1:
                raise ValueError('invalid signal ledger')
            if payload.get('signal', int(signal.SIGTERM)) != int(sig):
                raise ValueError('signal ledger kind mismatch')
            for pid, born, executable in payload['identities']:
                if not isinstance(pid, int) or len(born) != 2 or not isinstance(executable, str):
                    raise ValueError('invalid signal identity')
                self.sent.add((pid, tuple(born), executable))

    def save(self):
        temp = self.path.with_suffix('.tmp')
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as dst:
            json.dump({'schema': 1, 'signal': int(self.sig), 'identities': sorted(self.sent)}, dst)
            dst.write('\n')
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(temp, self.path)

    def request(self, targets, *, apply=False, **kwargs):
        allowed = kwargs.get('allowed', lambda: True)
        if not allowed():
            return 0, 0
        new = [p for p in targets if p.identity not in self.sent]
        identities = {p.pid: p.identity for p in new}
        send = kwargs.pop('send', os.kill)
        def durable_send(pid, sig):
            if not allowed():
                return
            identity = identities[pid]
            self.sent.add(identity)
            self.save()  # Intent is durable before an actual OS signal is possible.
            if not allowed():
                # A known cancellation before send must not consume this identity.
                self.sent.remove(identity)
                self.save()
                return
            if apply:
                send(pid, sig)
        # Dry-run invokes only the recording callback and never the real sender.
        return request_signal(new, sig=self.sig, apply=True, send=durable_send, **kwargs)


def status_payload(state, active, pending, apply, started_at, now=None, owner=None):
    mode = 'apply' if apply else 'dry-run'
    verified_cli = [[p.pid, *p.started, p.cli_cdhash.hex()] for p in active if p.cli_cdhash]
    return {'schema': 1, 'mode': mode, 'monitor_mode': mode, 'apply': bool(apply),
               'network_mode': state.network_mode, 'network_epoch': state.epoch,
               'service_connection_sample': state.flow_sample if active else 'not_sampled',
               'failure_policy': 'confirmed_failure', 'active_probe_interval_seconds': ACTIVE_PROBE_INTERVAL,
               'local_confirmation_failures': LOCAL_CONFIRMATION_FAILURES,
               'forced_probe_interval_seconds': FORCED_PROBE_INTERVAL,
               'mihomo_house_failure_fast_confirmation': state.network_mode == 'tun',
               'primary_probe_timeout_seconds': PRIMARY_PROBE_TIMEOUT,
               'confirmation_endpoints': len(PROBE_URLS),
               'probe_connect_timeout_seconds': PROBE_CONNECT_TIMEOUT,
               'probe_timeout_seconds': PROBE_TIMEOUT, 'network_blocking': False,
               'shutdown_policy': 'term_then_kill', 'force_exit_grace_seconds': FORCE_EXIT_GRACE_SECONDS,
               'state': state.name(active, pending, now), 'official_process_count': len(active),
               'local_cli_monitoring': True,
               'automatic_relay': state.automatic_relay,
               'relay_switches': state.relay_switches,
               'local_cli_count': len(verified_cli) if state.inventory_ok else None,
               'verified_cli_processes': verified_cli if state.inventory_ok else [],
               'probe_pending': pending, 'consecutive_probe_failures': state.failures,
               'paused': state.paused, 'control_generation': state.control_generation,
               'last_probe_at': state.last_probe_at,
               'healthy_verified': state.healthy_verified(active, now),
               'controller_pid': os.getpid(), 'started_at': started_at, 'at': utc_now(),
               'owner_pid': owner.pid if owner is not None else None,
               'owner_started': list(owner.identity[1]) if owner is not None and owner.identity else None}


def status_write(path, state, active, pending, apply, started_at, owner=None):
    payload = status_payload(state, active, pending, apply, started_at, owner=owner)
    temp = path.with_suffix('.tmp')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as dst:
        json.dump(payload, dst)
        dst.write('\n')
    os.replace(temp, path)


def next_probe_deadline(last_start, last_passive, verified):
    if last_start is None:
        return 0.0
    quiet = last_start + ACTIVE_PROBE_INTERVAL
    if not verified or last_passive is None:
        return quiet
    return min(last_start + FORCED_PROBE_INTERVAL, max(quiet, last_passive + ACTIVE_PROBE_INTERVAL))


def run(config, apply, state_dir, control_path=None, owner_pid=None):
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    control_path = Path(control_path) if control_path else state_dir / 'control.json'
    lock_fd = os.open(state_dir / 'guard.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log('another_monitor_is_running')
        os.close(lock_fd)
        return 2
    running = True
    def stop(_sig, _frame):
        nonlocal running
        running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    state = State('tun' if getattr(config, 'network_mode', None) == 'tun' else 'system_proxy',
                  pinned=bool(getattr(config, 'expected_exit', None)))
    house_events = HouseHealthEvents() if state.network_mode == 'tun' else None
    if house_events is not None:
        config.house_events = house_events
    targets = Targets(include_cli=True)
    ledger_name = 'signals.json' if apply else 'dry-run-signals.json'
    force_ledger = 'force-signals.json' if apply else 'dry-run-force-signals.json'
    shutdown = Shutdown(apply, PersistentSignaller(state_dir / ledger_name),
                        PersistentSignaller(state_dir / force_ledger, signal.SIGKILL))
    pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix='egress-probe')
    work = ProbeWork()
    work.expected_exit = getattr(config, 'expected_exit', None)
    state.automatic_relay = bool(apply and work.expected_exit and state.network_mode == 'tun')
    last_route = None
    switch_after = 0.0
    avoid_until = {}
    verify_by = None
    next_fast = next_status = 0.0
    last_probe_start = None
    scheduling_epoch = None
    previous_uplink = getattr(getattr(config, 'uplink', None), 'generation', 0)
    previous_active = False
    previous_state = None
    last_mono, last_wall = time.monotonic(), time.time()
    started_at = utc_now()
    active = []
    owner = OwnerGuard(owner_pid)

    def allowed():
        # Re-read immediately before each signal, not just at the top of the loop.
        control = read_control(control_path)
        return (running and owner.alive() and not state.paused and not control.paused and not control.error
                and control.fingerprint == state.control_fingerprint)

    log('monitor_started', apply=apply)
    try:
        while running:
            if not owner.alive():
                log('owner_exited')
                break  # Finally cancels probes/writes stopped; no Claude signal.
            now, wall = time.monotonic(), time.time()
            control = read_control(control_path)
            if state.control(control):
                work.cancel()
                next_fast = next_status = 0
            if now - last_mono > 10 or abs((wall - last_wall) - (now - last_mono)) > 10:
                state.wake()
                work.cancel()
                next_fast = next_status = 0
            last_mono, last_wall = now, wall
            try:
                active = targets.update(snapshot())
                inventory_ok = True
            except (OSError, ValueError, subprocess.SubprocessError):
                # Publish an explicit unverified heartbeat instead of leaving green.
                inventory_ok = False
                if state.inventory_ok:
                    state.invalidate()
                    work.cancel()
                    next_fast = next_status = 0
                state.local_ok = False
                state.last_local = None
                state.last_probe_ok = False
                log('process_inventory_unavailable')
            is_active = bool(active)
            state.inventory_ok = inventory_ok
            if inventory_ok and (is_active != previous_active or (not is_active and state.fault)):
                # Closing Claude ends this monitoring episode, including fault
                # recovery. Reopening must earn new health, never reuse green.
                state.invalidate(clear_fault=not is_active)
                work.cancel()
                shutdown.reset()
                next_fast = next_status = 0
            if inventory_ok:
                previous_active = is_active
            if scheduling_epoch != state.epoch:
                scheduling_epoch = state.epoch
                last_probe_start = None
                if state.network_mode == 'tun':
                    config.flow_activity.reset()
                    config.next_flow_check = 0
                    config.next_rule_check = 0
                    config.uplink.last_down = None
                    house_events.reset(wall)
            if state.paused or not inventory_ok or not is_active:
                verify_by = None
                shutdown.reset()
                # Cancellation event stops an already-running owned curl promptly.
                work.cancel()
                work.take(state.epoch)  # Drain only: idle/unknown/paused is not healthy.
            else:
                if now >= next_fast:
                    confirmation = (work.confirmation_started if state.network_mode == 'tun'
                                    and work.epoch == state.epoch else None)
                    if confirmation != getattr(config, 'flow_confirmation_start', None):
                        config.flow_confirmation_start = confirmation
                        if confirmation is not None:
                            config.next_flow_check = 0
                    local_fault = fast_check(config, active)
                    relay_changed = False
                    if work.expected_exit and not local_fault:
                        route = (config.catalog_digest, config.selected_relay)
                        relay_changed = last_route is not None and route != last_route
                        if relay_changed:
                            log('relay_changed_rechecking_exit')
                        last_route = route
                    uplink = getattr(getattr(config, 'uplink', None), 'generation', 0)
                    if uplink != previous_uplink or relay_changed:
                        previous_uplink = uplink
                        state.wake()
                        work.cancel()
                        last_probe_start = None
                        scheduling_epoch = state.epoch
                        if state.network_mode == 'tun':
                            config.flow_activity.reset()
                            config.next_flow_check = 0
                            config.next_rule_check = 0
                            house_events.reset(wall)
                        next_status = 0
                    now = time.monotonic()
                    state.local(local_fault, now)
                    if state.network_mode == 'tun':
                        state.flow_sample = config.flow_sample
                        state.last_passive = config.flow_activity.last_progress
                    next_fast = now + 1
                if state.review is not None:
                    review_epoch = state.epoch
                    state.review.tick(state, config, pool, time.monotonic())
                    if state.epoch != review_epoch:
                        work.cancel()
                        next_fast = next_status = 0
                        last_probe_start = None
                result_epoch = work.epoch
                result = work.take(state.epoch)
                state.confirming_probe = bool(work.future is not None and work.epoch == state.epoch
                                               and work.confirmation_started is not None)
                if result in ('egress_ip_changed', 'egress_identity_unavailable'):
                    state.local(result, now)
                    next_status = 0
                elif result is not None:
                    apply_probe_result(state, config, active, result, result_epoch,
                                       work.confirmation_started, allowed)
                    next_status = 0
                    if (result is False and state.automatic_relay and state.fault == 'egress_unavailable'
                            and result_epoch == state.epoch and state.current_tun_checks(now)
                            and now >= switch_after and verify_by is None
                            and switch_relay(config, work.standby, active, allowed)):
                        switched = time.monotonic()
                        switch_after = switched + 120
                        avoid_until[work.standby.current] = switched + 600
                        verify_by = switched + 6
                        state.relay_switches += 1
                        log('us_relay_switched_rechecking_exit')
                        state.invalidate(clear_fault=True)
                        next_fast = 0
                        last_route = None
                        last_probe_start = None
                if verify_by is not None:
                    if result is True or state.fault:
                        log('relay_recheck_ok' if result is True and not state.fault else 'relay_recheck_failed')
                        verify_by = None
                    elif time.monotonic() >= verify_by:
                        state.local('egress_identity_unavailable',time.monotonic())
                        verify_by = None
                # Only running Claude needs external checks, even after faults.
                urgent = house_events is not None and house_events.pending(now)
                deadline = next_probe_deadline(last_probe_start, state.last_passive,
                                               state.last_probe_ok and not state.fault)
                if state.local_ok and not state.local_fault and work.future is None and (urgent or now >= deadline):
                    work.prepare = None
                    if (state.automatic_relay
                            and not state.fault and now >= switch_after and verify_by is None):
                        avoid_until = {n:t for n,t in avoid_until.items() if t > now}
                        work.prepare = prepare_alternate(config, tuple(avoid_until))
                    # Catch a pause written during this iteration before starting I/O.
                    if allowed() and work.start(pool, config.proxy, state.epoch, confirmation_only=urgent):
                        last_probe_start = now
                        if urgent:
                            house_events.handled(now)
                            log('fresh_house_failure_confirmation_started')
                if state.fault and active and inventory_ok and allowed():
                    if state.fault != previous_state:
                        evidence = {}
                        if state.fault == 'egress_unavailable' and state.network_mode == 'tun':
                            activity = config.flow_activity
                            evidence = {
                                'flow_sample': state.flow_sample,
                                'tracked_house_flows': len(activity.counters),
                                'last_download_age_seconds': (
                                    round(time.monotonic() - activity.last_progress, 1)
                                    if activity.last_progress is not None else None),
                            }
                        elif state.fault in ('local_checks_unavailable','local_exit_unverified'):
                            evidence['checks'] = list(state.local_failures)
                        log('fault_detected', reason=state.fault, policy='confirmed_failure', **evidence)
                    shutdown.step(active, time.monotonic(), allowed=allowed,
                                  cli_identities=targets.cli_identities)
                elif not state.fault or not active:
                    shutdown.reset()
            # A control update during local checks must be acknowledged before status
            # publication; invalidating its epoch also discards a just-finished probe.
            if not owner.alive():
                log('owner_exited')
                break
            latest = read_control(control_path)
            if state.control(latest):
                work.cancel()
                next_fast = next_status = 0
            name = state.name(active, work.future is not None)
            if not inventory_ok and not state.paused:
                name = 'process_inventory_unavailable'
            if name != previous_state:
                log('state_changed', state=name, count=len(active))
                previous_state = name
                next_status = 0
            if now >= next_status:
                status_write(state_dir / 'status.json', state, active,
                             work.future is not None, apply, started_at, owner)
                next_status = now + 5
            time.sleep(max(.05, 1 - (time.monotonic() - now)))
    finally:
        work.cancel()
        if state.review is not None:
            state.review.reset()
        state.stopped = True
        state.last_probe_ok = state.local_ok = False
        # Write stopped before waiting on worker cleanup; UI must not retain green.
        try:
            status_write(state_dir / 'status.json', state, active, False, apply, started_at, owner)
        except OSError:
            pass  # UI rejects the previous heartbeat when it becomes stale.
        pool.shutdown(wait=True, cancel_futures=True)
        os.close(lock_fd)
        log('monitor_stopped')
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--dry-run', action='store_true')
    mode.add_argument('--apply', action='store_true')
    mode.add_argument('--check', action='store_true', help='Check local and network health without sending signals')
    mode.add_argument('--check-local', action='store_true', help='Validate local prerequisites for starting the monitor')
    parser.add_argument('--state-dir')
    parser.add_argument('--control', help='Default: STATE_DIR/control.json')
    parser.add_argument('--owner-pid', type=int,
                        help='Stop monitoring when this menu-bar app process instance exits')
    args = parser.parse_args()
    try:
        config = Config(args.config)
        if args.check or args.check_local:
            active = Targets(include_cli=True).update(snapshot()) if config.network_mode == 'tun' else ()
            fault = fast_check(config, active)
            if fault:
                log('preflight_failed', reason=fault)
                return 1
            if args.check_local:
                log('preflight_local_ready', signals_sent=0)
                return 0
            route = (getattr(config, 'catalog_digest', None), getattr(config, 'selected_relay', None))
            if isinstance(config.expected_exit, str):
                result = verify_exit(config.proxy, config.expected_exit, threading.Event())
                if result is not True:
                    log('preflight_failed', reason=result, signals_sent=0)
                    return 1
            if (probe_round(config.proxy, threading.Event())
                    and (not isinstance(config.expected_exit, str) or (fast_check(config, active) is None
                         and route == (config.catalog_digest, config.selected_relay)))):
                log('preflight_healthy', signals_sent=0)
                return 0
            log('preflight_failed', reason='egress_unavailable', signals_sent=0)
            return 1
        state_dir = Path(args.state_dir) if args.state_dir else config.path.parent / 'state'
        return run(config, args.apply, state_dir, args.control, args.owner_pid)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        log('monitor_failed_safely')
        return 2


if __name__ == '__main__':
    sys.exit(main())
