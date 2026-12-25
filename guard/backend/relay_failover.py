"""Test alternate US relays in a disposable local core before touching the live selector."""
import ipaddress
import http.client
import json
import re
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from statistics import median

from config_fingerprint import ordinary_relay, parse_yaml, sha256
from uplink import is_uplink

CORE = '/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo'
CORE_ID = 'anchor apple generic and identifier "verge-mihomo" and certificate leaf[subject.OU] = "JPH3Z7PPBB"'
US = re.compile(r'美国|美國|🇺🇸|🇺🇲|(?:^|[^a-z])US(?:A)?(?:$|[^a-z])', re.I)
TYPES = {'vless':'Vless', 'vmess':'Vmess', 'trojan':'Trojan', 'ss':'Shadowsocks', 'hysteria2':'Hysteria2'}
TRACE = 'www.cloudflare.com'
ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}


@dataclass(frozen=True)
class Plan:
    catalog: str
    current: str
    candidate: str
    tested_at: float
    interface: str
    generation: int


def public_v4(value):
    if not isinstance(value, str):
        return False
    try:
        addr = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        return False
    return addr.is_global and not addr.is_multicast and not addr.is_reserved


def trial_relay(node, interface, resolve):
    """Only the isolated core's first hop may use the physical interface.

    The macOS resolver can return TUN synthetic addresses. Feeding those to the
    test core recirculates the test through the live, potentially failing selector.
    Never alter SNI, the transport identity, the house or the live relay definition.
    """
    if (not is_uplink(interface)
            or not ordinary_relay(node) or node.get('skip-cert-verify')):
        return None
    host = node['server']
    if public_v4(host):
        return {**node, 'interface-name': interface}
    if (not re.fullmatch(r'[a-zA-Z0-9._-]{1,253}',host) or not re.search('[a-zA-Z]',host)
            or not (node.get('servername') or node.get('sni'))):
        return None
    reply = resolve(host)
    if reply.get('Status') != 0 or reply.get('TC'):
        return None
    for answer in reply.get('Answer') or []:
        if answer.get('type') == 1 and public_v4(answer.get('data')):
            return {**node, 'server':answer['data'], 'interface-name':interface}
    return None


def rank(nodes, group, proxies, avoid=()):
    """Prefer working relays with stable recent samples. Never use a nested group."""
    ranked = []
    for name in group.get('all', []):
        if name in avoid or name == group.get('now') or not US.search(name):
            continue
        live, node = proxies.get(name, {}), nodes.get(name, {})
        if (not ordinary_relay(node) or node.get('skip-cert-verify', False)
                or live.get('type') != TYPES.get(node['type']) or live.get('dialer-proxy')
                or live.get('alive') is False or 'all' in live):
            continue
        history = [h.get('delay') for h in (live.get('history') or [])[-5:]]
        delays = [d for d in history if type(d) is int and 0 < d < 9999]
        if history and history[-1] not in delays:
            continue
        score = (median(delays) + 150 * (len(history) - len(delays)) if delays else 2000)
        ranked.append((score, name))
    names = [n for _, n in sorted(ranked)]
    # Prefer a different relay series for the second simultaneous test.
    if len(names) > 2:
        family = lambda name: re.split(r'\d', name, maxsplit=1)[0]
        for i in range(1,len(names)):
            if family(names[i]) != family(names[0]):
                names.insert(1,names.pop(i))
                break
    return names


def isolated_config(house, relays, ports):
    if house.get('type') != 'ss' or len(relays) != len(ports) or not relays:
        raise ValueError('bad route')
    cfg = {'mode':'rule', 'log-level':'silent', 'allow-lan':False, 'ipv6':False,
           'tun':{'enable':False}, 'dns':{'enable':False}, 'geo-auto-update':False,
           'listeners':[], 'proxies':[], 'rules':[]}
    for i, (node, port) in enumerate(zip(relays, ports)):
        inbound, via, end = 'test-in-'+str(i), 'test-via-'+str(i), 'test-end-'+str(i)
        cfg['listeners'].append({'name':inbound, 'type':'http', 'listen':'127.0.0.1','port':port})
        cfg['proxies'].extend([{**node, 'name':via}, {**house, 'name':end, 'dialer-proxy':via}])
        cfg['rules'].append(f'AND,((IN-NAME,{inbound}),(DOMAIN,{TRACE})),{end}')
    cfg['rules'].append('MATCH,REJECT')
    return cfg


def match_trace(data, expected):
    fields = dict(line.split('=', 1) for line in data.splitlines() if '=' in line)
    return fields.get('loc') == 'US' and fields.get('ip') == expected and ipaddress.ip_address(expected).is_global


def reap(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=.35)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def test_routes(house, relays, expected, cancel, deadline, report=None):
    """Send no credentials to disk, argv or log. Only the IP-check site is routable."""
    if cancel.is_set() or time.monotonic() >= deadline:
        return None
    subprocess.run(['/usr/bin/codesign','--verify','--strict','-R='+CORE_ID,CORE],
                   timeout=2,check=True,capture_output=True)
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix='guard-test-'))
        with ExitStack() as slots:
            sockets = [slots.enter_context(socket.socket()) for _ in relays]
            for sock in sockets:
                sock.bind(('127.0.0.1',0))
            ports = [sock.getsockname()[1] for sock in sockets]
            data = json.dumps(isolated_config(house,relays,ports),ensure_ascii=False).encode()
        if cancel.is_set() or time.monotonic() >= deadline:
            return None
        core = subprocess.Popen([CORE,'-d',folder,'-f','/dev/stdin'], stdin=subprocess.PIPE,
                                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=ENV)
        stack.callback(reap,core)
        with core.stdin:
            core.stdin.write(data)
        pending, running = set(range(len(ports))), {}
        while (pending or running) and not cancel.is_set() and time.monotonic() < deadline:
            if core.poll() is not None:
                if report:
                    report('standby_core_stopped')
                return None
            for i in list(pending):
                try:
                    with socket.create_connection(('127.0.0.1',ports[i]),timeout=.05):
                        pass
                except OSError:
                    continue
                pending.remove(i)
                argv = ['/usr/bin/curl','-q','-fsS','--proto','=https','--noproxy','',
                        '--proxy',f'http://127.0.0.1:{ports[i]}','--connect-timeout','3',
                        '--max-time','4','--max-filesize','8192',f'https://{TRACE}/cdn-cgi/trace']
                p = subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV)
                stack.callback(p.stdout.close)
                stack.callback(reap,p)
                running[i] = p
            for i,p in list(running.items()):
                if p.poll() is None:
                    continue
                running.pop(i)
                matched = p.returncode == 0 and match_trace(p.stdout.read().decode('ascii','replace'),expected)
                if report:
                    report('standby_probe', index=i, curl_exit=p.returncode, matched=matched)
                if matched:
                    return i
            cancel.wait(.04)
    return None


def prepare(path, catalog, current, expected, house_name, group_name, fetch, avoid, cancel,
            *, resolve, interface, generation, report):
    """Read only the already approved generated configuration, never the subscription."""
    try:
        start = time.monotonic()
        deadline = start+4.5
        def stop(reason):
            report('standby_ended', reason='cancelled' if cancel.is_set() else reason,
                   elapsed_ms=round((time.monotonic()-start)*1000))
        if not is_uplink(interface):
            return stop('unknown_uplink')
        raw = Path(path).read_bytes()
        if cancel.is_set() or sha256(raw) != catalog:
            return stop('catalog_changed')
        nodes = {p['name']:p for p in parse_yaml(raw)['data']['proxies']}
        house = nodes[house_name]
        proxies = fetch()
        group = proxies[group_name]
        if (group.get('type') != 'Selector' or group.get('now') != current
                or house.get('dialer-proxy') != group_name or not US.search(current)
                or set(house) - {'name','server','port','type','cipher','password','udp','dialer-proxy'}):
            return stop('invalid_chain')
        names = rank(nodes,group,proxies,avoid)[:2]
        if not names:
            return stop('no_candidates')
        trials = []
        for i,name in enumerate(names):
            if cancel.is_set() or time.monotonic() >= deadline:
                return stop('deadline')
            try:
                trial = trial_relay(nodes[name],interface,resolve)
            except (OSError,ValueError,TypeError,http.client.HTTPException):
                trial = None
            if trial is None:
                report('standby_relay_skipped',index=i,reason='unusable_address')
            else:
                trials.append(trial)
        if not trials:
            return stop('no_resolved_relay')
        report('standby_started', candidates=len(trials), bound=True)
        winner = test_routes(house,trials,expected,cancel,deadline,report)
        if winner is not None and not cancel.is_set() and time.monotonic() < deadline:
            report('standby_verified',elapsed_ms=round((time.monotonic()-start)*1000))
            return Plan(catalog,current,trials[winner]['name'],time.monotonic(),interface,generation)
        return stop('deadline' if time.monotonic() >= deadline else 'no_verified_exit')
    except (OSError,ValueError,TypeError,KeyError,AttributeError,subprocess.SubprocessError,
            http.client.HTTPException) as e:
        report('standby_test_error',error_type=type(e).__name__)
        return None
