"""Enroll the user's existing local setup after verifying it. Never edit the proxy."""
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tempfile

from config_fingerprint import enroll, parse_yaml, relay_layout_digest, sha256
from pinned_routes import SERVICE_DOMAINS, rules_for

PROXY = 'http://127.0.0.1:17897'
SOCKET = '/tmp/verge/verge-mihomo.sock'


class SetupError(ValueError):
    pass


def require(condition, detail):
    if not condition:
        raise SetupError(detail)


def network_profile(address, support):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        raise SetupError('请输入已独立核实的家宽公网 IPv4 地址。') from None
    require(ip.version == 4 and ip.is_global and not ip.is_multicast, '需要可用于联网的公网 IPv4 地址。')
    verge = support / 'io.github.clash-verge-rev.clash-verge-rev'
    yaml = verge / 'clash-verge.yaml'
    require(yaml.is_file(), '请先运行 Clash Verge Rev 并启用自己的配置。')
    raw = yaml.read_bytes()
    config = parse_yaml(raw)['data']
    require(config.get('external-controller-unix') == SOCKET, '请核对 Clash Verge Rev 的本地控制套接字。')
    listeners = [i for i in config.get('listeners', []) if i.get('port') == 17897]
    require(len(listeners) == 1 and listeners[0].get('type') in ('mixed', 'http')
            and listeners[0].get('listen') == '127.0.0.1', '请先配置 127.0.0.1:17897 专用本机入口。')
    node = listeners[0].get('proxy')
    nodes = [p for p in config['proxies'] if p.get('name') == node]
    require(isinstance(node, str) and node and len(nodes) == 1 and nodes[0].get('type') == 'ss',
            '专用入口必须固定指向已配置的 Shadowsocks 家宽节点。')
    relay = nodes[0].get('dialer-proxy')
    require(isinstance(relay, str) and relay and any(g.get('name') == relay and g.get('type') == 'select'
                                                    for g in config.get('proxy-groups', [])),
            '家宽节点需要引用一个已有的手动中转选择组。')
    pinned = [','.join(rule) for rule in rules_for(node)]
    require(config.get('rules', [])[:len(pinned)] == pinned, 'Claude 的置顶分流和拒绝规则不完整。请查看随附说明。')
    dns = config.get('dns', {})
    require(dns.get('enable') is True and dns.get('enhanced-mode') == 'fake-ip', '请核对 Clash 的 fake-ip DNS 配置。')
    for domain in SERVICE_DOMAINS:
        resolvers = dns.get('nameserver-policy', {}).get('+.' + domain, [])
        require(isinstance(resolvers, list) and resolvers and all(isinstance(v, str) and
                v.startswith('https://') and v.endswith('#' + node) for v in resolvers),
                '需先核对 ' + domain + ' 的家宽加密 DNS 策略。')
    folder = support / 'Claude-3p/configLibrary'
    meta = folder / '_meta.json'
    require(meta.is_file(), '请先在 Claude Desktop 配置专用代理入口。')
    raw_meta = meta.read_bytes()
    profile = json.loads(raw_meta).get('appliedId')
    require(isinstance(profile, str) and re.fullmatch(r'[0-9a-fA-F-]{36}', profile),
            '未找到 Claude 当前应用的代理配置。')
    policy = folder / (profile + '.json')
    raw_policy = policy.read_bytes()
    require(json.loads(raw_policy).get('egressProxyUrl', '').rstrip('/') == PROXY,
            'Claude 的 egressProxyUrl 需指向 ' + PROXY)
    entry = enroll({'path': str(yaml), 'sha256': sha256(raw)}, raw)
    entry['relay_layouts'] = [relay_layout_digest(raw)]
    files = [entry, {'path': str(policy), 'sha256': sha256(raw_policy)},
             {'path': str(meta), 'sha256': sha256(raw_meta)}]
    script = verge / 'profiles/Script.js'
    if script.is_file():
        files.append({'path': str(script), 'sha256': sha256(script.read_bytes())})
    return {'schema': 1, 'proxy_url': PROXY, 'controller_socket': SOCKET, 'network_mode': 'tun',
            'expected_exit': str(ip), 'house_node': node, 'relay_group': relay,
            'fake_ip_range': str(ipaddress.IPv4Network(dns['fake-ip-range'], strict=False)), 'expected_files': files}


def verify_candidate(profile, python, resources):
    with tempfile.TemporaryDirectory(prefix='guard-check-') as folder:
        candidate = Path(folder) / 'manifest.json'
        candidate.write_text(json.dumps(profile))
        result = subprocess.run([python, '-B', str(resources / 'daemon.py'), '--config', str(candidate), '--check'],
                                capture_output=True, text=True, timeout=42)
        if result.returncode:
            reason = 'unknown'
            for line in result.stdout.splitlines():
                event = json.loads(line)
                if event.get('event') == 'preflight_failed':
                    reason = event.get('reason', reason)
            raise SetupError('预检未通过，请核对 TUN、美国中转和预期出口。检查结果为 ' + reason)
