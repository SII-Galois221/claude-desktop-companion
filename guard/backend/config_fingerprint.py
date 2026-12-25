"""Configuration fingerprints; only subscription traffic labels are ignored.

Raw hashes remain the default. YAML normalization is explicitly enrolled from
a trusted baseline, never from a changed live file. macOS Ruby/Psych parses
YAML without object construction, aliases or duplicate keys. No config values
are logged or passed in command arguments.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess

POLICY = 'mihomo-traffic-labels-v1'
MAX_BYTES = 4 * 1024 * 1024


class VerificationUnavailable(RuntimeError):
    """A check could not finish; this is not evidence of changed routing."""
    def __init__(self, kind):
        self.kind = kind
        super().__init__('configuration verification unavailable: ' + kind)


TRAFFIC_LABEL = re.compile(r'剩余流量[：:]\s*\d+(?:\.\d+)?\s*[KMGTPE]?B', re.I)
# Only whole, unquoted, single-line scalars in Clash Verge's block layout.
# Keep all YAML syntax (including the label prefix) in the fingerprint.
QUOTA_ROW = re.compile(
    rb'(?m)^([ ]*-[ ]+(?:name:[ ]+)?' + '剩余流量'.encode() +
    rb'(?:' + '：'.encode() + rb'|:)[ ]*)([0-9]+(?:\.[0-9]+)?[ ]*[KMGTPE]?B)(?=\r?$)')
RUBY_PARSE = r'''
require 'yaml'
require 'json'
input = STDIN.read
tree = Psych.parse_stream(input)
raise 'documents' unless tree.children.length == 1
lexemes = []
lines = input.lines
walk = lambda do |node, path|
  raise 'alias' if node.is_a?(Psych::Nodes::Alias)
  if node.is_a?(Psych::Nodes::Mapping)
    keys = node.children.each_slice(2).map do |key, _|
      raise 'key' unless key.is_a?(Psych::Nodes::Scalar)
      key.value
    end
    raise 'duplicate' unless keys.uniq.length == keys.length
  end
  if node.is_a?(Psych::Nodes::Mapping)
    node.children.each_slice(2) { |key, value| walk.call(value, path + [key.value]) }
  elsif node.is_a?(Psych::Nodes::Sequence)
    node.children.each_with_index { |value, i| walk.call(value, path + [i]) }
  elsif node.is_a?(Psych::Nodes::Scalar)
    lexemes << {'path' => path, 'value' => node.value, 'tag' => node.tag}
    # Mihomo's plain :53 means a listen address. Psych 3 otherwise tries to
    # construct a Ruby Symbol. Quote only this exact scalar before safe_load.
    if path == ['dns', 'listen'] && node.plain && !node.tag && node.value.match?(/\A:\d{1,5}\z/)
      line = lines.fetch(node.start_line)
      span = node.start_column...node.end_column
      raise 'invalid listen span' unless node.start_line == node.end_line && line[span] == node.value
      lines[node.start_line] = line.dup.tap { |s| s[span] = JSON.generate(node.value) }
    end
  else
    (node.children || []).each { |child| walk.call(child, path) }
  end
end
walk.call(tree, [])
data = YAML.safe_load(lines.join, permitted_classes: [], permitted_symbols: [], aliases: false)
puts JSON.generate({'data' => data, 'lexemes' => lexemes})
'''


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def validate_entry(entry):
    if not isinstance(entry, dict) or not valid_hash(entry.get('sha256')):
        raise ValueError('invalid trusted file hash')
    if 'normalization' in entry or 'normalized_sha256' in entry:
        if entry.get('normalization') != POLICY or not valid_hash(entry.get('normalized_sha256')):
            raise ValueError('unsupported configuration normalization')
    if 'quota_layout_sha256' in entry:
        layouts = entry['quota_layout_sha256']
        if (entry.get('normalization') != POLICY or not isinstance(layouts, list)
                or not 1 <= len(layouts) <= 8 or not all(valid_hash(value) for value in layouts)):
            raise ValueError('invalid reviewed quota layouts')
    if 'relay_layouts' in entry:
        layouts = entry['relay_layouts']
        if (entry.get('normalization') != POLICY or Path(entry['path']).name != 'clash-verge.yaml'
                or not isinstance(layouts, list) or not 1 <= len(layouts) <= 16
                or not all(valid_hash(value) for value in layouts)):
            raise ValueError('invalid reviewed relay layouts')


def quota_layout(raw):
    """Fingerprint every byte except a single, consistently repeated quota value."""
    if b'\x00' in raw:
        return None
    values = {match[2] for match in QUOTA_ROW.finditer(raw)}
    if len(values) != 1:
        return None
    masked = QUOTA_ROW.sub(lambda m: m[1] + b'\x00', raw)
    return sha256(b'mihomo-quota-layout-v1\x00' + masked)


def review_quota_layout(raw, expected_normalized):
    """Offline enrollment only. Both input and changed spans must be approved.

    Replacing every candidate with a distinct quota must preserve the entire
    canonical fingerprint. A matching-looking scalar in any unrelated field
    would change that fingerprint and make this layout ineligible.
    """
    layout = quota_layout(raw)
    if not layout or normalized_digest(raw) != expected_normalized:
        raise ValueError('layout has not passed configuration verification')
    replacement = b'1234567 GB' if QUOTA_ROW.search(raw)[2] != b'1234567 GB' else b'7654321 GB'
    alternate = QUOTA_ROW.sub(lambda m: m[1] + replacement, raw)
    if normalized_digest(alternate) != expected_normalized:
        raise ValueError('quota rows include protected values')
    return layout


def parse_yaml(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError('configuration too large')
    result = subprocess.run(['/usr/bin/ruby', '-e', RUBY_PARSE], input=raw,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
    if result.returncode or len(result.stdout) > MAX_BYTES:
        raise ValueError('configuration could not be parsed')
    return json.loads(result.stdout)


def normalized_digest(raw):
    parsed = parse_yaml(raw)
    data, lexemes = parsed['data'], parsed['lexemes']
    if not isinstance(data, dict) or not isinstance(data.get('proxies'), list):
        raise ValueError('expected Mihomo configuration')
    # Keep types and every other field, including all metadata-node parameters.
    # Structured markers cannot collide with a real string proxy name.
    names, replacements, ignored_paths = set(), {}, {}
    for index, proxy in enumerate(data['proxies']):
        if not isinstance(proxy, dict) or not isinstance(proxy.get('name'), str):
            raise ValueError('invalid proxy name')
        name = proxy['name']
        if name in names:
            raise ValueError('duplicate proxy name')
        names.add(name)
        if TRAFFIC_LABEL.fullmatch(name):
            replacements[name] = {'traffic_label_index': index}
            proxy['name'] = replacements[name]
            ignored_paths[('proxies', index, 'name')] = replacements[name]
    groups = data.get('proxy-groups', [])
    if not isinstance(groups, list):
        raise ValueError('invalid proxy groups')
    for group_index, group in enumerate(groups):
        if not isinstance(group, dict):
            raise ValueError('invalid proxy group')
        members = group.get('proxies', [])
        if not isinstance(members, list) or any(not isinstance(x, str) for x in members):
            raise ValueError('invalid proxy references')
        if 'proxies' in group:
            group['proxies'] = [replacements.get(name, name) for name in members]
            for index, name in enumerate(members):
                if name in replacements:
                    ignored_paths[('proxy-groups', group_index, 'proxies', index)] = replacements[name]
    # Different YAML implementations can interpret plain scalars differently
    # (for example yes/on/true). Pin their spelling too, except the reviewed
    # traffic labels, so parser coercion cannot hide a routing/credential change.
    for item in lexemes:
        path = tuple(item['path'])
        if path in ignored_paths:
            item['value'] = ignored_paths[path]
    lexemes.sort(key=lambda item: json.dumps(item['path']))
    data = {'data': data, 'lexemes': lexemes}
    canonical = json.dumps(data, ensure_ascii=False, sort_keys=True,
                           separators=(',', ':'), allow_nan=False).encode()
    return sha256(canonical)


# These are plain subscriber transports. A chained node, local proxy, plugin,
# routing mark, file reference or new transport option stays in the fingerprint.
RELAY_FIELDS = frozenset(('name type server port udp uuid password cipher alterId tls '
                          'skip-cert-verify sni servername network flow fingerprint '
                          'client-fingerprint ports mport').split())


def ordinary_relay(node):
    if node.get('type') not in ('ss', 'vmess', 'vless', 'hysteria2', 'trojan'):
        return False
    if not isinstance(node.get('server'), str) or type(node.get('port')) is not int:
        return False
    for key, value in node.items():
        if key == 'ws-opts':
            if not isinstance(value, dict) or set(value) - {'path', 'headers'}:
                return False
            headers = value.get('headers', {})
            if (not isinstance(headers, dict) or set(headers) - {'Host', 'host'}
                    or not all(isinstance(v, str) for v in headers.values())
                    or not isinstance(value.get('path', ''), str)):
                return False
        elif key == 'reality-opts':
            if (not isinstance(value, dict) or set(value) - {'public-key', 'short-id'}
                    or not all(isinstance(v, str) for v in value.values())):
                return False
        elif key not in RELAY_FIELDS or not isinstance(value, (str, int, bool)):
            return False
    return True


def relay_layout_digest(raw):
    parsed = parse_yaml(raw)
    data = parsed['data']
    nodes, groups = data['proxies'], data['proxy-groups']
    selected = [v['proxy'] for v in data.get('listeners', []) if v.get('port') == 17897]
    if len(selected) != 1:
        raise ValueError('missing dedicated listener')
    house = selected[0]
    names = [obj['name'] for obj in nodes + groups]
    reserved = {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'GLOBAL', 'COMPATIBLE'}
    if (not all(isinstance(n, str) and n for n in names) or len(set(names)) != len(names)
            or reserved.intersection(n.upper() for n in names)
            or not any(n['name'] == house for n in nodes)):
        raise ValueError('ambiguous relay catalog')
    relays = {n['name'] for n in nodes if n['name'] != house and ordinary_relay(n)}
    fixed_groups = {n.get('dialer-proxy') for n in nodes}
    fixed_groups.update(g['name'] for g in groups if house in g.get('proxies', []))
    # Preserve exact scalar spellings, even where Psych and Mihomo differ.
    scalars = {tuple(x['path']): [x['value'], x['tag']] for x in parsed['lexemes']}
    def project(value, path):
        if isinstance(value, dict):
            return {k: project(v, (*path, k)) for k, v in value.items()}
        if isinstance(value, list):
            entries = enumerate(value)
            if path == ('proxies',):
                entries = ((i, v) for i, v in enumerate(value) if v['name'] not in relays)
            if (len(path) == 3 and path[0] == 'proxy-groups' and path[2] == 'proxies'
                    and groups[path[1]]['name'] not in fixed_groups):
                entries = ((i, v) for i, v in enumerate(value) if v not in relays)
            return [project(v, (*path, i)) for i, v in entries]
        return {'scalar': value, 'lexeme': scalars[path]}
    return sha256(json.dumps(project(data, ()), sort_keys=True, ensure_ascii=False,
                             separators=(',', ':'), allow_nan=False).encode())


def enroll(entry, trusted_bytes):
    """Upgrade using bytes matching the existing trust anchor, not live drift."""
    validate_entry(entry)
    if sha256(trusted_bytes) != entry['sha256']:
        raise ValueError('baseline does not match trusted hash')
    return {**copy.deepcopy(entry), 'normalization': POLICY,
            'normalized_sha256': normalized_digest(trusted_bytes)}


class FileVerifier:
    def __init__(self):
        # Only one result per file. Reparse only when content changes; hash bytes
        # each round so symlink repoints and preserved mtimes cannot bypass checks.
        self.cache = {}
        self.last_digest = None

    def matches(self, entry):
        validate_entry(entry)
        path = entry['path']
        with Path(path).open('rb') as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return False
        digest = sha256(raw)
        self.last_digest = digest
        if digest == entry['sha256']:
            return True
        if entry.get('normalization') != POLICY:
            return False
        layouts = tuple(entry.get('quota_layout_sha256', ()))
        relay_layouts = tuple(entry.get('relay_layouts', ()))
        key = (digest, entry['normalized_sha256'], layouts, relay_layouts)
        previous = self.cache.get(path)
        if previous and previous[0] == key:
            return previous[1]
        if layouts and quota_layout(raw) in layouts:
            self.cache[path] = (key, True)
            return True
        try:
            matched = normalized_digest(raw) == entry['normalized_sha256']
            if not matched and relay_layouts:
                matched = relay_layout_digest(raw) in relay_layouts
        except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError) as error:
            # Never poison this content hash with an incomplete parser result.
            # The next check must retry even when the file bytes are unchanged.
            self.cache.pop(path, None)
            raise VerificationUnavailable(type(error).__name__) from error
        self.cache[path] = (key, matched)
        return matched
