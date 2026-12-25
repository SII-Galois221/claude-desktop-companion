"""Strict residential routing for the official desktop app and its service domains."""
import codecs
import json
from pathlib import Path
import re
import time


HOUSE_NODE = 'Residential'
SERVICE_DOMAINS = ('claude.ai', 'claude.com', 'anthropic.com', 'claudeusercontent.com',
                   'claudeusercontent.net', 'claude-code.com', 'anthropicusercontent.com')
TYPE_NAMES = {'PROCESS-PATH-REGEX': 'ProcessPathRegex', 'DOMAIN-SUFFIX': 'DomainSuffix',
              'RULE-SET': 'RuleSet'}
desktop = r'^/Applications/Claude[.]app/Contents/.*$'
user_home = re.escape(str(Path.home())).replace(r'\ ', ' ')
code = user_home + '/Library/Application Support/Claude/claude-code'
code = '^' + code + r'/[^/]+/[^/]+/claude[.]app/Contents/MacOS/claude$'
MATCHES = (('PROCESS-PATH-REGEX', desktop), ('PROCESS-PATH-REGEX', code),
           *(('DOMAIN-SUFFIX', d) for d in SERVICE_DOMAINS), ('RULE-SET', 'Claude'))
# A UDP-ineligible proxy may be skipped during rule selection. Give each
# protected match an explicit reject immediately following its pinned route.
def rules_for(house):
    return tuple((kind, payload, target) for kind, payload in MATCHES for target in (house, 'REJECT'))


RULES = rules_for(HOUSE_NODE)


def validate_live_rules(rows, house):
    if not isinstance(rows, list) or len(rows) < len(RULES):
        return False
    for index, (kind, payload, target) in enumerate(rules_for(house)):
        row = rows[index]
        if (not isinstance(row, dict) or type(row.get('index')) is not int or row['index'] != index
                or row.get('type') != TYPE_NAMES[kind] or row.get('payload') != payload
                or row.get('proxy') != target or not isinstance(row.get('extra'), dict)
                or row['extra'].get('disabled') is not False):
            return False
    return True


def read_rule_prefix(response):
    """Decode just the first required rows of Mihomo's large JSON response."""
    data = bytearray()
    decoder = json.JSONDecoder()
    deadline = time.monotonic() + 1.5
    while len(data) < 65536 and time.monotonic() < deadline:
        chunk = response.read1(8192)
        if not chunk:
            break
        data.extend(chunk)
        text = codecs.utf_8_decode(data, 'strict', False)[0]
        start = re.match(r'^\s*\{\s*"rules"\s*:\s*\[', text)
        if start is None:
            continue
        remaining = text[start.end():].lstrip()
        rows = []
        while len(rows) < len(RULES):
            if remaining.startswith(']'):
                return rows
            try:
                row, end = decoder.raw_decode(remaining)
            except ValueError:
                break
            rows.append(row)
            remaining = remaining[end:].lstrip()
            if len(rows) == len(RULES) or remaining.startswith(']'):
                return rows
            if not remaining.startswith(','):
                break
            remaining = remaining[1:].lstrip()
    raise ValueError('could not read active routing prefix')
