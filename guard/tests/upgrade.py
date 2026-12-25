"""Exercise a share-edition upgrade under a synthetic home. No real account or network."""
from pathlib import Path
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import uuid


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False) + "\n")


def run_step(resources, step, work):
    env = dict(os.environ, HOME=str(work))
    subprocess.run([sys.executable, '-B', __file__, step, str(resources), str(work)],
                   check=True, env=env)


def snapshots(root):
    return {f.relative_to(root):hashlib.sha256(f.read_bytes()).hexdigest()
            for f in root.rglob('*') if f.is_file() and 'runtime' not in f.relative_to(root).parts}


if sys.argv[1] not in ('create', 'upgrade'):
    new = Path(sys.argv[1]).resolve()
    previous = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else new
    for app in (new, previous):
        info = plistlib.loads((app/'Contents/Info.plist').read_bytes())
        assert info['CFBundleIdentifier'] == 'local.claude-residential-guard.share.menubar'
        assert info['CFBundleExecutable'] == 'ClaudeResidentialGuard'
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        run_step(previous/'Contents/Resources', 'create', root)
        before = snapshots(root)
        run_step(new/'Contents/Resources', 'upgrade', root)
        assert before == snapshots(root), 'upgrade modified saved profile, backups or fixture inputs'
        print('Upgrade passed. Old profile, account registry and backup preserved.')
    sys.exit(0)

step, resources, tmp = sys.argv[1:]
sys.path.insert(0, resources)
import controller as ctl
import enrollment
import history_service as history
import history_sync_engine as engine
import pinned_routes
import daemon

root = Path(tmp)
support = root / 'Library/Application Support'
assert Path.home() == root
assert ctl.ROOT == support / 'Claude-Guard-Share'
assert ctl.LABEL == 'local.claude-residential-guard.share'
desktop = support/'Claude'
projects = root/'.claude/projects'
app = root/'Claude.app'
registry = ctl.ROOT/'history/accounts.json'
env = engine.Environment(desktop, projects, app, registry)
env.running = lambda: False
service = history.HistoryService(env, registry.parent)
house, relay = 'Fixture residential', 'Sample group'
if step == 'create':
    verge = support/'io.github.clash-verge-rev.clash-verge-rev'
    config = {
        'external-controller-unix':enrollment.SOCKET,
        'listeners':[{'type':'http','listen':'127.0.0.1','port':17897,'proxy':house}],
        'proxies':[{'name':house, 'type':'ss', 'server':'fixture.invalid', 'port':443,
                    'dialer-proxy':relay}],
        'proxy-groups':[{'name':relay,'type':'select','include-all':True}],
        'rules':[','.join(z) for z in pinned_routes.rules_for(house)],
        'dns':{'enable':True,'enhanced-mode':'fake-ip','fake-ip-range':'198.18.0.1/16',
               'nameserver-policy':{'+.'+s:['https://resolver.invalid/query#'+house]
                                    for s in pinned_routes.SERVICE_DOMAINS}}}
    write_json(verge/'clash-verge.yaml',config)
    (verge/'profiles').mkdir()
    (verge/'profiles/Script.js').write_text('function main(config){ return config; }')
    folder = support/'Claude-3p/configLibrary'
    uid = str(uuid.uuid4())
    write_json(folder/'_meta.json',{'appliedId':uid})
    write_json(folder/(uid+'.json'),{'egressProxyUrl':enrollment.PROXY})
    write_json(ctl.PROFILE,enrollment.network_profile('1.1.1.1',support))
    (app/'Contents').mkdir(parents=True)
    (app/'Contents/Info.plist').write_bytes(plistlib.dumps({'CFBundleShortVersionString':'5.11492.5'}))
    account, org, sid = [str(uuid.uuid4()) for _ in range(3)]
    index = 'local_'+str(uuid.uuid4())
    write_json(desktop/'config.json',{'lastKnownAccountUuid':account})
    write_json(desktop/'claude-code-sessions'/account/org/(index+'.json'),
               {'sessionId':index,'cliSessionId':sid,'priorCliSessionIds':[],'title':'fixture',
                'isArchived':False,'cwd':str(root),'permissionMode':'default'})
    write_json(projects/'demo'/(sid+'.jsonl'),{'type':'user','message':'synthetic'})
    assert service.execute('register',{})['alias']=='personal'
    assert service.execute('backup',{'source':'personal'})['ok']
ctl.copy_runtime()
cfg = daemon.Config(ctl.RUNTIME/'manifest.json')
assert cfg.check_hashes() and daemon.HOUSE_NODE == house and daemon.RELAY_GROUP == relay
assert cfg.expected_exit == '1.1.1.1'
assert len(service.list_backups())==1 and service.status()['active_alias']=='personal'
if step == 'upgrade':
    for mod in ('daemon','watchdog_core','config_fingerprint','flows','uplink','pinned_routes','relay_failover'):
        filename = mod+'.py'
        assert (ctl.RUNTIME/filename).read_bytes() == (Path(resources)/filename).read_bytes()
    subprocess.run([sys.executable,'-B','-c','import daemon, relay_failover; assert daemon.State("tun", pinned=True).review'],
                   check=True, cwd=ctl.RUNTIME)
