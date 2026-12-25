from pathlib import Path
from unittest.mock import patch
import sys,tempfile,uuid,json,plistlib
sys.path.insert(0,str(Path(sys.argv[1]).resolve()))
import controller as c, enrollment,history_service as h,history_sync_engine as engine
with tempfile.TemporaryDirectory() as user:
    parent=Path(user).resolve()
    desktop=parent/'Desktop'
    projects=parent/'projects'
    history=parent/'data/history'
    app=parent/'Claude.app'
    (app/'Contents').mkdir(parents=True)
    projects.mkdir()
    desktop.mkdir()
    info=app/'Contents/Info.plist'
    info.write_bytes(plistlib.dumps({'CFBundleShortVersionString':'5.11492.5'}))
    env=engine.Environment(desktop,projects,app,history/'accounts.json')
    env.running=lambda:False
    service=h.HistoryService(env,history)
    assert env.settings()['accounts']=={}
    def local(alias):
        account,org=str(uuid.uuid4()),str(uuid.uuid4())
        (desktop/'config.json').write_text(json.dumps({'lastKnownAccountUuid':account}))
        folder=desktop/'claude-code-sessions'/account/org
        folder.mkdir(parents=True)
        assert service.execute('register',{})['alias']==alias
        return folder
    old=local('personal')
    s='local_'+str(uuid.uuid4())
    sid=str(uuid.uuid4())
    cwd=parent/'work';cwd.mkdir()
    project=projects/'demo';project.mkdir()
    (project/(sid+'.jsonl')).write_text('{"type":"user","message":"synthetic"}\n')
    (old/(s+'.json')).write_text(json.dumps({'sessionId':s,'cliSessionId':sid,'priorCliSessionIds':[],
        'isArchived':False,'cwd':str(cwd),'title':'synthetic','permissionMode':'default'}))
    assert service.status()['can_backup']
    backup=service.execute('backup',{'source':'personal'})
    print('backup',backup['ok'])
    dest=local('work')
    req={'backup_id':service.list_backups()[0]['backup_id'],'target':'work'}
    preview=service.execute('preview',req);assert preview['can_sync']
    receipt=service.execute('sync',dict(req,preview_id=preview['preview_id']))
    assert receipt['ok'] and (dest/(s+'.json')).is_file()
    print('fresh two-account registration and offline backup / import passed')
    info.write_bytes(plistlib.dumps({'CFBundleShortVersionString':'19.56994.1'}))
    assert service.status()['can_backup'] and not service.status()['can_import']
    local('other'); assert service.status()['can_backup']
    print('new version backup gate passed')
    with patch.object(c,'PROFILE',parent/'network.json'),patch.object(c,'ROOT',parent/'support'),patch.object(c,'STATE',parent/'state'),patch.object(c,'service_pid',return_value=None):
        assert c.status()['state']=='not_configured'
        assert not c.execute('start')['ok'] and not c.execute('flows')['ok']
        print('clean first run: monitoring remains off')
    try:enrollment.network_profile('https://invalid.example',parent)
    except enrollment.SetupError:pass
    else:raise RuntimeError('invalid address')
