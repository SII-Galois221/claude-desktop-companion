#!/usr/bin/env python3
"""Local menu controller. Status is read-only; no Claude termination is performed."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path.home() / 'Library/Application Support/Claude-Guard-Share'
PROFILE = ROOT / 'network.json'
RUNTIME = ROOT / 'runtime'
STATE = RUNTIME / 'state'
LABEL = 'local.claude-residential-guard.share'
# KeepAlive.SuccessfulExit implicitly starts a job on load, so the service file
# must stay outside LaunchAgents. Only the menu app bootstraps this job.
PLIST = RUNTIME / (LABEL + '.plist')
LEGACY_PLIST = Path.home() / 'Library/LaunchAgents' / (LABEL + '.plist')
PYTHON = sys.executable
RESOURCES = Path(__file__).resolve().parent
DOMAIN = f'gui/{os.getuid()}'
SERVICE = DOMAIN + '/' + LABEL

def read_json(path, default=None):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {} if default is None else default

def atomic_json(path, value):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.guard-', dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, ensure_ascii=False)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)

def run(args, timeout=10):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)

def service_pid():
    result = run(['/bin/launchctl', 'print', SERVICE], timeout=3)
    if result.returncode:
        return None
    match = re.search(r'^\s*pid = (\d+)\s*$', result.stdout, re.M)
    return int(match.group(1)) if match else None

def configuration_applied():
    return PROFILE.is_file()

def is_installed():
    return configuration_applied()

def age_seconds(value, now=None):
    try:
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if stamp.tzinfo is None:
            return None
        age = (now or datetime.now(timezone.utc)).timestamp() - stamp.timestamp()
        return age if age >= 0 else None
    except (ValueError, TypeError, AttributeError):
        return None

DETAILS = {
    'not_configured': '点击“配置监测”登记本机已有的 Clash Verge Rev 和 Claude 专用入口。',
    'stopped': '后台监测未运行，固定代理设置可能仍然有效。',
    'stale': '没有收到新鲜且匹配当前进程的状态，无法确认监测正常。',
    'pausing': '正在暂停自动退出，等待后台监测确认。',
    'resuming': '正在恢复并重新验证连接。',
    'paused': '自动退出和外网探测已暂停；固定代理设置仍保留。',
    'idle': 'Claude 未运行；仅检查进程是否启动，不发外网探测。',
    'checking': '正在验证专用家宽代理连接。',
    'healthy': 'TUN、家宽策略和专用代理检查通过。',
    'probe_retry': '探测站点暂未确认出口，后台会通过专用家宽入口复核。',
    'egress_unavailable': '首站未能确认连通，两个站点的复核也均失败，已请求退出 Claude。',
    'egress_ip_changed': '专用入口的公网出口与登记的美国家宽不符，已请求退出 Claude。',
    'egress_identity_unavailable': '两次抽测均未能核实家宽出口，已请求退出 Claude。',
    'local_check_retry': '本机检查暂时未完成，正在复核专用入口的公网出口。',
    'local_exit_verified': '最近一次出口复核已匹配登记家宽。本机配置仍在复核，暂时保留会话。',
    'local_exit_unverified': '连续无法完成本机检查，专用入口的出口复核也未通过，已请求退出。',
    'local_checks_unavailable': '本机保护配置持续无法核实，已请求退出。',
    'system_proxy_check_failed': '系统代理检查连续失败，无法确认配置，已触发退出。',
    'local_proxy_check_failed': '固定入口检查连续失败，已触发退出。',
    'local_proxy_unavailable': '本机代理不可用。',
    'controller_unavailable': 'Clash 控制接口不可用。',
    'system_proxy_changed': '系统代理指向了其他入口，或启用了代理自动配置。',
    'configuration_changed': '家宽配置、分流规则或订阅结构超出了已核验范围，需要检查。',
    'configuration_check_failed': '配置读取或解析连续失败，暂无法核验；已触发退出，请查看检查日志。',
    'control_invalid': '控制文件无效，无法确认自动退出已启用。',
    'control_unavailable': '控制文件不可用，无法确认自动退出已启用。',
}

def compose_status(installed, pid, raw, control, now=None):
    desired = control.get('paused')
    expected_gen = control.get('generation')
    acknowledged = raw.get('control_generation')
    age = age_seconds(raw.get('at'), now)
    process_match = pid is not None and raw.get('controller_pid') == pid
    fresh = age is not None and age <= 12 and process_match
    mode = raw.get('monitor_mode', raw.get('mode', 'unknown'))
    ack = expected_gen is not None and acknowledged == expected_gen
    paused = raw.get('paused') is True
    if not installed:
        state = 'not_configured'
    elif pid is None:
        state = 'stopped'
    elif not fresh:
        state = 'stale'
    elif not ack or paused != desired:
        state = 'pausing' if desired is True else 'resuming'
    else:
        state = raw.get('state', 'checking')
    healthy = bool(installed and fresh and ack and mode == 'apply'
                   and desired is False and not paused and state == 'healthy'
                   and raw.get('healthy_verified') is True)
    if state == 'healthy' and not healthy:
        state = 'checking'
    return {'ok': True, 'installed': installed, 'running': pid is not None,
            'paused': paused, 'desired_paused': desired, 'state': state,
            'status_age_seconds': age, 'monitor_mode': mode,
            'network_mode': raw.get('network_mode') if fresh else None,
            'local_cli_monitoring': fresh and raw.get('local_cli_monitoring') is True,
            'local_cli_count': raw.get('local_cli_count') if fresh else None,
            'healthy_verified': healthy, 'last_probe_at': raw.get('last_probe_at'),
            'control_generation': expected_gen, 'ack_generation': acknowledged,
            'owner_pid': raw.get('owner_pid'),
            'detail': DETAILS.get(state, '状态需要检查。'),
            'can_start': not installed or pid is None,
            'official_process_count': raw.get('official_process_count', 0)}

START_FAILURE_DETAILS = {
    'configuration_changed': '代理配置与已核验基线不一致；自动退出监测未启动。',
    'local_proxy_unavailable': '本机代理不可用；自动退出监测未启动，请恢复代理后重试。',
    'controller_unavailable': '无法连接 Clash；自动退出监测未启动，请恢复 Clash 后重试。',
    'system_proxy_changed': '系统代理设置已改变；自动退出监测未启动。',
    'egress_unavailable': '专用代理连接验证失败；自动退出监测未启动，请恢复连接后重试。',
    'startup_failed': '后台启动失败；自动退出监测未运行，请重试启动或查看日志。',
    'startup_timeout': '后台启动后未收到有效状态；无法确认自动退出监测运行。',
}


TUN_FAULTS = {
    'tun_disabled': 'Mihomo 的 TUN 已关闭。',
    'tun_configuration_changed': 'Mihomo 运行中的 TUN 或规则配置与已核验配置不符。',
    'tun_route_changed': 'macOS 的抽查路由与 Mihomo TUN 设备不一致。',
    'tun_route_check_failed': '未能读取 macOS 的 TUN 路由，正在核对连接状态。',
    'chain_selection_changed': '家宽节点或其上游中转与已核验的链路不符。',
    'claude_rules_unpinned': 'Clash 的优先规则已变化，无法确认 Claude 的出口仍锁定家宽。',
    'claude_route_mismatch': 'Clash 已观测到 Claude 官方进程访问服务域名时使用直连或其他出口。',
    'uplink_lost': '系统连续确认没有可用的上网接口，已触发退出。',
}
DETAILS.update(TUN_FAULTS)
START_FAILURE_DETAILS.update({key: detail + ' 监测未启动。' for key, detail in TUN_FAULTS.items()})


def record_start_failure(reason):
    if reason not in START_FAILURE_DETAILS:
        reason = 'startup_failed'
    atomic_json(STATE / 'startup-error.json', {
        'at': datetime.now(timezone.utc).isoformat(), 'reason': reason})
    return {'ok': False, 'state': 'start_failed', 'reason': reason,
            'detail': START_FAILURE_DETAILS[reason]}


def clear_start_failure():
    (STATE / 'startup-error.json').unlink(missing_ok=True)


def confirm_monitor_started(owner, timeout=3):
    deadline = time.monotonic() + timeout
    while True:
        pid = service_pid()
        raw = read_json(STATE / 'status.json')
        age = age_seconds(raw.get('at'))
        if (pid is not None and raw.get('controller_pid') == pid
                and raw.get('owner_pid') == owner and raw.get('state') != 'stopped'
                and age is not None and age <= 12):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(.1)


def status():
    raw, control = read_json(STATE / 'status.json'), read_json(STATE / 'control.json')
    result = compose_status(is_installed(), service_pid(), raw, control)
    if result['installed'] and not result['running']:
        failure = read_json(STATE / 'startup-error.json')
        reason = failure.get('reason')
        if reason in START_FAILURE_DETAILS:
            result.update(state='start_failed', detail=START_FAILURE_DETAILS[reason],
                          startup_failure_at=failure.get('at'), startup_failure_reason=reason)
    audit = read_json(ROOT / 'audit/connections.json')
    audit_age = age_seconds(audit.get('sampled_at'))
    if result['healthy_verified']:
        counts = audit.get('counts', {})
        egress = audit.get('egress', {})
        age = age_seconds(egress.get('checked_at'))
        episode = egress_episode(raw, control)
        current_egress = bool(episode and egress.get('episode') == episode and age is not None and age < 75)
        if (audit_age is None or audit_age > 12 or audit.get('partial') or audit.get('truncated')
                or not audit.get('socket_inspection_available') or not audit.get('controller_available')):
            result.update(state='routing_unverified', healthy_verified=False,
                          detail='专用代理探测通过，但实时连接检查尚未完成或已过期。')
        elif counts.get('direct', 0) or counts.get('other_proxy', 0):
            result.update(state='routing_warning', healthy_verified=False,
                          detail='检测到直连或其它代理路径，请查看实时连接；绿色不代表这些连接安全。')
        elif current_egress and egress.get('status') == 'mismatch':
            result.update(state='routing_warning', healthy_verified=False,
                          detail='专用入口抽测出口与预期家宽不一致，请查看实时连接。')
        elif counts.get('unverified', 0):
            result.update(state='routing_unverified', healthy_verified=False,
                          detail='有连接的出口尚未核实，请查看实时连接。')
        elif not current_egress or egress.get('status') != 'verified':
            result.update(state='routing_unverified', healthy_verified=False,
                          detail='连接匹配到家宽代理链，但公网出口抽测尚未确认。')
        elif not counts.get('residential', 0):
            result.update(state='no_active_flows', healthy_verified=False,
                          detail='专用代理探测通过，当前没有可核实的 Claude 外网连接。')
        elif counts.get('private_peer', 0):
            result['detail'] = '已核实的公网连接走家宽，同时观测到私网目标。'
    if raw.get('automatic_relay') and result['state'] == 'healthy' and result['healthy_verified']:
        result['detail'] += ' 美国中转故障自动切换已开启，本次运行已切换 %d 次。' % raw.get('relay_switches', 0)
    return result

def set_paused(paused):
    atomic_json(STATE / 'control.json', {'schema': 1, 'paused': paused,
                                       'generation': str(uuid.uuid4())})

def runtime_manifest():
    return json.loads(PROFILE.read_bytes())


def configure():
    from enrollment import network_profile, verify_candidate, SetupError
    if service_pid() is not None:
        return {'ok': False, 'detail': '监测已在运行。若要重新登记，请点“停止监测”后再操作。'}
    try:
        profile = network_profile(sys.stdin.readline(100).strip(), Path.home() / 'Library/Application Support')
        verify_candidate(profile, PYTHON, RESOURCES)
        atomic_json(PROFILE, profile)
    except SetupError as error:
        return {'ok': False, 'detail': str(error)}
    except (OSError, TypeError, AttributeError, KeyError, ValueError, subprocess.SubprocessError):
        return {'ok': False, 'detail': '无法读取或核验本机配置。请检查安装说明和 Clash 当前状态。'}
    return {'ok': True, 'detail': '预检通过，已登记此 Mac 的配置。'}


def copy_runtime():
    manifest = runtime_manifest()
    RUNTIME.mkdir(mode=0o700, parents=True, exist_ok=True)
    RUNTIME.chmod(0o700)
    STATE.mkdir(mode=0o700, exist_ok=True)
    STATE.chmod(0o700)
    for name in ('daemon.py', 'watchdog_core.py', 'config_fingerprint.py', 'uplink.py', 'pinned_routes.py', 'flows.py', 'relay_failover.py'):
        source = RESOURCES / name
        if not source.is_file():
            raise RuntimeError('missing_backend')
        target = RUNTIME / name
        contents = source.read_bytes()
        fd, staged_name = tempfile.mkstemp(prefix='.guard-', dir=RUNTIME)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(contents)
            os.replace(staged_name, target)
        finally:
            Path(staged_name).unlink(missing_ok=True)
    target = RUNTIME / 'manifest.json'
    atomic_json(target, manifest)
    target.chmod(0o600)
    for name in ('guard.log', 'guard-error.log'):
        path = RUNTIME / name
        path.touch(mode=0o600, exist_ok=True)
        path.chmod(0o600)

def gui_owner():
    from watchdog_core import get_process
    process = get_process(os.getppid())
    if (process is None or process.uid != os.getuid() or not process.path.endswith(
            '/Claude 家宽保护.app/Contents/MacOS/ClaudeResidentialGuard')):
        raise RuntimeError('start_requires_menu_app')
    return process.pid

def write_launchagent(owner_pid):
    config = {'Label': LABEL,
              'ProgramArguments': [PYTHON, '-B', str(RUNTIME/'daemon.py'), '--config',
                                   str(RUNTIME/'manifest.json'), '--apply',
                                   '--state-dir', str(STATE), '--owner-pid', str(owner_pid)],
              'RunAtLoad': False, 'KeepAlive': {'SuccessfulExit': False}, 'ThrottleInterval': 10,
              'ProcessType': 'Background', 'Umask': 0o077,
              'StandardOutPath': str(RUNTIME/'guard.log'),
              'StandardErrorPath': str(RUNTIME/'guard-error.log')}
    PLIST.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    PLIST.write_bytes(plistlib.dumps(config))
    PLIST.chmod(0o600)

def remove_legacy_login_item():
    if not LEGACY_PLIST.exists():
        return
    config = plistlib.loads(LEGACY_PLIST.read_bytes())
    arguments = config.get('ProgramArguments', [])
    if config.get('Label') != LABEL or str(RUNTIME/'daemon.py') not in arguments:
        raise RuntimeError('unexpected_legacy_login_item')
    LEGACY_PLIST.unlink()

def start():
    if not configuration_applied():
        return {'ok': False, 'reason': 'missing_verified_baseline',
                'detail': DETAILS['not_configured']}
    owner = gui_owner()
    if service_pid() is not None:
        if read_json(STATE/'status.json').get('owner_pid') == owner:
            set_paused(False)
            clear_start_failure()
            return {'ok': True, 'detail': '已请求恢复，等待重新验证。'}
        run(['/bin/launchctl', 'bootout', SERVICE], timeout=5)
        if service_pid() is not None:
            return {'ok': False, 'detail': '旧应用的监测尚未停止，请稍后重试。'}
    # A launchd job without a current PID may still be waiting to restart.
    # Unregister it before replacing its executable files.
    run(['/bin/launchctl', 'bootout', SERVICE], timeout=5)
    if service_pid() is not None:
        return {'ok': False, 'detail': '旧监测进程尚未停止，未替换程序。'}
    copy_runtime()
    remove_legacy_login_item()
    set_paused(False)
    write_launchagent(owner)
    result = run(['/bin/launchctl', 'bootstrap', DOMAIN, str(PLIST)], timeout=8)
    if result.returncode:
        return record_start_failure('startup_failed')
    kicked = run(['/bin/launchctl', 'kickstart', SERVICE], timeout=5)
    if kicked.returncode and service_pid() is None:
        return record_start_failure('startup_failed')
    if not confirm_monitor_started(owner):
        return record_start_failure('startup_timeout')
    clear_start_failure()
    return {'ok': True, 'detail': '后台监测已启动，等待连接状态确认。'}


def egress_episode(raw, control):
    """Tie an exit-IP sample to one active network, monitor instance and control state."""
    age = age_seconds(raw.get('at'))
    generation = control.get('generation')
    if (age is None or age > 12 or not raw.get('started_at') or raw.get('monitor_mode') != 'apply'
            or raw.get('state') != 'healthy' or raw.get('healthy_verified') is not True
            or not generation or control.get('paused') is not False or raw.get('control_generation') != generation
            or type(raw.get('network_epoch')) is not int):
        return None
    return [raw['started_at'], raw['network_epoch'], generation]


def inspect_egress(active=True):
    if not is_installed():
        return {'status': 'unverified', 'detail': '专用入口尚未配置，当前只核对连接对应的代理链。'}
    cache = ROOT/'audit/egress.json'
    cached = read_json(cache)
    age = age_seconds(cached.get('checked_at'))
    if not active:
        return {**cached, 'status': 'idle', 'detail': 'Claude 未运行，未发送新的出口抽测。'}
    control = read_json(STATE/'control.json')
    if control.get('paused') is True:
        return {**cached, 'status': 'paused',
                'detail': '自动退出已暂停，未发送新的出口抽测；已有地址只表示此前结果。'}
    episode = egress_episode(read_json(STATE/'status.json'), control)
    pending = {'status': 'unverified', 'detail': '等待当前网络通过本地及家宽健康检查。'}
    if episode is None:
        return pending
    if age is not None and age < 60 and cached.get('episode') == episode:
        return cached
    result = {'status': 'unverified', 'episode': episode, 'checked_at': datetime.now(timezone.utc).isoformat(),
              'detail': '代理出口抽测尚未通过；不能代表所有连接。'}
    command = ['/usr/bin/curl', '-q', '-sS', '--proxy', 'http://127.0.0.1:17897',
               '--noproxy', '', '--connect-timeout', '5', '--max-time', '7',
               '--proto', '=https', 'https://www.cloudflare.com/cdn-cgi/trace']
    try:
        response = run(command, timeout=8)
        values = dict(line.split('=', 1) for line in response.stdout.splitlines() if '=' in line)
        address = str(ipaddress.ip_address(values.get('ip', '')))
        if response.returncode == 0:
            expected = read_json(PROFILE).get('expected_exit')
            match = bool(expected and address == expected)
            result.update(status='verified' if match else 'mismatch', ip=address,
                          country=values.get('loc', '未知'),
                          detail='专用代理出口抽测与预期家宽一致；不能代表所有连接。' if match
                          else '专用入口观测出口与原家宽地址不一致，需要检查。')
    except (ValueError, OSError, subprocess.SubprocessError):
        pass
    if episode != egress_episode(read_json(STATE/'status.json'), read_json(STATE/'control.json')):
        return pending
    atomic_json(cache, result)
    return result

def recent_cli_for_audit():
    """The read-only socket inspector can reuse the live monitor's signed image check."""
    raw = read_json(STATE/'status.json')
    rows = raw.get('verified_cli_processes')
    if not isinstance(rows, list) or not rows:
        return frozenset()
    if (not egress_episode(raw, read_json(STATE/'control.json'))
            or not raw.get('controller_pid') or raw['controller_pid'] != service_pid()):
        return frozenset()
    checked = set()
    for row in rows:
        if isinstance(row, list) and len(row) == 4:
            pid, sec, usec, cdhash = row
            if (all(type(n) is int for n in (pid, sec, usec)) and pid > 0 and sec > 0
                    and 0 <= usec < 1_000_000 and isinstance(cdhash, str)
                    and re.fullmatch(r'[0-9a-f]{40}', cdhash)):
                checked.add((pid, (sec, usec), bytes.fromhex(cdhash)))
    return frozenset(checked)


def inspect_flows():
    import flows
    if not configuration_applied():
        return {'ok': False, 'detail': DETAILS['not_configured']}
    flows.RESIDENTIAL = runtime_manifest()['house_node']
    result = flows.inspect_flows(recent_cli=recent_cli_for_audit())
    result['egress'] = inspect_egress(active=result.get('scope', {}).get('process_count', 0) > 0)
    result['ok'] = True
    atomic_json(ROOT/'audit/connections.json', result)
    return result

def stop_monitor():
    """Confirm the old process is gone, including an already-unregistered job."""
    from watchdog_core import get_process
    raw_pid = read_json(STATE/'status.json').get('controller_pid')
    registered_pid = service_pid()
    old = get_process(registered_pid or raw_pid) if (registered_pid or isinstance(raw_pid, int)) else None
    if STATE.is_dir():
        set_paused(True)
    try:
        run(['/bin/launchctl', 'bootout', SERVICE], timeout=8)
    except subprocess.TimeoutExpired:
        # bootout may finish while its client times out; verify rather than guess.
        pass
    deadline = time.monotonic() + 2
    while True:
        pid = service_pid()
        current = get_process(old.pid) if old is not None else None
        old_alive = current is not None and current.identity == old.identity
        if pid is None and not old_alive:
            PLIST.unlink(missing_ok=True)
            remove_legacy_login_item()
            return {'ok': True, 'detail': '自动退出监测已停止；固定代理配置仍然保留。'}
        if time.monotonic() >= deadline:
            return {'ok': False, 'detail': '后台监测尚未确认完全停止，请稍后重试退出。'}
        time.sleep(.1)

def execute(command):
    if command == 'configure':
        return configure()
    if command == 'status':
        return status()
    if command == 'start':
        return start()
    if command == 'flows':
        return inspect_flows()
    if command in ('pause', 'resume'):
        if not is_installed():
            return {'ok': False, 'detail': '请先启用保护。'}
        if command == 'resume' and service_pid() is None:
            return start()
        set_paused(command == 'pause')
        return {'ok': True, 'detail': '请求已发出，等待菜单栏状态确认。'}
    if command == 'check':
        if not is_installed():
            return {'ok': False, 'detail': '尚未配置，请先启用保护。'}
        result = run([PYTHON, '-B', str(RUNTIME/'daemon.py'), '--config',
                      str(RUNTIME/'manifest.json'), '--check'], timeout=40)
        return {'ok': result.returncode == 0,
                'detail': '专用代理检查通过。' if result.returncode == 0 else '检查未通过；请查看状态和日志。'}
    if command == 'stop':
        return stop_monitor()
    if command == 'open_logs':
        folder = RUNTIME if RUNTIME.is_dir() else ROOT
        result = run(['/usr/bin/open', str(folder)])
        return {'ok': result.returncode == 0, 'detail': '已打开本地状态与日志目录。'}
    raise ValueError('unsupported_command')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['configure', 'status', 'start', 'pause', 'resume', 'check', 'stop', 'open_logs', 'flows'])
    args = parser.parse_args()
    try:
        if args.command in ('status', 'check', 'open_logs', 'flows'):
            result = execute(args.command)
        else:
            ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
            with open(ROOT/'controller.lock', 'a') as lock:
                os.chmod(lock.name, 0o600)
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                result = execute(args.command)
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result.get('ok') else 1
    except BlockingIOError:
        print(json.dumps({'ok': False, 'detail': '另一项控制操作正在进行，请稍后重试。'}, ensure_ascii=False))
    except Exception as error:
        if args.command in ('start', 'resume'):
            try:
                record_start_failure('startup_failed')
            except OSError:
                pass
        try:
            atomic_json(ROOT/'last-controller-error.json', {
                'at': datetime.now(timezone.utc).isoformat(),
                'command': args.command, 'error_type': type(error).__name__})
        except OSError:
            pass
        print(json.dumps({'ok': False, 'detail': '操作未完成；没有确认到保护正常，请查看本地日志或重新检查。'}, ensure_ascii=False))
    return 1

if __name__ == '__main__':
    sys.exit(main())
