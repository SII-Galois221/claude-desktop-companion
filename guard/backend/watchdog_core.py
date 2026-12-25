#!/usr/bin/env python3
"""Review prototype only. No installation, daemon, or signal calls on import.

This is NOT a network kill switch. Caller must validate its pinned listener and
schedule separate 1 s fast checks / 5 s asynchronous HTTPS checks. No startup
grace period permits unverified traffic. Reconnection never starts Claude.
"""
from __future__ import annotations
import ctypes
from dataclasses import dataclass, field, replace
import os
from pathlib import Path
import re
import signal
import subprocess
import time

ROOT = '/Applications/Claude.app/Contents/MacOS/Claude'
BUNDLE = '/Applications/Claude.app/Contents/'
CODE_BASE = str(Path.home() / 'Library/Application Support/Claude/claude-code')
CODE_PATTERN = re.compile(re.escape(CODE_BASE) + r'/[^/]+/[^/]+/claude\.app/Contents/MacOS/claude\Z')
CLI_ENTRY_POINTS = (Path('/opt/homebrew/bin/claude'), Path('/usr/local/bin/claude'),
                    Path.home() / '.local/bin/claude')
CLI_VERSIONS = Path.home() / '.local/share/claude/versions'
ORCA_CLI_VERSIONS = Path.home() / 'Library/Application Support/orca/agent-runtimes/claude'
CLI_VERSION_NAME = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?')
CLI_TEAM = b'Q6L2SF6YDW'
CLI_REQUIREMENT = ('anchor apple generic and identifier "com.anthropic.claude-code" '
                   'and certificate leaf[subject.OU] = "Q6L2SF6YDW"')
PROBE_CONNECT_TIMEOUT = 5.0
PROBE_TIMEOUT = 6.0


@dataclass(frozen=True)
class Process:
    pid: int
    ppid: int
    uid: int
    started: tuple[int, int]
    path: str
    cli_cdhash: bytes | None = field(default=None, repr=False, compare=False)

    @property
    def identity(self):
        return (self.pid, self.started, self.path)


class BSDInfo(ctypes.Structure):
    # Matches the installed macOS SDK sys/proc_info.h struct proc_bsdinfo.
    _fields_ = [(n, ctypes.c_uint32) for n in (
        'flags', 'status', 'xstatus', 'pid', 'ppid', 'uid', 'gid', 'ruid',
        'rgid', 'svuid', 'svgid', 'reserved')]
    _fields_ += [('comm', ctypes.c_char * 16), ('name', ctypes.c_char * 32)]
    _fields_ += [(n, ctypes.c_uint32) for n in (
        'nfiles', 'pgid', 'jobc', 'tdev', 'tpgid')]
    _fields_ += [('nice', ctypes.c_int32), ('start_sec', ctypes.c_uint64),
                ('start_usec', ctypes.c_uint64)]


def get_process(pid: int) -> Process | None:
    """Read exact executable plus creation identity; never read argv/environment."""
    lib = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
    lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                ctypes.c_void_p, ctypes.c_int]
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    info = BSDInfo()
    if lib.proc_pidinfo(pid, 3, 0, ctypes.byref(info), ctypes.sizeof(info)) != ctypes.sizeof(info):
        return None
    buf = ctypes.create_string_buffer(4096)
    if lib.proc_pidpath(pid, buf, len(buf)) <= 0:
        return None
    return Process(pid, info.ppid, info.uid,
                   (info.start_sec, info.start_usec), os.fsdecode(buf.value))


def snapshot() -> list[Process]:
    out = subprocess.run(['/bin/ps', '-axo', 'pid='], check=True,
                         capture_output=True, text=True, timeout=2).stdout
    result = []
    for value in out.split():
        process = get_process(int(value))
        if process is not None and process.uid == os.getuid():
            result.append(process)
    return result


def cli_signing_hash(pid):
    """Read the live image's Darwin code-signing status, team and CDHash."""
    # XNU codesign.h: CS_OPS_STATUS, CS_OPS_CDHASH and CS_OPS_TEAMID.
    csops = ctypes.CDLL(None).csops
    flags = ctypes.c_uint32()
    if csops(pid, 0, ctypes.byref(flags), ctypes.sizeof(flags)) != 0:
        return None
    if not flags.value & 1 or flags.value & 2:  # Require CS_VALID and reject CS_ADHOC.
        return None
    team = ctypes.create_string_buffer(128)
    if csops(pid, 14, team, len(team)) != 0:
        return None
    # The kernel returns a generic blob header followed by the team string.
    size = int.from_bytes(team.raw[4:8], 'big')
    if size > len(team) or team.raw[8:size] != CLI_TEAM + b'\0':
        return None
    digest = ctypes.create_string_buffer(20)
    return digest.raw if csops(pid, 5, digest, len(digest)) == 0 else None


def cli_signature_valid(pid):
    """Validate the running PID, including Apple's trust anchor and the product ID."""
    try:
        result = subprocess.run(['/usr/bin/codesign', '--verify', '-R=' + CLI_REQUIREMENT, str(pid)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def cli_entry_paths():
    paths = set()
    for entry in CLI_ENTRY_POINTS:
        try:
            paths.add(str(entry.resolve(strict=True)))
        except (OSError, RuntimeError):
            continue
    return paths


class Targets:
    """Track Desktop-owned official executables and optionally native local CLI sessions.

    Generic node/bash/ssh/MCP processes are deliberately excluded: killing them
    is not safe based on a name match. This makes 'all descendant traffic'
    outside the promise. PID+birth+path avoids most PID-reuse mistakes, but
    check-then-signal has an unavoidable tiny race without an OS process handle.
    """
    def __init__(self, uid: int | None = None, *, include_cli=False):
        self.uid = os.getuid() if uid is None else uid
        self.include_cli = include_cli
        self.known = set()
        self.cli_identities = set()
        self._trusted_cli_hashes = set()

    def _standalone_cli(self, processes, recent_cli):
        entries = cli_entry_paths()
        sessions = {(pid, started) for pid, started, _ in self.cli_identities}
        sessions.update((pid, started) for pid, started, _ in recent_cli)
        selected = []
        for process in processes:
            path = Path(process.path)
            # Native updates repoint ~/.local/bin/claude. Detached sessions may
            # still run a previous official release, even across monitor restarts.
            native_version = path.parent == CLI_VERSIONS and CLI_VERSION_NAME.fullmatch(path.name)
            # Orca keeps one signed executable per version. Do not target its host,
            # provider or other runtimes, even when a task survives a host restart.
            orca_version = (path.name == 'claude' and path.parent.parent == ORCA_CLI_VERSIONS
                            and CLI_VERSION_NAME.fullmatch(path.parent.name))
            if (process.path not in entries and not native_version and not orca_version
                    and (process.pid, process.started) not in sessions):
                continue
            cdhash = cli_signing_hash(process.pid)
            if cdhash is None:
                continue
            # A one-shot read-only socket audit can reuse the daemon's fresh
            # attestation only for that exact live process and kernel hash.
            # The signal-sending daemon supplies no external attestations.
            attested = (process.pid, process.started, cdhash) in recent_cli
            if cdhash not in self._trusted_cli_hashes and not attested:
                if not cli_signature_valid(process.pid) or cli_signing_hash(process.pid) != cdhash:
                    continue
                self._trusted_cli_hashes.add(cdhash)
            selected.append(replace(process, cli_cdhash=cdhash))
        self.cli_identities = {p.identity for p in selected}
        self._trusted_cli_hashes.intersection_update(p.cli_cdhash for p in selected)
        return selected

    def update(self, processes: list[Process], *, recent_cli=()) -> list[Process]:
        allowed = [p for p in processes if p.uid == self.uid]
        descendants = {p.pid for p in allowed if p.path == ROOT}
        while True:
            more = {p.pid for p in allowed if p.ppid in descendants}
            if more <= descendants:
                break
            descendants |= more
        def official(p):
            return p.path.startswith(BUNDLE) or bool(CODE_PATTERN.fullmatch(p.path))
        selected = [p for p in allowed if official(p) and
                    (p.pid in descendants or p.identity in self.known)]
        self.known = {p.identity for p in selected}
        if self.include_cli:
            remaining = (p for p in allowed if p.identity not in self.known)
            selected.extend(self._standalone_cli(remaining, recent_cli))
        return sorted(selected, key=lambda p: (p.path == ROOT, p.pid))


def request_signal(targets: list[Process], *, sig=signal.SIGTERM, apply=False,
                    read_process=get_process, send=os.kill,
                    allowed=lambda: True) -> tuple[int, int]:
    """Identity-checked signal primitive; wrap in OneShotSignaller for polling.

    Electron POSIX's first SIGTERM normally posts Browser::Quit; it immediately
    restores SIG_DFL, so a second SIGTERM can exit abruptly. Completion of the
    quit lifecycle and history flush still cannot be guaranteed. Dry-run default.
    SIGKILL is reserved for explicitly configured escalation after a grace period.
    Never uses killpg, pkill, or an automatic relaunch.
    """
    if sig not in (signal.SIGTERM, signal.SIGKILL):
        raise ValueError('unsupported shutdown signal')
    attempted = 0
    failed = 0
    for old in targets:
        if not allowed():
            break
        current = read_process(old.pid)
        if current is None or current.identity != old.identity:
            continue
        if current.uid != old.uid:
            continue
        if old.cli_cdhash is not None and cli_signing_hash(old.pid) != old.cli_cdhash:
            continue
        attempted += 1
        if apply:
            try:
                if not allowed():
                    break
                send(old.pid, sig)
            except ProcessLookupError:
                pass
            except OSError:
                failed += 1
    return attempted, failed


def request_sigterm(targets: list[Process], **kwargs) -> tuple[int, int]:
    return request_signal(targets, sig=signal.SIGTERM, **kwargs)


class OneShotSignaller:
    """One signal kind per process identity; escalation uses a separate instance."""
    def __init__(self, sig=signal.SIGTERM):
        if sig not in (signal.SIGTERM, signal.SIGKILL):
            raise ValueError('unsupported shutdown signal')
        self.sig = sig
        self.sent = set()

    def request(self, targets, *, apply=False, read_process=get_process, send=os.kill,
                allowed=lambda: True):
        if not allowed():
            return 0, 0
        new = [p for p in targets if p.identity not in self.sent]
        identities = {p.pid: p.identity for p in new}
        def record_then_send(pid, sig):
            if not allowed():
                return
            self.sent.add(identities[pid])
            if apply:
                send(pid, sig)
        # In dry-run the callback records a simulated request without os.kill.
        return request_signal(new, sig=self.sig, apply=True, read_process=read_process,
                               send=record_then_send, allowed=allowed)


@dataclass
class GuardState:
    failures: int = 0
    last_success: float | None = None
    fault: str | None = None

    def fast_result(self, healthy: bool):
        # Configuration/control/listener failure is immediate and fail-closed.
        if not healthy:
            self.fault = 'local_guard_failed'

    def probe_result(self, healthy: bool, now: float):
        if healthy:
            self.failures = 0
            self.last_success = now
        else:
            self.failures += 1
            if self.failures >= 2:
                self.fault = 'egress_probe_failed'
        # A healthy probe never clears a fault latch or opens/restarts Claude.

    def stale_check(self, now: float, max_age: float = 16.0):
        if self.last_success is not None and now - self.last_success > max_age:
            self.fault = 'health_stale'

    @property
    def verified(self):
        return self.fault is None and self.last_success is not None


def probe_pinned_listener(proxy='http://127.0.0.1:17897',
                          url='https://www.gstatic.com/generate_204',
                          cancel_event=None, timeout=PROBE_TIMEOUT, report=None) -> bool:
    """Probe on the worker thread with bounded connect and total deadlines.

    No redirects; no curlrc; explicit proxy; empty no-proxy override; certificate
    verification remains enabled. Any HTTP status proves HTTPS transport worked.
    This cannot establish the residential identity without a separate IP check.
    """
    if proxy != 'http://127.0.0.1:17897':
        raise ValueError('unexpected proxy endpoint')
    if url not in ('https://www.gstatic.com/generate_204',
                   'https://www.apple.com/library/test/success.html'):
        raise ValueError('unexpected probe endpoint')
    env = {k: v for k, v in os.environ.items() if k.lower() not in (
        'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
        'curl_ca_bundle', 'ssl_cert_file', 'ssl_cert_dir')}
    if cancel_event is not None and cancel_event.is_set():
        return False
    timeout = max(.01, min(PROBE_TIMEOUT, float(timeout)))
    started = time.monotonic()
    # Let curl publish its phase timings on --max-time before reaping a hung child.
    deadline = started + timeout + .25
    proc = None
    def finish(ok, reason, http_status=None, stage=None):
        if report is not None and not (cancel_event is not None and cancel_event.is_set()):
            report({'ok': ok, 'reason': reason, 'http_status': http_status,
                    'curl_exit': proc.returncode if proc is not None else None,
                    'stage': stage, 'elapsed_ms': round((time.monotonic()-started)*1000)})
        return ok
    try:
        proc = subprocess.Popen([
            '/usr/bin/curl', '--disable', '--silent', '--output', '/dev/null',
            '--write-out', '%{http_code} %{http_connect} %{time_connect} %{time_appconnect}',
            '--head', '--proto', '=https', '--proxy', proxy, '--noproxy', '',
            '--connect-timeout', str(min(PROBE_CONNECT_TIMEOUT, timeout)),
            '--max-time', str(timeout), '--url', url],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=env)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or (cancel_event is not None and cancel_event.is_set()):
                return finish(False, 'deadline_or_cancelled')
            try:
                output, _ = proc.communicate(timeout=min(.1, remaining))
                fields = output.split()
                if len(fields) != 4 or not re.fullmatch(r'\d{3}', fields[0]):
                    return finish(False, 'invalid_probe_result')
                code = int(fields[0])
                stage = 'https_response'
                if code == 0:
                    if fields[1] == '200':
                        stage = 'tls_handshake' if float(fields[3]) == 0 else 'response_headers'
                    elif proc.returncode == 7:
                        stage = 'local_listener_connect'
                    elif fields[1] != '000' or float(fields[2]) > 0:
                        stage = 'proxy_connect'
                    else:
                        stage = 'connect_stage_unconfirmed'
                ok = (proc.returncode == 0 and 100 <= code <= 599
                      and not (cancel_event is not None and cancel_event.is_set()))
                return finish(ok, 'https_response' if ok else 'curl_failed', code, stage)
            except subprocess.TimeoutExpired:
                continue
    except (OSError, ValueError):
        return finish(False, 'probe_process_error')
    finally:
        if proc is not None and proc.poll() is None:
            # Only the curl process created above, never a user/app process.
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=.25)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=.25)


if __name__ == '__main__':
    # Read-only inventory. Reveals counts only, not tokens, addresses or argv.
    targets = Targets().update(snapshot())
    print({'desktop_official_process_count': len(targets), 'signals_sent': 0})
