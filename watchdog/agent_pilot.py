#!/usr/bin/env python3
"""One local, stateless service with independently verified recovery.

The timer is the only production entry point. Observations, proposed actions
and external alert data cannot select a unit or authorize a restart here.
"""

import fcntl
import http.client
import json
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from agent_auth import (NONCE_HEADER, RESPONSE_SIGNATURE_HEADER, build_headers,
                        validate_status, verify_response)


UNIT = "bot-agent.service"
SYSTEMCTL = "/usr/bin/systemctl"
ADDRESS = "127.0.0.1"
PORT = 5000
PATH = "/status"
STATE_DIR = Path("/var/lib/watchdog-pilot")
MAINTENANCE = (Path("/run/watchdog-pilot/bot-agent.maintenance"),
               Path("/etc/watchdog-pilot/bot-agent.maintenance"), Path("/run/nologin"))
FAILURE_GRACE = 60
VERIFY_GRACE = 120
HEALTH_SEPARATION = 15
COOLDOWN = 1800
MAX_BODY = 16_384
OBSERVATION_PROPERTIES = (
    "ActiveState", "SubState", "LoadState", "UnitFileState", "Result", "Job", "MainPID",
    "InvocationID", "StateChangeTimestampMonotonic", "FragmentPath", "WorkingDirectory",
    "User", "Group", "ExecStart", "NeedDaemonReload", "NoNewPrivileges", "Requires",
)
RECOVERABLE = {"exit-code", "signal", "timeout"}
RESTART_STATES = {"activating", "reloading", "deactivating", "refreshing"}
STATUS_VALUES = {"healthy", "observing", "verifying", "recovered", "owner"}


@dataclass(frozen=True)
class Observation:
    stage: str
    reason: str
    identity: str = ""


def _systemctl(*args):
    try:
        result = subprocess.run([SYSTEMCTL, "--no-pager", *args], capture_output=True,
                                encoding="utf-8", errors="replace", timeout=8, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def _properties(unit, names):
    options = [f"--property={name}" for name in names]
    raw = _systemctl("show", *options, "--", unit)
    if raw is None:
        return None
    return {key: value for key, _, value in (line.partition("=") for line in raw.splitlines())}


def _root_owned(path, *, directory=False, private=False):
    try:
        info = path.lstat()
    except OSError:
        return False
    is_expected = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    forbidden = 0o077 if private else 0o022
    return is_expected and info.st_uid == 0 and not info.st_mode & forbidden


def _agent_directory(raw):
    path = Path(raw) if isinstance(raw, str) else None
    if path == Path("/opt/botagent"):
        return path if _root_owned(path, directory=True) else None
    if (path is not None and path.parent == Path("/opt/botagent/releases")
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", path.name)
            and all(_root_owned(entry, directory=True)
                    for entry in (path, path.parent, path.parent.parent))):
        return path
    return None


def _expected_service(properties):
    folder = _agent_directory(properties.get("WorkingDirectory"))
    if folder is None:
        return False
    launcher = folder / "venv/bin/gunicorn"
    invocation = properties.get("ExecStart", "")
    argv = f"{launcher} --workers 1 --bind {ADDRESS}:{PORT} agent:app"
    return (
        properties.get("LoadState") == "loaded"
        and properties.get("FragmentPath") == f"/etc/systemd/system/{UNIT}"
        and properties.get("User") == properties.get("Group") == "botagent"
        and properties.get("NoNewPrivileges") == "yes"
        and properties.get("NeedDaemonReload") == "no"
        and _root_owned(Path(properties["FragmentPath"]))
        and _root_owned(folder / "agent.py")
        and _root_owned(launcher.parent.parent, directory=True)
        and _root_owned(launcher.parent, directory=True)
        and _root_owned(launcher)
        and os.access(launcher, os.X_OK)
        and invocation.count("argv[]=") == 1
        and f"argv[]={argv} ;" in invocation
    )


def _maintenance():
    return any(os.path.lexists(path) for path in MAINTENANCE)


def _credentials(properties):
    """Read the effective local agent key without writing or transmitting it."""
    environment = _properties(UNIT, ("Environment", "EnvironmentFiles"))
    if environment is None:
        return None
    try:
        if environment.get("EnvironmentFiles"):
            entries = shlex.split(environment["EnvironmentFiles"])
            if len(entries) != 2 or entries[1] != "(ignore_errors=no)":
                return None
            env_path = Path(entries[0])
            folder = _agent_directory(properties.get("WorkingDirectory"))
            if folder is None or env_path != folder / "agent.env" or not _root_owned(env_path, private=True):
                return None
            with env_path.open(encoding="utf-8") as stream:
                assignments = stream.read(4097)
            if len(assignments) > 4096:
                return None
            values = [line.removeprefix("SECRET_KEY=") for line in assignments.splitlines()
                      if line.startswith("SECRET_KEY=")]
        else:
            values = [value.removeprefix("SECRET_KEY=")
                      for value in shlex.split(environment.get("Environment", ""))
                      if value.startswith("SECRET_KEY=")]
    except (UnicodeError, OSError, ValueError):
        return None
    if len(values) != 1 or not re.fullmatch(r"[A-Za-z0-9_.:-]{16,256}", values[0]):
        return None
    return values[0]


def _listeners():
    """Find listening sockets on the fixed port, including wildcard binds."""
    sockets = set()
    for filename in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(filename, encoding="ascii") as stream:
                next(stream, None)
                for line in stream:
                    cols = line.split()
                    if len(cols) < 10 or cols[3] != "0A":
                        continue
                    _, _, port = cols[1].rpartition(":")
                    if port == f"{PORT:04X}":
                        sockets.add(cols[9])
        except FileNotFoundError:
            if filename == "/proc/net/tcp6":
                continue
            raise
    return sockets


def _owns_listener(pid, listeners):
    if pid < 1 or len(listeners) != 1:
        return False
    for descriptor in Path(f"/proc/{pid}/fd").iterdir():
        try:
            name = os.readlink(descriptor)
        except FileNotFoundError:
            continue
        if name.startswith("socket:[") and name.endswith("]") and name[8:-1] in listeners:
            return True
    return False


def _probe(secret, *, require_signature):
    headers = build_headers(secret, "GET", PATH)
    connection = http.client.HTTPConnection(ADDRESS, PORT, timeout=8)
    try:
        connection.request("GET", PATH, headers=headers)
        response = connection.getresponse()
        body = response.read(MAX_BODY + 1)
        if response.status != 200 or len(body) > MAX_BODY:
            return False
        signature = response.getheader(RESPONSE_SIGNATURE_HEADER)
        if signature is not None:
            verify_response(secret, headers[NONCE_HEADER], body, signature)
        elif require_signature:
            return False
        # The installed legacy agent authenticates requests but does not sign
        # responses. Its reply is accepted only for the verified fixed listener.
        validate_status(json.loads(body))
        return True
    except (OSError, ValueError, TypeError, OverflowError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def _dependencies(properties):
    dependencies = {"network.target", "systemd-journald.service"}
    dependencies.update(properties.get("Requires", "").split())
    if not all(re.fullmatch(r"[A-Za-z0-9_.@\\-]{1,128}", name) for name in dependencies):
        return False
    result = _systemctl("is-active", "--", *sorted(dependencies))
    return result is not None and result.split() == ["active"] * len(dependencies)


def observe():
    if _maintenance():
        return Observation("maintenance", "maintenance")
    try:
        properties = _properties(UNIT, OBSERVATION_PROPERTIES)
        if not properties or not _expected_service(properties):
            return Observation("blocked", "service_contract")
        if properties.get("UnitFileState") != "enabled":
            return Observation("blocked", "unit_not_enabled")
        state = properties.get("ActiveState", "")
        job = properties.get("Job", "")
        if state in RESTART_STATES or job not in ("", "0"):
            return Observation("supervisor", "supervisor_wait")
        pid = int(properties.get("MainPID", "0"))
        listeners = _listeners()
        if state == "active" and properties.get("SubState") == "running":
            if not _owns_listener(pid, listeners):
                return Observation("blocked", "listener_mismatch")
            key = _credentials(properties)
            if key is None:
                return Observation("blocked", "probe_configuration")
            if not _probe(key, require_signature=properties["WorkingDirectory"] != "/opt/botagent"):
                return Observation("blocked", "function_check_failed")
            current = _properties(UNIT, ("ActiveState", "MainPID", "InvocationID")) or {}
            if (current.get("ActiveState") != "active" or current.get("MainPID") != str(pid)
                    or current.get("InvocationID") != properties.get("InvocationID")
                    or _listeners() != listeners or not _owns_listener(pid, listeners)):
                return Observation("supervisor", "supervisor_wait")
            return Observation("healthy", "function_ok")
        if state != "failed" or properties.get("SubState") != "failed" or pid != 0:
            return Observation("blocked", "not_failed")
        if properties.get("Result") == "start-limit-hit":
            return Observation("blocked", "start_limit")
        if properties.get("Result") not in RECOVERABLE:
            return Observation("blocked", "failure_not_allowed")
        if listeners:
            return Observation("blocked", "port_in_use")
        if _credentials(properties) is None:
            return Observation("blocked", "probe_configuration")
        if not _dependencies(properties):
            return Observation("blocked", "dependencies_unavailable")
        invocation = properties.get("InvocationID", "")
        changed = properties.get("StateChangeTimestampMonotonic", "")
        if not re.fullmatch(r"[a-f0-9]{32}", invocation) or not changed.isdecimal() or int(changed) == 0:
            return Observation("blocked", "failure_identity_unavailable")
        return Observation("failed", "confirmed_failed", f"{invocation}:{changed}")
    except (OSError, ValueError):
        return Observation("blocked", "inspection_failed")


def decision(previous, observation, now):
    """Return the next durable state and whether one restart is permitted."""
    state = dict(previous, unit=UNIT, updated_at=now,
                 reason=observation.reason, status="observing")
    for field in ("failure_since", "attempted_at", "last_attempt_at", "verified_at", "healthy_since",
                  "eligible_since", "failure_identity"):
        state.setdefault(field, None)

    if observation.stage == "healthy":
        if previous.get("status") in (None, "healthy", "recovered"):
            return dict(state, status=previous.get("status") or "healthy"), False
        since = state["healthy_since"]
        if since is not None and now - since >= HEALTH_SEPARATION:
            return dict(state, status="recovered", verified_at=now), False
        return dict(state, status="verifying", reason="second_function_check",
                    healthy_since=since if since is not None and since <= now else now), False

    if previous.get("status") in (None, "healthy", "recovered") or state["failure_since"] is None:
        state.update(failure_since=now, attempted_at=None, verified_at=None,
                     eligible_since=None, failure_identity=None)
    state["healthy_since"] = None

    if observation.stage == "maintenance":
        return dict(state, eligible_since=None, failure_identity=None), False
    if previous.get("status") == "owner":
        return dict(state, status="owner", reason=previous["reason"]), False
    if state["attempted_at"] is not None:
        if now - state["attempted_at"] < VERIFY_GRACE and previous.get("reason") != "command_rejected":
            return dict(state, status="verifying", reason="after_restart"), False
        reason = "command_rejected" if previous.get("reason") == "command_rejected" else "restart_not_verified"
        return dict(state, status="owner", reason=reason), False

    if observation.stage == "supervisor":
        state.update(eligible_since=None, failure_identity=None)
        if now - state["failure_since"] >= VERIFY_GRACE:
            state.update(status="owner", reason="supervisor_not_recovered")
        return state, False
    if observation.stage != "failed":
        return dict(state, status="owner", eligible_since=None, failure_identity=None), False

    since = state["eligible_since"]
    if since is None or since > now or state["failure_identity"] != observation.identity:
        return dict(state, eligible_since=now, failure_identity=observation.identity,
                    reason="confirmation_wait"), False
    if now - since < FAILURE_GRACE:
        return dict(state, reason="confirmation_wait"), False
    if state["last_attempt_at"] is not None and now - state["last_attempt_at"] < COOLDOWN:
        return dict(state, status="owner", reason="cooldown"), False
    return dict(state, status="verifying", reason="restart_requested",
                attempted_at=now, last_attempt_at=now), True


def _load(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 8192:
            raise ValueError("invalid state file")
        state = json.load(stream)
    if not isinstance(state, dict) or state.get("unit") != UNIT or state.get("status") not in STATUS_VALUES:
        raise ValueError("invalid state record")
    for key in ("failure_since", "attempted_at", "last_attempt_at", "verified_at", "healthy_since", "eligible_since"):
        value = state.get(key)
        if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value < 0):
            raise ValueError("invalid timestamp")
    return state


def _write(path, state):
    fd, name = tempfile.mkstemp(prefix=".pilot-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o640)
            json.dump(state, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def run(directory=STATE_DIR, *, inspect=observe, clock=time.time, command=_systemctl):
    if not _root_owned(directory, directory=True):
        raise ValueError("invalid state directory")
    lock_fd = os.open(directory / "bot-agent.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        path = directory / "bot-agent.json"
        previous = _load(path)
        first = inspect()
        state, restart = decision(previous, first, clock())
        if restart:
            # Disk state only records observations. Recheck the fixed unit and
            # its dependencies while holding the same lock before claiming.
            current = inspect()
            state, restart = decision(previous, current, clock())
        _write(path, state)
        if restart and command("--no-block", "--job-mode=fail", "restart", "--", UNIT) is None:
            state.update(status="owner", reason="command_rejected")
            _write(path, state)
        return state


def main(argv):
    if os.geteuid() != 0 or argv not in ([], ["--check"]):
        return 2
    try:
        if argv:
            observation = observe()
            print(json.dumps({"unit": UNIT, "stage": observation.stage, "reason": observation.reason}))
            return 0 if observation.stage == "healthy" else 1
        state = run()
        if state and (state["reason"] in ("restart_requested", "command_rejected")
                      or state["verified_at"] == state["updated_at"]):
            print(json.dumps({"unit": UNIT, "status": state["status"], "reason": state["reason"]}))
        return 0
    except (OSError, ValueError, TypeError, KeyError):
        # Errors may mention systemd unit configuration. Keep them out of logs.
        print("watchdog-pilot: state unavailable, restart skipped", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
