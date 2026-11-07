#!/usr/bin/env python3
"""Root installation step: close bot write access to trusted incident trees."""
import grp
import os
from pathlib import Path
import pwd
import stat


def migrate(state_dir, worker="plg"):
    uid = pwd.getpwnam(worker).pw_uid
    gid = grp.getgrnam("watchdog").gr_gid
    root = Path(state_dir) / "incidents"
    # Inspect first: never chown/chmod through a symlink, even during migration.
    paths = [root] + list(root.rglob("*"))
    for path in paths:
        info = path.lstat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise RuntimeError("Incident tree contains a link or special file; inspect locally")
        if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            raise RuntimeError("Incident file has hard links; inspect locally")
    for path in paths:
        info = path.lstat()
        mode = 0o2750 if stat.S_ISDIR(info.st_mode) else 0o640
        if path.name == "choices.jsonl" and stat.S_ISREG(info.st_mode):
            mode = 0o660
        os.chown(path, uid, gid, follow_symlinks=False)
        os.chmod(path, mode, follow_symlinks=False)
    for path in root.iterdir():
        if path.is_dir():
            target = path / "choices.jsonl"
            if not target.exists():
                fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o660)
                os.fchown(fd, uid, gid)
                os.fchmod(fd, 0o660)
                os.close(fd)
    ask = Path(state_dir) / "ask"
    if ask.is_symlink() or not ask.is_dir():
        raise RuntimeError("Invalid ask directory")
    os.chown(ask, uid, gid, follow_symlinks=False)
    os.chmod(ask, 0o3770)
    return len(paths)


if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit("Run as root after stopping bot and workers")
    print("Protected incident entries:", migrate(
        os.environ.get("WATCHDOG_STATE_DIR", "/var/lib/watchdog"),
        os.environ.get("WATCHDOG_USER", "plg")))
