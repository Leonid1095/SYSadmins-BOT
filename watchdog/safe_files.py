"""Bounded regular-file reads and atomic writes at the bot/worker boundary."""
import json
import os
import stat
import tempfile


def read_text(path, limit, truncate=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("Expected a regular file")
        text = stream.read(limit + 1)
        if len(text) > limit:
            if truncate:
                return text[:limit] + "\n… (файл обрезан)"
            raise ValueError("File exceeds size limit")
        return text


def read_json(path, limit=16384):
    return json.loads(read_text(path, limit))


def atomic_json(path, data, mode=0o640):
    # mkstemp is exclusive; replace replaces a symlink itself, never its target.
    fd, tmp = tempfile.mkstemp(prefix=".write-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), mode)
            json.dump(data, stream, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
