"""B21: single-instance guard for one data directory.

The Store's plaintext work copy is a FIXED per-directory name (`.live.db`,
see lethean/storage.py). Two server processes sharing one data dir would
each unseal to the same path, stomp each other's work copy on os.replace,
seal back over the same sealed file (last writer wins) and delete each
other's work copy on lock/shutdown — mutual, silent data loss. Not
hypothetical: the phase-2 test harness hit exactly this during the P2 work
(a loud SQLITE_READONLY_DBMOVED after P2's shared connection; a silent
cross-wired database before it).

Holding an exclusive flock on `<data_dir>/.instance.lock` for the process
lifetime makes a second instance refuse to start BEFORE it can touch any
data file. The OS releases the lock when the holder dies (even SIGKILL /
power loss), so there is no stale-lock cleanup and no PID tracking — the
lock FILE persists but is inert, exactly like `.scheduler.lock`
(lethean/server.py), whose pattern this mirrors (including the Windows
msvcrt fallback).

Single-user by design: multiple PROFILES are rows in the one store served
by one instance and are unaffected — only a second PROCESS on the same
data dir is refused. A genuinely separate second instance gets its own
data dir via LTHEAN_DATA_DIR.
"""
import os
import sys
from pathlib import Path

LOCK_NAME = ".instance.lock"

# Held at module level for the PROCESS LIFETIME — closing the fd releases the
# lock, so the reference must never be garbage-collected. Same pattern as
# server._sched_lock_fd, and deliberately NOT caller-managed: the first run of
# regression_b21 proved the footgun is real — its holder child discarded the
# return value, CPython closed the fd instantly, the lock released itself, and
# a second process "acquired" an exclusive lock while the first was still
# alive and sleeping. The global hold makes that impossible; B21.5 doubles as
# the regression for it (the test helper still discards the return value).
_holder_fd = None


def _resolve_data_dir() -> Path:
    """Mirror of lethean.server._resolve_data_dir. Deliberately duplicated:
    the guard must run BEFORE lethean.server is importable (importing it
    constructs the module-level Store, which immediately unseals the DB and
    replaces the shared .live.db work copy). regression_b21.py guards that
    the two resolutions stay in sync."""
    env = os.environ.get("LTHEAN_DATA_DIR")
    d = Path(env) if env else Path("lethean-data")
    d.mkdir(parents=True, exist_ok=True)
    return d


def acquire_instance_lock():
    """Claim this process as THE instance for the resolved data dir.

    The lock is held at module level (_holder_fd) for the whole process
    lifetime and also returned for convenience — callers may NOT release it
    by dropping the reference. On refusal (another live process holds the
    lock) prints a clear message to stderr and raises SystemExit(1) WITHOUT
    touching any data file.
    """
    global _holder_fd
    lock_path = _resolve_data_dir() / LOCK_NAME
    fd = open(lock_path, "a+")
    try:
        try:
            import fcntl  # POSIX
            fcntl.flock(fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError:  # Windows — mirrors the .scheduler.lock fallback
            import msvcrt
            fd.seek(0)
            msvcrt.locking(fd.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        sys.stderr.write(
            "\n  Lethean is already running against this data dir:\n"
            f"    {lock_path}\n\n"
            "  Two instances sharing one data dir would corrupt each other's\n"
            "  database: the plaintext work copy (.live.db) has one fixed\n"
            "  name per directory, so the two would overwrite and delete\n"
            "  each other's. Stop the other instance first — or run a\n"
            "  separate instance against a different folder:\n\n"
            "    LTHEAN_DATA_DIR=/some/other/dir python run.py\n\n"
            "  (Profiles are unaffected: they all live inside the one\n"
            "  running instance.)\n\n")
        raise SystemExit(1)
    _holder_fd = fd  # module-level hold — see _holder_fd above
    return fd
