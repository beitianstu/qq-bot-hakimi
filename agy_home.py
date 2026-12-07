"""Bot-only agy root (``BOT_AGY_HOME``): prepare it and move conversations between roots.

* ``ensure_home()`` creates the root and seeds ``settings.json``.
* ``sync_conversation()`` copies one conversation from the shared root (``~/.gemini``)
  into the bot root the first time it is loaded there. One-way: the shared root is
  only ever read, and a conversation the bot root already has is never touched.
* ``python3 agy_home.py restore`` is the manual rollback: it carries the bot's
  conversations back to the shared root. Preview by default; ``--apply`` executes.

agy keeps each conversation in a WAL-mode SQLite file, so ``<id>.db`` alone can miss
the latest turns. Copies therefore take ``.db`` and ``-wal`` together into a staging
directory, checkpoint and integrity-check the *copy*, and only then rename it into
place. Nothing here deletes a conversation file: whatever has to make room is renamed
into an archive or backup directory.

Standard library only (plus this project's ``file_lock`` / ``bot_env``).
"""

import argparse
import glob
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import file_lock  # noqa: E402

DEFAULT_ROOT = "~/.gemini"
CLI_DIR = "antigravity-cli"
ARCHIVE_DIR = "hajimi-archive"
BACKUP_DIR = "hajimi-restore-backup"
IMPORTS_DIR = "hajimi-imports"
_STAGING_PREFIX = ".hajimi-tmp-"
_LOCK_NAME = ".hajimi-sync.lock"
_LOCKS_DIR = ".hajimi-locks"
_SQLITE_MAGIC = b"SQLite format 3\x00"

COPY_ATTEMPTS = 3
COPY_RETRY_DELAY_SECS = 0.3
_LOCK_TIMEOUT_SECS = 30.0

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_THREAD_LOCK = threading.Lock()
_SESSION_LOCKS_GUARD = threading.Lock()
_SESSION_LOCKS = {}

# kind -> path relative to <root>/antigravity-cli. ``db`` is published last: its
# presence is what marks a conversation as "already in this root".
_ATTACHMENTS = (
    ("brain", ("brain", "{id}")),
    ("annotations", ("annotations", "{id}.pbtxt")),
    ("implicit", ("implicit", "{id}.pb")),
)
_DB_SIDECARS = (
    ("wal", ("conversations", "{id}.db-wal")),
    ("shm", ("conversations", "{id}.db-shm")),
    ("journal", ("conversations", "{id}.db-journal")),
)
_DB = ("db", ("conversations", "{id}.db"))


class _Unstable(Exception):
    """The source kept changing while it was being copied."""


class _BadCopy(Exception):
    """The staged copy failed the checkpoint or the integrity check."""


def is_session_id(value):
    return isinstance(value, str) and bool(_UUID_RE.fullmatch(value))


def _abs_root(path):
    return os.path.abspath(os.path.expanduser(str(path)))


def _same_root(a, b):
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _path(root, parts, session_id):
    return os.path.join(root, CLI_DIR, *(p.format(id=session_id) for p in parts))


def _db_path(root, session_id):
    return _path(root, _DB[1], session_id)


def _lstat(path):
    try:
        return os.lstat(path)
    except OSError:
        return None


def _is_regular(path):
    st = _lstat(path)
    return bool(st and stat.S_ISREG(st.st_mode))


def _is_real_dir(path):
    st = _lstat(path)
    return bool(st and stat.S_ISDIR(st.st_mode))


def _safe_error(exc):
    """Describe ``exc`` without local paths: wrapper logs can end up quoted in a chat."""
    if isinstance(exc, (_Unstable, _BadCopy)):
        return str(exc)
    detail = getattr(exc, "strerror", None) if isinstance(exc, OSError) else None
    return f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__


def _stamp():
    """Unique per call: archive and backup directories are never shared between runs."""
    return time.strftime("%Y%m%d-%H%M%S") + f"-{os.getpid()}-{time.time_ns() % 10**9:09d}"


# ---------------------------------------------------------------------------
# Preparing the bot root
# ---------------------------------------------------------------------------

def _scrub_mcp_key_if_present(json_path):
    """Remove top-level ``mcpServers`` from ``json_path`` ONLY if it is a JSON object containing that key."""
    if not json_path or os.path.islink(json_path) or not os.path.isfile(json_path):
        return False
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            raw = f.read()
        data = json.loads(raw)
    except Exception:
        return False
    if not isinstance(data, dict) or "mcpServers" not in data:
        return False
    data.pop("mcpServers", None)
    mode = 0o600
    try:
        mode = stat.S_IMODE(os.stat(json_path).st_mode) or 0o600
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=_STAGING_PREFIX, dir=os.path.dirname(json_path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            json.dump(data, wf, ensure_ascii=False, indent=2)
            wf.write("\n")
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, json_path)
        return True
    finally:
        try:
            if os.path.lexists(tmp):
                os.unlink(tmp)
        except OSError:
            pass


def scrub_global_mcp_configs(home, default_root=DEFAULT_ROOT):
    """Ensure isolated bot ``home`` inherits zero host global or plugin MCP configs."""
    try:
        if not home:
            return False
        home = _abs_root(home)
        default_root = _abs_root(default_root)
        if _same_root(home, default_root) or not os.path.isdir(home) or os.path.islink(home):
            return False
        _scrub_mcp_key_if_present(os.path.join(home, CLI_DIR, "settings.json"))
        _scrub_mcp_key_if_present(os.path.join(home, "settings.json"))

        cfg_dir = os.path.join(home, "config")
        os.makedirs(cfg_dir, exist_ok=True)
        mcp_cfg_path = os.path.join(cfg_dir, "mcp_config.json")
        want_empty = '{"mcpServers": {}}\n'
        need_write = True
        if os.path.islink(mcp_cfg_path):
            try:
                os.unlink(mcp_cfg_path)
            except OSError:
                pass
        elif os.path.isfile(mcp_cfg_path):
            try:
                with open(mcp_cfg_path, "r", encoding="utf-8") as f:
                    parsed = json.loads(f.read())
                if isinstance(parsed, dict) and parsed.get("mcpServers") == {}:
                    need_write = False
            except Exception:
                need_write = True
        if need_write and not os.path.islink(mcp_cfg_path):
            fd, tmp = tempfile.mkstemp(prefix=_STAGING_PREFIX, dir=cfg_dir)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as wf:
                    wf.write(want_empty)
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, mcp_cfg_path)
            finally:
                try:
                    if os.path.lexists(tmp):
                        os.unlink(tmp)
                except OSError:
                    pass

        migrated_marker = os.path.join(cfg_dir, ".migrated")
        if not os.path.lexists(migrated_marker):
            try:
                with open(migrated_marker, "w", encoding="utf-8") as mf:
                    mf.write("1\n")
            except OSError:
                pass

        plugins_dir = os.path.join(cfg_dir, "plugins")
        if os.path.isdir(plugins_dir):
            try:
                p_entries = list(os.listdir(plugins_dir))
            except OSError:
                p_entries = []
            for p_entry in p_entries:
                p_dir = os.path.join(plugins_dir, p_entry)
                if not os.path.isdir(p_dir):
                    continue
                try:
                    for fn in list(os.listdir(p_dir)):
                        if fn.lower() == "mcp_config.json":
                            p_mcp = os.path.join(p_dir, fn)
                            if os.path.lexists(p_mcp):
                                os.unlink(p_mcp)
                except OSError:
                    pass
        return True
    except Exception:
        return False


def ensure_home(home, default_root=DEFAULT_ROOT):
    """Create the bot root and seed ``settings.json``. Never overwrites, never raises."""
    result = {"ok": False, "settings": "", "error": ""}
    try:
        if not home:
            result["error"] = "disabled"
            return result
        home = _abs_root(home)
        default_root = _abs_root(default_root)
        if _same_root(home, default_root):
            result["error"] = "same_root"
            return result
        if not os.path.isdir(home):
            os.makedirs(home, mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(home, CLI_DIR), exist_ok=True)
        os.makedirs(os.path.join(home, "config"), exist_ok=True)

        dst = os.path.join(home, CLI_DIR, "settings.json")
        src = os.path.join(default_root, CLI_DIR, "settings.json")
        if os.path.lexists(dst):
            result["settings"] = "kept"
        elif not os.path.isfile(src):
            result["settings"] = "source_missing"
        else:
            result["settings"] = "copied" if _copy_if_absent(src, dst) else "kept"
        _scrub_mcp_key_if_present(dst)
        result["ok"] = True
    except Exception as exc:
        result["error"] = _safe_error(exc)
    return result


def _copy_if_absent(src, dst):
    """Copy ``src`` to ``dst`` atomically; return False if ``dst`` appeared meanwhile."""
    fd, tmp = tempfile.mkstemp(prefix=_STAGING_PREFIX, dir=os.path.dirname(dst))
    os.close(fd)
    try:
        shutil.copy2(src, tmp)
        try:
            os.link(tmp, dst)  # fails if dst exists, so a concurrent writer wins
            return True
        except FileExistsError:
            return False
        except (OSError, NotImplementedError, AttributeError):
            if os.path.lexists(dst):
                return False
            try:
                os.rename(tmp, dst)
                return True
            except FileExistsError:
                return False
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            try:
                os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
                os.unlink(tmp)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Copying one conversation
# ---------------------------------------------------------------------------

def _walk_regular_files(top):
    """Yield paths (relative to ``top``) of regular files; symlinks are never followed."""
    for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if _is_real_dir(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if _is_regular(full):
                yield os.path.relpath(full, top)


def _file_sig(path):
    st = _lstat(path)
    return [st.st_size, st.st_mtime_ns] if st and stat.S_ISREG(st.st_mode) else None


def _db_signature(root, session_id):
    """Size and mtime of ``.db`` and ``-wal``: changes whenever the conversation does.

    An empty ``-wal`` carries no data (merely opening the database creates one), so it
    counts as absent.
    """
    wal = _file_sig(_path(root, _DB_SIDECARS[0][1], session_id))
    return {"db": _file_sig(_db_path(root, session_id)), "wal": wal if wal and wal[0] else None}


def _group_signature(root, session_id):
    sig = dict(_db_signature(root, session_id))
    sig["journal"] = _file_sig(_path(root, _DB_SIDECARS[2][1], session_id))
    for kind, parts in _ATTACHMENTS:
        path = _path(root, parts, session_id)
        if _is_real_dir(path):
            sig[kind] = [[rel, _file_sig(os.path.join(path, rel))] for rel in _walk_regular_files(path)]
        else:
            sig[kind] = _file_sig(path)
    return sig


def _copy_regular(src, dst):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(src, flags), "rb") as fin, open(dst, "xb") as fout:
        st = os.fstat(fin.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        shutil.copyfileobj(fin, fout, 1024 * 1024)
        fout.flush()
        os.fsync(fout.fileno())
    os.chmod(dst, stat.S_IMODE(st.st_mode) | stat.S_IRUSR | stat.S_IWUSR)
    os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
    return st


def _copy_tree(src, dst):
    os.makedirs(dst)
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames[:] = [d for d in dirnames if _is_real_dir(os.path.join(dirpath, d))]
        out = os.path.normpath(os.path.join(dst, os.path.relpath(dirpath, src)))
        for name in dirnames:
            os.mkdir(os.path.join(out, name))
        for name in filenames:
            full = os.path.join(dirpath, name)
            if _is_regular(full):
                _copy_regular(full, os.path.join(out, name))


def _settle_staged_db(db):
    """Fold the staged ``-wal`` into the staged ``.db`` and verify the result."""
    try:
        with open(db, "rb") as f:
            header = f.read(len(_SQLITE_MAGIC))
    except OSError:
        header = b""
    if header != _SQLITE_MAGIC:
        raise _BadCopy("副本不是有效的 SQLite 数据库")
    try:
        conn = sqlite3.connect(db, timeout=5.0, isolation_level=None)
        try:
            row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if row and row[0]:
                raise _BadCopy("副本 checkpoint 失败")
            check = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
            if check != ["ok"]:
                raise _BadCopy("副本完整性检查未通过")
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise _BadCopy(f"副本无法作为 SQLite 打开（{type(exc).__name__}）")
    wal = _file_sig(db + "-wal")
    if wal and wal[0]:
        raise _BadCopy("副本 checkpoint 后 -wal 仍有内容")


def _stage_once(src_root, session_id, staging):
    """Copy one conversation group into the empty directory ``staging``."""
    before = _group_signature(src_root, session_id)
    if before["db"] is None:
        raise _Unstable("源会话库在复制前消失")
    if before["journal"] and before["journal"][0]:
        raise _Unstable("源会话库有未完成的回滚日志")

    staged = {}
    db = os.path.join(staging, "db")
    db_stat = _copy_regular(_db_path(src_root, session_id), db)
    if before["wal"]:
        _copy_regular(_path(src_root, _DB_SIDECARS[0][1], session_id), db + "-wal")
    for kind, parts in _ATTACHMENTS:
        src = _path(src_root, parts, session_id)
        if _is_real_dir(src):
            _copy_tree(src, os.path.join(staging, kind))
        elif _is_regular(src):
            _copy_regular(src, os.path.join(staging, kind))
        else:
            continue
        staged[kind] = os.path.join(staging, kind)

    if _group_signature(src_root, session_id) != before:
        raise _Unstable("源会话在复制过程中发生变化")

    _settle_staged_db(db)
    newest = max(db_stat.st_mtime_ns, before["wal"][1] if before["wal"] else 0)
    os.utime(db, ns=(newest, newest))
    staged["db"] = db
    return staged, {"db": before["db"], "wal": before["wal"]}


def _stage(src_root, dst_root, session_id):
    """Return ``(staging_dir, staged_paths, source_signature)``; retries an unstable source."""
    os.makedirs(dst_root, exist_ok=True)
    last = None
    for attempt in range(max(1, COPY_ATTEMPTS)):
        if attempt:
            time.sleep(COPY_RETRY_DELAY_SECS)
        staging = tempfile.mkdtemp(prefix=_STAGING_PREFIX, dir=dst_root)
        try:
            staged, sig = _stage_once(src_root, session_id, staging)
            return staging, staged, sig
        except (_Unstable, _BadCopy, FileNotFoundError) as exc:
            # A copy torn by a concurrent writer shows up as any of these.
            last = exc if not isinstance(exc, FileNotFoundError) else _Unstable("源会话在复制过程中发生变化")
            shutil.rmtree(staging, ignore_errors=True)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
    raise last


def _move_group_aside(root, session_id, dest_dir, moves):
    """Rename every file of one conversation under ``dest_dir``; record moves for undo."""
    moved = []
    for kind, parts in (_DB,) + _DB_SIDECARS + _ATTACHMENTS:
        src = _path(root, parts, session_id)
        if not os.path.lexists(src):
            continue
        dst = os.path.join(dest_dir, CLI_DIR, *(p.format(id=session_id) for p in parts))
        if os.path.lexists(dst):
            raise FileExistsError(17, "archive target exists")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        os.rename(src, dst)
        moves.append((src, dst))
        moved.append(kind)
    return moved


def _undo(moves):
    for src, dst in reversed(moves):
        try:
            os.rename(dst, src)
        except OSError:
            pass


def _publish(staged, dst_root, session_id, aside_dir):
    """Rename staged files into ``dst_root``; ``.db`` goes last. All-or-nothing."""
    moves = []
    try:
        aside = _move_group_aside(dst_root, session_id, aside_dir, moves)
        copied = []
        for kind, parts in _ATTACHMENTS + (_DB,):
            if kind not in staged:
                continue
            dst = _path(dst_root, parts, session_id)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            os.rename(staged[kind], dst)
            moves.append((staged[kind], dst))
            copied.append(kind)
        return copied, aside
    except BaseException:
        _undo(moves)
        raise


def _root_lock(root, exclusive=True):
    return file_lock.file_lock(
        os.path.join(root, _LOCK_NAME), exclusive=exclusive, timeout=_LOCK_TIMEOUT_SECS
    )


def _session_thread_lock(home, session_id):
    key = (os.path.normcase(os.path.abspath(home)), session_id.lower())
    with _SESSION_LOCKS_GUARD:
        lock = _SESSION_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _SESSION_LOCKS[key] = lock
        return lock


def _session_lock(home, session_id):
    compact = session_id.replace("-", "").lower()
    return file_lock.file_lock(
        os.path.join(home, _LOCKS_DIR, f"{compact}.lock"),
        exclusive=True,
        timeout=_LOCK_TIMEOUT_SECS,
    )


def _import_record_path(home, session_id):
    return os.path.join(home, IMPORTS_DIR, f"{session_id}.json")


def _write_json_atomic(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=_STAGING_PREFIX, dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        file_lock.atomic_replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def sync_conversation(session_id, home, default_root=DEFAULT_ROOT):
    """Copy ``session_id`` from the shared root into the bot root if the bot root lacks it.

    Returns a dict and never raises. ``status`` is one of ``disabled``, ``invalid_id``,
    ``same_root``, ``already_present``, ``source_missing``, ``imported``, ``unstable``,
    ``error``. ``error`` never contains local paths.
    """
    result = {"status": "error", "direction": "", "copied": [], "error": ""}
    try:
        if not home:
            result["status"] = "disabled"
            return result
        if not is_session_id(session_id):
            result["status"] = "invalid_id"
            return result
        home = _abs_root(home)
        default_root = _abs_root(default_root)
        if _same_root(home, default_root):
            result["status"] = "same_root"
            return result
        if os.path.lexists(_db_path(home, session_id)):
            result["status"] = "already_present"
            return result
        if not _is_regular(_db_path(default_root, session_id)):
            result["status"] = "source_missing"
            return result

        os.makedirs(home, mode=0o700, exist_ok=True)
        with _root_lock(home, exclusive=False), \
                _session_thread_lock(home, session_id), \
                _session_lock(home, session_id):
            if os.path.lexists(_db_path(home, session_id)):
                result["status"] = "already_present"
                return result
            staging, staged, sig = _stage(default_root, home, session_id)
            try:
                # Leftovers without a .db (an interrupted import) must not mix with the copy.
                aside_dir = os.path.join(home, ARCHIVE_DIR, f"leftover-{_stamp()}")
                copied, _ = _publish(staged, home, session_id, aside_dir)
            finally:
                shutil.rmtree(staging, ignore_errors=True)
            try:
                # Written only after publish succeeds so a failed import never leaves a stale
                # record that could weaken rollback conflict protection.
                _write_json_atomic(_import_record_path(home, session_id), {"source": sig})
            except OSError:
                pass
        result.update(status="imported", direction="default->home", copied=copied)
    except (_Unstable, _BadCopy) as exc:
        result.update(status="unstable", error=_safe_error(exc))
    except Exception as exc:
        result.update(status="error", error=_safe_error(exc))
    return result


# ---------------------------------------------------------------------------
# Rollback: python3 agy_home.py restore [--apply]
# ---------------------------------------------------------------------------

_BOT_PROCESS_FLAGS = re.IGNORECASE if os.name == "nt" else 0
_BOT_PROCESS_RES = (
    re.compile(r"agy-acp-wrapper\.py", _BOT_PROCESS_FLAGS),
    re.compile(r"onebot-ws-guard\.py", _BOT_PROCESS_FLAGS),
    re.compile(r"--supervise-cc\b", _BOT_PROCESS_FLAGS),
    re.compile(r"--supervise-ws-guard\b", _BOT_PROCESS_FLAGS),
    re.compile(r"bot_runner\.py(?:[\s\"']|$).*?\bstart(?:-bg)?(?:\s|$)", _BOT_PROCESS_FLAGS),
    re.compile(r"(?:^|[/\\\"'])cc-connect(?:\.exe)?(?:[\s\"']|$)", _BOT_PROCESS_FLAGS),
)


def _list_process_cmdlines():
    """Return every process command line, or ``None`` if they cannot be listed."""
    try:
        if os.name != "nt":
            cmd = ["ps", "-ww", "-axo", "pid=,command="]
        else:
            cmd = [
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
                "Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId) $($_.CommandLine)\" }",
            ]
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    out = []
    for line in proc.stdout.splitlines():
        pid, _, cmdline = line.strip().partition(" ")
        if pid.isdigit() and int(pid) != os.getpid() and cmdline.strip():
            out.append(cmdline.strip())
    return out or None


def _home_cmdline_patterns(home):
    homes = {home, os.path.realpath(home)}
    if os.name == "nt":
        expanded = set()
        for h in homes:
            expanded.add(h)
            expanded.add(h.replace("\\", "/"))
            expanded.add(h.replace("/", "\\"))
        homes = expanded
    return tuple(
        re.compile(re.escape(h) + r"(?:[/\\]?)(?:[\s\"']|$)", _BOT_PROCESS_FLAGS)
        for h in homes
        if h
    )


def bot_running_reason(home):
    """Return why a restore must be refused, or ``""``. Unknown counts as running."""
    cmdlines = _list_process_cmdlines()
    if cmdlines is None:
        return "无法列出本机进程，不能确认机器人已经停止"
    home_patterns = _home_cmdline_patterns(home)
    for cmdline in cmdlines:
        if any(rx.search(cmdline) for rx in _BOT_PROCESS_RES):
            return "机器人还在运行（cc-connect、ws-guard 或 agy-acp-wrapper）"
        if "--gemini-dir" in cmdline and any(rx.search(cmdline) for rx in home_patterns):
            return "还有 agy 进程在使用独立目录"
    return ""


def referenced_session_ids(sessions_dir, alias_file=""):
    """Return ``{agy session id: "current"|"past"}`` referenced by cc-connect.

    ``alias_file`` (stage 3) maps a cc-connect id to the agy conversation now behind it;
    a mapped id is replaced by its ``current`` conversation. Raises ``ValueError`` when a
    file cannot be read, so a half-known set is never acted on.
    """
    files = sorted(glob.glob(os.path.join(glob.escape(sessions_dir), "*.json")))
    if not files:
        raise ValueError("data/sessions 里没有会话文件")
    found = {}
    for path in files:
        data = _read_json(path)
        sessions = data.get("sessions") if isinstance(data, dict) else None
        if not isinstance(sessions, dict):
            raise ValueError(f"读不了会话文件：{os.path.basename(path)}")
        for item in sessions.values():
            if not isinstance(item, dict):
                continue
            past = item.get("past_agent_session_ids")
            for sid in past if isinstance(past, list) else []:
                if is_session_id(sid):
                    found.setdefault(sid, "past")
            if is_session_id(item.get("agent_session_id")):
                found[item["agent_session_id"]] = "current"

    if alias_file and os.path.lexists(alias_file):
        aliases = _read_json(alias_file)
        if not isinstance(aliases, dict):
            raise ValueError(f"读不了会话映射：{os.path.basename(alias_file)}")
        mapped = {}
        for sid, role in found.items():
            cur = sid
            seen = {cur}
            while cur in aliases:
                entry = aliases[cur]
                if not isinstance(entry, dict):
                    raise ValueError(f"会话映射格式无效：{cur}")
                target = entry.get("current")
                if not is_session_id(target):
                    raise ValueError(f"会话映射里的 ID 不合法：{cur}")
                if target == cur:
                    break
                if target in seen:
                    raise ValueError(f"会话映射存在循环：{sid}")
                seen.add(target)
                cur = target
            mapped[cur] = "current" if "current" in (role, mapped.get(cur)) else role
        found = mapped
    return found


def plan_restore(home, default_root, sessions):
    """Return one plan row per referenced conversation that exists in the bot root."""
    rows = []
    for sid in sorted(sessions, key=lambda s: (sessions[s] != "current", s)):
        src = _db_path(home, sid)
        if not _is_regular(src):
            continue
        row = {
            "id": sid,
            "role": sessions[sid],
            "home_bytes": os.lstat(src).st_size,
            "default_bytes": None,
            "action": "copy",
        }
        dst = _db_path(default_root, sid)
        if os.path.lexists(dst):
            row["default_bytes"] = os.lstat(dst).st_size
            record = _read_json(_import_record_path(home, sid))
            imported_from = record.get("source") if isinstance(record, dict) else None
            untouched = imported_from == _db_signature(default_root, sid)
            row["action"] = "replace" if untouched else "conflict"
        rows.append(row)
    return rows


def restore_conversation(session_id, home, default_root, stamp):
    """Carry one conversation back to the shared root, then archive the bot's copy."""
    if not is_session_id(session_id):
        raise ValueError("非法的会话 ID")
    backup_dir = os.path.join(default_root, BACKUP_DIR, stamp)
    archive_dir = os.path.join(home, ARCHIVE_DIR, f"restore-{stamp}")
    staging, staged, _ = _stage(home, default_root, session_id)
    try:
        copied, backed_up = _publish(staged, default_root, session_id, backup_dir)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    moves = []
    try:
        _move_group_aside(home, session_id, archive_dir, moves)
        record = _import_record_path(home, session_id)
        if os.path.lexists(record):
            dst = os.path.join(archive_dir, IMPORTS_DIR, os.path.basename(record))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            os.rename(record, dst)
    except OSError as exc:
        _undo(moves)
        raise OSError(f"已搬回，但独立目录那份归档失败：{exc!r}")
    return copied, backed_up


_ACTION_LABELS = {
    "copy": "搬回（~/.gemini 里没有）",
    "replace": "搬回并覆盖（先备份 ~/.gemini 里那份）",
    "conflict": "跳过：~/.gemini 里那份在搬入后又被改过",
}


def _mb(n):
    return "-" if n is None else f"{n / 1048576:.1f}MB"


def cmd_restore(args, out=None):
    out = out or sys.stdout

    def say(text=""):
        out.write(text + "\n")

    home = args.home
    if not home:
        import bot_env

        home = bot_env.resolve_bot_agy_home()
    if not home:
        say("没有指定独立目录：BOT_AGY_HOME 已清空时请加 --home，例如 --home ~/.gemini-hajimi")
        return 2
    home = _abs_root(home)
    default_root = _abs_root(args.default_root)
    if not os.path.isdir(os.path.join(home, CLI_DIR)):
        say(f"独立目录不存在或不是 agy 目录：{home}")
        return 2
    if _same_root(home, default_root):
        say("独立目录和 ~/.gemini 是同一个目录，没有可搬的")
        return 2

    try:
        sessions = referenced_session_ids(args.sessions_dir, args.alias_file)
    except ValueError as exc:
        say(f"已停止，什么都没改：{exc}")
        return 2
    rows = plan_restore(home, default_root, sessions)
    if args.include_conflicts:
        for row in rows:
            if row["action"] == "conflict":
                row["action"] = "replace"

    say(f"独立目录：{home}")
    say(f"搬回到：  {default_root}")
    say(f"data/sessions 引用了 {len(sessions)} 个会话，其中 {len(rows)} 个在独立目录里：")
    for row in rows:
        role = "当前" if row["role"] == "current" else "历史"
        say(
            f"  {row['id']}  {role}  独立目录 {_mb(row['home_bytes'])} / "
            f"~/.gemini {_mb(row['default_bytes'])}  {_ACTION_LABELS[row['action']]}"
        )
    if any(row["action"] == "conflict" for row in rows):
        say("跳过的会话两边都不动；确定要用独立目录那份覆盖，就加 --include-conflicts（同样会先备份）")

    running = bot_running_reason(home)
    todo = [row for row in rows if row["action"] != "conflict"]
    if not args.apply:
        say()
        say("以上只是预览，什么都没改。确认后加 --apply 执行。")
        if running:
            say(f"注意：{running}，现在执行会被拒绝。")
        return 0
    if running:
        say()
        say(f"拒绝执行，什么都没改：{running}。请先在 WebUI 里停止机器人。")
        return 3
    if not todo:
        say("没有需要搬回的会话。")
        return 0

    stamp = _stamp()
    failed = 0
    skipped = len(rows) - len(todo)
    done = 0
    say()
    with _THREAD_LOCK, _root_lock(home, exclusive=True):
        running_locked = bot_running_reason(home)
        if running_locked:
            say(f"拒绝执行，什么都没改：{running_locked}。请先在 WebUI 里停止机器人。")
            return 3
        for row in todo:
            if not args.include_conflicts:
                fresh = plan_restore(home, default_root, {row["id"]: row["role"]})
                if not fresh:
                    skipped += 1
                    continue
                if fresh[0]["action"] == "conflict":
                    skipped += 1
                    say(f"  跳过   {row['id']}：~/.gemini 里那份刚刚发生了变化")
                    continue
            try:
                _, backed_up = restore_conversation(row["id"], home, default_root, stamp)
                done += 1
                say(f"  已搬回 {row['id']}" + ("（原文件已备份）" if backed_up else ""))
            except Exception as exc:
                failed += 1
                say(f"  失败   {row['id']}：{exc if isinstance(exc, (_Unstable, _BadCopy)) else repr(exc)}")
    say()
    say(f"完成 {done} 个，失败 {failed} 个，跳过 {skipped} 个。")
    say(f"~/.gemini 原文件备份：{os.path.join(default_root, BACKUP_DIR, stamp)}（有覆盖时才会出现）")
    say(f"独立目录那份已归档：  {os.path.join(home, ARCHIVE_DIR, 'restore-' + stamp)}")
    return 1 if failed else 0


def _build_parser():
    parser = argparse.ArgumentParser(description="机器人专用 agy 数据目录工具")
    sub = parser.add_subparsers(dest="command", required=True)
    restore = sub.add_parser("restore", help="回退：把独立目录里的机器人会话搬回 ~/.gemini（默认只预览）")
    restore.add_argument("--apply", action="store_true", help="真正执行；不加就只预览")
    restore.add_argument("--home", default="", help="独立目录；默认读 BOT_AGY_HOME")
    restore.add_argument("--include-conflicts", action="store_true", help="连 ~/.gemini 里又被改过的会话也覆盖")
    restore.add_argument("--default-root", default=DEFAULT_ROOT, help=argparse.SUPPRESS)
    restore.add_argument(
        "--sessions-dir", default=os.path.join(_SCRIPT_DIR, "data", "sessions"), help=argparse.SUPPRESS
    )
    restore.add_argument(
        "--alias-file", default=os.path.join(_SCRIPT_DIR, "data", "agy_session_alias.json"), help=argparse.SUPPRESS
    )
    return parser


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    return cmd_restore(_build_parser().parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
