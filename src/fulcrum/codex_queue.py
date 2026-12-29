"""Request a Codex queue operation without interpreting it as a started turn."""

import os
from pathlib import Path
import re
import shutil
import stat
import subprocess

from fulcrum.codex_context import safe_expand_path

UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


def _resolve_codex_executable(raw_bin: str) -> Path | None:
    cleaned = raw_bin.strip()
    if not cleaned:
        return Path.home() / ".local" / "bin" / "codex"
    if "\x00" in cleaned:
        return None
    if cleaned.startswith("~"):
        expanded = safe_expand_path(cleaned)
        return expanded if (expanded is not None and expanded.is_absolute()) else None
    if os.path.isabs(cleaned):
        return Path(cleaned)
    if "/" in cleaned or os.sep in cleaned or cleaned in (".", ".."):
        # Reject relative paths containing separators so inspection and launch never diverge.
        return None
    found = shutil.which(cleaned)
    if not found:
        return None
    found_path = Path(found)
    return found_path if found_path.is_absolute() else None


def resolve_codex_queue_config() -> tuple[Path | None, str | None, bool]:
    """Resolve effective Codex CLI binary, optional Unix socket, and resume flag consistently."""
    raw_bin = os.environ.get("FULCRUM_CODEX_BIN", "")
    executable = _resolve_codex_executable(raw_bin)
    raw_sock = os.environ.get("FULCRUM_CODEX_SOCKET", "").strip() or None
    resume = os.environ.get("FULCRUM_CODEX_RESUME", "").strip() == "1"
    return executable, raw_sock, resume


def is_codex_queue_transport_ready() -> bool:
    """Return True iff the resolved Codex CLI executable and optional socket are usable."""
    executable, raw_sock, resume = resolve_codex_queue_config()
    if executable is None or not executable.is_absolute():
        return False
    try:
        bin_st = os.stat(executable)
        if not stat.S_ISREG(bin_st.st_mode) or not os.access(executable, os.X_OK):
            return False
    except OSError:
        return False
    if resume and not raw_sock:
        return False
    if raw_sock:
        endpoint = safe_expand_path(raw_sock)
        if endpoint is None or not endpoint.is_absolute():
            return False
        try:
            if not stat.S_ISSOCK(os.stat(endpoint).st_mode):
                return False
        except OSError:
            return False
    return True


def queue_notice(executable, session_id, text, *, socket_path=None, timeout=15):
    if not UUID.fullmatch(session_id):
        return {"status": "invalid-session"}
    if executable is None:
        return {"status": "launcher-unavailable"}
    exe_str = str(executable).strip()
    if not exe_str or "\x00" in exe_str:
        return {"status": "launcher-unavailable"}
    if exe_str.startswith("~"):
        expanded_exe = safe_expand_path(exe_str)
        if expanded_exe is None or not expanded_exe.is_absolute():
            return {"status": "launcher-unavailable"}
        resolved_exe = str(expanded_exe)
    elif os.path.isabs(exe_str):
        resolved_exe = exe_str
    elif "/" in exe_str or os.sep in exe_str or exe_str in (".", ".."):
        return {"status": "launcher-unavailable"}
    else:
        resolved_exe = exe_str
    command = [resolved_exe, "queue", "--thread", session_id, "--message", text]
    resume = os.environ.get("FULCRUM_CODEX_RESUME", "").strip() == "1"
    sock_str = str(socket_path).strip() if socket_path is not None else ""
    if resume and not sock_str:
        return {"status": "invalid-socket"}
    if sock_str:
        endpoint = safe_expand_path(sock_str)
        if endpoint is None or not endpoint.is_absolute():
            return {"status": "invalid-socket"}
        if not endpoint.is_socket():
            return {"status": "socket-unavailable"}
        command.extend(("--remote", f"unix://{endpoint}"))
        if resume:
            command.append("--resume")
    # A CPU-sized runtime can exhaust the broker's task budget before queueing.
    environment = os.environ.copy()
    environment.setdefault("TOKIO_WORKER_THREADS", "2")
    try:
        run = subprocess.run(
            command, check=False, timeout=timeout, env=environment,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    except OSError:
        return {"status": "launcher-unavailable"}
    if run.returncode == 0:
        result = {"status": "queue-accepted"}
        if resume:
            # Exit zero can include a failed resume. Never retry an accepted queue operation.
            result.update(resume_requested=True, stderr_present=bool(run.stderr))
        return result
    # Map only a known diagnostic. Never persist CLI output, paths or session contents.
    missing = b"no rollout found for thread id" in (run.stderr or b"").lower()
    return {"status": "session-unresolved" if missing else "queue-rejected", "exit_code": run.returncode}
