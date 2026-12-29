"""Request a Codex queue operation without interpreting it as a started turn."""

import os
from pathlib import Path
import re
import stat
import subprocess

UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


def resolve_codex_queue_config() -> tuple[Path, str | None, bool]:
    """Resolve effective Codex CLI binary, optional Unix socket, and resume flag consistently."""
    raw_bin = os.environ.get("FULCRUM_CODEX_BIN", "").strip()
    executable = Path(raw_bin).expanduser() if raw_bin else (Path.home() / ".local" / "bin" / "codex")
    raw_sock = os.environ.get("FULCRUM_CODEX_SOCKET", "").strip() or None
    resume = os.environ.get("FULCRUM_CODEX_RESUME", "").strip() == "1"
    return executable, raw_sock, resume


def is_codex_queue_transport_ready() -> bool:
    """Return True iff the resolved Codex CLI executable and optional socket are usable."""
    executable, raw_sock, resume = resolve_codex_queue_config()
    try:
        bin_st = os.stat(executable)
        if not stat.S_ISREG(bin_st.st_mode) or not os.access(executable, os.X_OK):
            return False
    except OSError:
        return False
    if resume and not raw_sock:
        return False
    if raw_sock:
        endpoint = Path(raw_sock).expanduser()
        try:
            if not endpoint.is_absolute():
                return False
            if not stat.S_ISSOCK(os.stat(endpoint).st_mode):
                return False
        except OSError:
            return False
    return True


def queue_notice(executable, session_id, text, *, socket_path=None, timeout=15):
    if not UUID.fullmatch(session_id):
        return {"status": "invalid-session"}
    exe_str = str(executable).strip()
    if not exe_str:
        return {"status": "launcher-unavailable"}
    command = [str(Path(exe_str).expanduser()), "queue", "--thread", session_id, "--message", text]
    resume = os.environ.get("FULCRUM_CODEX_RESUME", "").strip() == "1"
    sock_str = str(socket_path).strip() if socket_path is not None else ""
    if resume and not sock_str:
        return {"status": "invalid-socket"}
    if sock_str:
        endpoint = Path(sock_str).expanduser()
        if not endpoint.is_absolute():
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
