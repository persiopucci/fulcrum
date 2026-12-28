#!/usr/bin/env bash
# Linux x86-64, CPython 3.12. Build and test in a disposable environment.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != --isolated-work ]]; then
  exec "${PYTHON312:-python3.12}" - "$@" <<'PY'
import subprocess, sys, tempfile

with tempfile.TemporaryDirectory(prefix="fulcrum-ci-") as work:
    result = subprocess.run(["bash", "ci/linux.sh", "--isolated-work", work, *sys.argv[1:]], timeout=1800)
    sys.exit(result.returncode)
PY
fi
work=$2
shift 2
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_CONFIG_PARAMETERS GIT_COMMON_DIR
export PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PIP_DISABLE_PIP_VERSION_CHECK=1
unset PYTHONPATH
"${PYTHON312:-python3.12}" -m venv "$work/env"
export PATH="$work/env/bin:$PATH"
python -m pip install --no-cache-dir --only-binary=:all: --require-hashes -r ci/linux-py312.txt
for script in contrib/install-notify.sh contrib/mewie/*.sh; do bash -n "$script"; done
cc -Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fstack-protector-strong -Wl,-z,relro,-z,now -o "$work/client" contrib/mewie/client.c
python -c '
import os, subprocess, sys
bin_path = sys.argv[1]
for closed_fd in (0, 1, 2):
    p = subprocess.Popen(
        [bin_path, "peers"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        preexec_fn=lambda fd=closed_fd: os.close(fd),
        close_fds=True,
    )
    assert p.wait(timeout=5) == 2, f"expected exit 2 when fd {closed_fd} closed"
' "$work/client"
PYTHONPATH=src python -m pytest -p no:cacheprovider
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
export SOURCE_DATE_EPOCH
python -m pip wheel --no-deps --no-build-isolation --no-cache-dir -w "$work/out" .
python -m pip install --no-index --no-deps "$work/out/"*.whl
python -m pip check
python -c 'from importlib.metadata import version; import fulcrum; assert version("fulcrum-agents") == fulcrum.__version__'
for cmd in fulcrum fulcrum-bus fulcrum-broker fulcrum-events fulcrum-notify fulcrum-trace fulcrum-triage; do "$cmd" --help >/dev/null; done
python -m pytest -p no:cacheprovider

"${PYTHON312:-python3.12}" -m venv "$work/core-env"
"$work/core-env/bin/python" -m pip install --no-index --no-deps "$work/out/"*.whl
"$work/core-env/bin/python" -m pip check
"$work/core-env/bin/fulcrum" --version >/dev/null
for cmd in fulcrum fulcrum-bus fulcrum-broker fulcrum-events fulcrum-notify fulcrum-trace fulcrum-triage; do "$work/core-env/bin/$cmd" --help >/dev/null; done
FULCRUM_HOME="$work/core-home" "$work/core-env/bin/fulcrum" init --no-probe --json >/dev/null
FULCRUM_HOME="$work/core-home" "$work/core-env/bin/fulcrum" doctor --json >/dev/null
FULCRUM_HOME="$work/core-home" "$work/core-env/bin/fulcrum-notify" --status >/dev/null
python -c '
import subprocess, sys
for cmd in ("fulcrum-bus", "fulcrum-broker", "fulcrum-trace"):
    args = [f"{sys.argv[1]}/bin/{cmd}"]
    if cmd == "fulcrum-bus":
        args.append("peers")
    proc = subprocess.run(args, capture_output=True, text=True, check=False)
    assert proc.returncode != 0, cmd
    assert "Install fulcrum-agents[bus]" in proc.stderr, (cmd, proc.stderr)
    assert "Traceback" not in proc.stderr, (cmd, proc.stderr)
' "$work/core-env"

sha256sum "$work/out/"*.whl
if [[ -n "${1:-}" ]]; then
  mkdir "$1"
  cp "$work/out/"*.whl "$1/"
fi
