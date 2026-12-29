"""Test-only helpers for Fulcrum v0.4.5 Codex readiness and forced route-state fixtures."""

from __future__ import annotations

import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_host
from fulcrum.codex_host import CODEX_HOST_SCHEMA, CodexHostSource, resolve_local_host_id
from fulcrum.events import EventDispatcher
from fulcrum.storage import StorageLayout

CLEAR_ENV_KEYS: tuple[str, ...] = (
    "FULCRUM_CODEX_SOCKET",
    "FULCRUM_CODEX_RESUME",
    "FULCRUM_CODEX_REMOTE_ENDPOINT",
    "FULCRUM_AGY_SOCKET",
    "FULCRUM_AGY_CLI_SOCKET",
    "FULCRUM_MEWIE_SOCKET",
)


def make_host_record(
    addr: str,
    kind: str,
    host_id: str,
    observed_at: float,
    *,
    local_proof: bool | None = None,
    durable_proof: bool | None = None,
) -> dict[str, Any]:
    return {
        "schema": CODEX_HOST_SCHEMA,
        "address": addr,
        "session_id": addr.split(":", 1)[1],
        "origin": "codex-host-readonly-v1",
        "read_only": True,
        "observed_at_epoch": observed_at,
        "host_kind": kind,
        "host_id": host_id,
        "local_proof": (kind == "local") if local_proof is None else local_proof,
        "durable_proof": (kind == "durable") if durable_proof is None else durable_proof,
    }


def configure_strict_codex_readiness(
    layout: StorageLayout,
    monkeypatch: pytest.MonkeyPatch,
    *,
    local_addrs: Iterable[str] | None = None,
    durable_addrs: Iterable[str] = (),
    stub_dir: Path | None = None,
) -> CodexHostSource:
    """Configure an isolated strict Codex readiness environment with a stub executable and source."""
    for key in CLEAR_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    target_dir = stub_dir if stub_dir is not None else layout.home
    target_dir.mkdir(parents=True, exist_ok=True)
    stub = target_dir / "stub-codex"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub.chmod(0o700)
    monkeypatch.setenv("FULCRUM_CODEX_BIN", str(stub))
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")
    host_id = resolve_local_host_id(layout)
    local_set = set(local_addrs) if local_addrs is not None else None
    durable_set = set(durable_addrs)

    def _source(addr: str, _timeout: float) -> dict[str, Any]:
        now = time.time()
        if addr in durable_set:
            return make_host_record(addr, "durable", "remote-host", now)
        if local_set is None or addr in local_set:
            return make_host_record(addr, "local", host_id, now)
        return make_host_record(addr, "none", "", now, local_proof=False, durable_proof=False)

    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _layout: _source)
    return _source


def seed_route_mode_sql(
    disp: EventDispatcher,
    route: str,
    mode: str,
    *,
    now: float | None = None,
) -> None:
    """Directly seed routes.mode in SQLite for standalone WAL or defense-in-depth tests."""
    ts = time.time() if now is None else float(now)
    with disp._tx():
        assert disp.conn is not None
        disp.conn.execute(
            "INSERT INTO routes(route, mode, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(route) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at",
            (route, mode, ts),
        )


def open_strict_codex_dispatcher(
    bus: Any,
    monkeypatch: pytest.MonkeyPatch,
    *,
    local_addrs: Iterable[str],
    adapter: Any,
    now: float | None = None,
) -> EventDispatcher:
    """Open an EventDispatcher configured for strict Codex promotion in isolated tests."""
    src = configure_strict_codex_readiness(bus.layout, monkeypatch, local_addrs=local_addrs)
    clf = None
    if now is not None:
        host_id = resolve_local_host_id(bus.layout)
        src = lambda addr, _t: make_host_record(addr, "local", host_id, now)  # noqa: E731
        monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _layout: src)
        clf = codex_host.build_codex_classifier(bus.layout, source=src, now_fn=lambda: now)
    return EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": adapter},
        layout=bus.layout,
        host_source=src,
        codex_classifier=clf,
        codex_policy="strict",
    )
