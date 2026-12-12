"""Assemble and run the monitor: stores, rules, tool servers, signals.

Used by ``cli/run.py monitor``. The tool servers run inside the same process on
loopback; their bearer tokens are generated in memory at start-up and never written
to disk, so a fresh container needs no token file.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import signal
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from harness.db import database_url
from harness.detect.sigma_engine import SigmaEngine
from harness.ingest.store import TelemetryStore
from harness.mcp_servers.common import load_servers_config, serve_many
from harness.monitor.alerts import DEFAULT_PATH, AlertStore
from harness.monitor.detector import Detector
from harness.monitor.loop import Monitor, MonitorConfig, _log

DEFAULT_REGIONS = "ap-south-1,us-east-1"       # home region + where global IAM/STS events land


@dataclass
class ServiceOptions:
    config: MonitorConfig
    servers_config: str | None = None
    alerts_db: str | None = None
    ingest: bool = True
    ignore_principals: list[str] | None = None
    ingest_hours: int = 2
    serve_tools: bool = True
    once: bool = False


def _ingest_function(store_target: Any, hours: int):
    from harness.ingest import IngestConfig, run_ingest

    role = os.getenv("SOC_HARNESS_ROLE_ARN", "").strip()
    if not role:
        raise ValueError("SOC_HARNESS_ROLE_ARN is not set (the read-only role to ingest with); "
                         "set it, or run with --no-ingest")
    regions = [r.strip() for r in (os.getenv("HARNESS_INGEST_REGIONS") or DEFAULT_REGIONS).split(",")
               if r.strip()]

    def ingest(snapshot_iam: bool) -> dict[str, Any]:
        cfg = IngestConfig(harness_role_arn=role, regions=regions, lookback_hours=hours,
                           external_id=os.getenv("SOC_HARNESS_EXTERNAL_ID", ""),
                           snapshot_iam=snapshot_iam)
        return run_ingest(cfg, store_target)

    return ingest


async def _wait_for_servers(servers: list[Any], timeout_s: float = 30.0) -> None:
    """Block until every locally served tool server accepts connections."""
    deadline = asyncio.get_running_loop().time() + timeout_s
    for entry in servers:
        while True:
            try:
                _, w = await asyncio.open_connection(entry.host, entry.port)
                w.close()
                break
            except OSError:
                if asyncio.get_running_loop().time() > deadline:
                    raise TimeoutError(f"tool server {entry.name!r} did not start") from None
                await asyncio.sleep(0.3)


async def run_service(opts: ServiceOptions) -> dict[str, Any] | None:
    servers_cfg = load_servers_config(opts.servers_config)
    url = database_url()
    store_target: Any = url or servers_cfg.store_path
    store = TelemetryStore(store_target, read_only=False)
    alerts = AlertStore(opts.alerts_db or url or DEFAULT_PATH)
    detector = Detector(SigmaEngine.from_dirs(), min_level=opts.config.min_level,
                        dedupe_hours=opts.config.dedupe_hours,
                        ignore_principals=opts.ignore_principals)
    ingest = _ingest_function(store_target, opts.ingest_hours) if opts.ingest else None
    monitor = Monitor(store=store, alerts=alerts, detector=detector, config=opts.config,
                      ingest=ingest)

    tool_task: asyncio.Task[Any] | None = None
    if opts.config.investigate and opts.serve_tools:
        for entry in servers_cfg.servers.values():
            os.environ.setdefault(entry.token_env, secrets.token_urlsafe(32))
        tool_task = asyncio.create_task(serve_many(servers_cfg, log_level="warning"))
        local = [e for e in servers_cfg.servers.values() if e.factory]
        try:
            await _wait_for_servers(local)
        except TimeoutError:
            tool_task.cancel()
            raise
        _log("tool_servers_ready", servers=[e.name for e in local])

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):          # ECS stops tasks with SIGTERM
        try:
            loop.add_signal_handler(sig, monitor.stop.set)
        except NotImplementedError:                       # pragma: no cover (non-POSIX)
            pass
    try:
        if opts.once:
            return await monitor.cycle()
        await monitor.run_forever()
        return None
    finally:
        if tool_task is not None:
            tool_task.cancel()
        store.close()
        alerts.close()


def alert_store(target: str | Path | None = None) -> AlertStore:
    return AlertStore(target or database_url() or DEFAULT_PATH)
