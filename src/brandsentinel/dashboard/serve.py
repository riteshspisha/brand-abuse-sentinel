"""Serve the dashboard locally (PV5-1, development only).

    python -m brandsentinel.dashboard.serve --config /abs/dashboard.json

It refuses to run as root, reads only the trusted configuration and the published
snapshots it names, binds only the configured IPv4 loopback address, writes a one-time
sign-in token to `<runtime_dir>/login-token` (0600) and prints that path, never the token.
uvicorn runs with its access log, proxy headers and server header off.
"""

from __future__ import annotations

import argparse
import os
import sys

from brandsentinel.dashboard.config import ConfigError, load
from brandsentinel.dashboard.holder import SnapshotHolder
from brandsentinel.dashboard.security import AuthError, LoginTokens, Sessions


def uvicorn_settings(config) -> dict:
    return {
        "host": config.host,
        "port": config.port,
        "access_log": False,
        "proxy_headers": False,
        "server_header": False,
        "date_header": True,
        "limit_concurrency": 16,
        "timeout_keep_alive": 5,
        "h11_max_incomplete_event_size": 16 * 1024,
        "log_level": "warning",
        "lifespan": "off",
        "ws": "none",
        "http": "h11",
        "loop": "asyncio",
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m brandsentinel.dashboard.serve")
    p.add_argument("--config", required=True, help="absolute path of the trusted configuration")
    a = p.parse_args(argv)
    if os.geteuid() == 0:
        print("refused: the dashboard does not run as root", file=sys.stderr)
        return 2
    try:
        config = load(a.config)
        tokens = LoginTokens(config.runtime_dir)
    except (ConfigError, AuthError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    import uvicorn

    from brandsentinel.dashboard.app import build_app

    holder = SnapshotHolder(config)
    holder.start()
    app = build_app(config, holder, tokens, Sessions(config.session_seconds))
    print(f"serving {config.origin}/ ; sign-in token file: {tokens.path}", flush=True)
    try:
        uvicorn.run(app, **uvicorn_settings(config))
    finally:
        holder.stop()
        tokens.remove()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
