"""Entrypoint for starting the DisputeDesk server."""

from __future__ import annotations

import os
import signal
import sys

from app.config import AppConfig
from app.db import db_is_seeded
from app.web import BackgroundScheduler, create_server
from db.seed import reset_and_seed_database


def main() -> None:
    config = AppConfig.from_env()
    if not db_is_seeded(config):
        print(f"[DisputeDesk] Initializing and seeding SQLite database at {config.db_path} ...")
        reset_and_seed_database(config)

    host = os.environ.get("HOST", "127.0.0.1")
    server = create_server(config, host=host)
    scheduler = BackgroundScheduler(config, interval_seconds=20)
    if config.enable_scheduler:
        scheduler.start()

    def _shutdown(_signum: int, _frame: object) -> None:
        print("\n[DisputeDesk] Shutting down...")
        scheduler.stop()
        server.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    print(f"[DisputeDesk] Listening on http://{host}:{config.port} (API version {config.shopify_api_version})")
    print(f"[DisputeDesk] SQLite DB: {config.db_path}")
    server.serve_forever()


if __name__ == "__main__":
    main()
