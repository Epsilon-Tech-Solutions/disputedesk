"""Configuration and path management for DisputeDesk."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT_DIR / "static"
SCHEMA_PATH = ROOT_DIR / "db" / "schema.sql"

DEFAULT_PORT = 8102
SHOPIFY_API_VERSION = "2026-07"
REQUIRED_SHOPIFY_SCOPES = (
    "read_orders",
    "read_fulfillments",
    "read_shopify_payments_disputes",
    "write_shopify_payments_dispute_evidence",
)
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_SIGNED_URL_TTL_SECONDS = 60
DEFAULT_SESSION_TTL_HOURS = 24
DEFAULT_WEBHOOK_REPLAY_WINDOW_SECONDS = 300
DEFAULT_PBKDF2_ITERATIONS = 150_000


@dataclass
class AppConfig:
    """Runtime configuration for a DisputeDesk server or test instance."""

    root_dir: Path
    data_dir: Path
    db_path: Path
    objects_dir: Path
    packets_dir: Path
    backups_dir: Path
    key_file_path: Path
    port: int
    master_key: bytes
    shopify_client_id: str
    shopify_client_secret: str
    shopify_api_version: str = SHOPIFY_API_VERSION
    pbkdf2_iterations: int = DEFAULT_PBKDF2_ITERATIONS
    session_ttl_hours: int = DEFAULT_SESSION_TTL_HOURS
    signed_url_ttl_seconds: int = DEFAULT_SIGNED_URL_TTL_SECONDS
    webhook_replay_window_seconds: int = DEFAULT_WEBHOOK_REPLAY_WINDOW_SECONDS
    secure_cookies: bool = False
    enable_scheduler: bool = True

    @classmethod
    def from_env(cls, data_dir_override: Path | None = None) -> "AppConfig":
        data_dir = Path(
            data_dir_override
            or os.environ.get("DISPUTEDESK_DATA_DIR")
            or (ROOT_DIR / "data")
        ).resolve()
        db_path = Path(
            os.environ.get("DISPUTEDESK_DB_PATH") or (data_dir / "disputedesk.db")
        ).resolve()
        objects_dir = data_dir / "storage" / "objects"
        packets_dir = data_dir / "storage" / "packets"
        backups_dir = data_dir / "backups"
        key_file_path = Path(
            os.environ.get("DISPUTEDESK_KEY_FILE") or (data_dir / "master.key")
        ).resolve()

        for d in (data_dir, objects_dir, packets_dir, backups_dir, db_path.parent, key_file_path.parent):
            d.mkdir(parents=True, exist_ok=True)

        master_key = load_or_create_master_key(
            env_key=os.environ.get("DISPUTEDESK_MASTER_KEY"),
            key_file=key_file_path,
        )

        port = int(os.environ.get("PORT", str(DEFAULT_PORT)))
        pbkdf2_iters = int(
            os.environ.get("DISPUTEDESK_PBKDF2_ITERATIONS", str(DEFAULT_PBKDF2_ITERATIONS))
        )
        return cls(
            root_dir=ROOT_DIR,
            data_dir=data_dir,
            db_path=db_path,
            objects_dir=objects_dir,
            packets_dir=packets_dir,
            backups_dir=backups_dir,
            key_file_path=key_file_path,
            port=port,
            master_key=master_key,
            shopify_client_id=os.environ.get(
                "DISPUTEDESK_SHOPIFY_CLIENT_ID", "dd_pilot_client_2026"
            ),
            shopify_client_secret=os.environ.get(
                "DISPUTEDESK_SHOPIFY_CLIENT_SECRET", "shpss_disputedesk_pilot_secret_2026"
            ),
            pbkdf2_iterations=pbkdf2_iters,
            secure_cookies=os.environ.get("DISPUTEDESK_SECURE_COOKIES", "0") == "1",
            enable_scheduler=os.environ.get("DISPUTEDESK_ENABLE_SCHEDULER", "1") == "1",
        )


def load_or_create_master_key(env_key: str | None, key_file: Path) -> bytes:
    """Load a 32-byte encryption key from env or outside-DB key file."""
    if env_key:
        raw = env_key.strip()
        try:
            decoded = bytes.fromhex(raw)
            if len(decoded) == 32:
                return decoded
        except ValueError:
            pass
        import hashlib

        return hashlib.sha256(raw.encode("utf-8")).digest()

    if key_file.exists():
        hex_str = key_file.read_text(encoding="utf-8").strip()
        decoded = bytes.fromhex(hex_str)
        if len(decoded) != 32:
            raise ValueError(f"Invalid master key length in {key_file}")
        return decoded

    key = secrets.token_bytes(32)
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text(key.hex() + "\n", encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return key
