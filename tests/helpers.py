"""Shared test helpers for isolated DisputeDesk unit & HTTP integration tests."""

from __future__ import annotations

import http.client
import json
import tempfile
import threading
from http import cookies
from pathlib import Path
from typing import Any

from app.config import AppConfig
from app.web import create_server
from db.seed import DEMO_PASSWORD, reset_and_seed_database


class TestAppContext:
    """Isolated temporary workspace + seeded SQLite DB + optional live HTTP server."""

    def __init__(self, *, start_http: bool = False) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="disputedesk_test_")
        self.tmp_path = Path(self._tmpdir.name)
        self.config = AppConfig.from_env(data_dir_override=self.tmp_path)
        # Speed up PBKDF2 in tests while keeping real PBKDF2-HMAC-SHA256 verification
        self.config.pbkdf2_iterations = 5000
        self.config.enable_scheduler = False
        self.config.port = 0
        self.seed_ids = reset_and_seed_database(self.config)
        self.server = None
        self.thread = None
        self.port = None
        if start_http:
            self.server = create_server(self.config, host="127.0.0.1")
            self.port = self.server.server_address[1]
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()

    def close(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        self._tmpdir.cleanup()


class TestHttpClient:
    """Stateful HTTP client managing session cookies and CSRF tokens against TestAppContext."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.cookie_jar: dict[str, str] = {}
        self.csrf_token: str | None = None

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        headers: dict[str, str] | None = None,
        send_csrf: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        req_headers = dict(headers or {})
        if self.cookie_jar:
            req_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookie_jar.items())
        if send_csrf and self.csrf_token and method.upper() not in {"GET", "HEAD"}:
            req_headers.setdefault("X-CSRF-Token", self.csrf_token)

        body_bytes = raw_body
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")

        conn.request(method.upper(), path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        resp_bytes = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}

        for hdr_name, hdr_val in resp.getheaders():
            if hdr_name.lower() == "set-cookie":
                sc = cookies.SimpleCookie()
                sc.load(hdr_val)
                for mname, morsel in sc.items():
                    if morsel["max-age"] == "0" or morsel.value == "":
                        self.cookie_jar.pop(mname, None)
                    else:
                        self.cookie_jar[mname] = morsel.value
        conn.close()
        return resp.status, resp_headers, resp_bytes

    def json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        send_csrf: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        status, _, raw = self.request(
            method, path, json_body=json_body, headers=headers, send_csrf=send_csrf
        )
        data = json.loads(raw.decode("utf-8")) if raw else {}
        return status, data

    def login(self, email: str, password: str = DEMO_PASSWORD, totp_code: str = "") -> dict[str, Any]:
        status, data = self.json(
            "POST",
            "/api/auth/login",
            json_body={"email": email, "password": password, "totp_code": totp_code},
            send_csrf=False,
        )
        if status != 200:
            raise AssertionError(f"Login failed ({status}): {data}")
        self.csrf_token = data["csrf_token"]
        return data
