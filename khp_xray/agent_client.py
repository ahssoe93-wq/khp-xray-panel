"""KHP Xray Panel — panel-side HTTP client to node agents.

requests, 10s timeout, X-KHP-Agent-Token header. HTTPS in production;
plain HTTP for local/test nodes (scheme="http").
"""
from __future__ import annotations

import requests


class AgentError(Exception):
    pass


class AgentClient:
    def __init__(self, host: str, port: int = 2054, token: str = "",
                 timeout: float = 10.0, scheme: str | None = None):
        self.host = host
        self.port = int(port)
        self.token = token or ""
        self.timeout = timeout
        if scheme is None:
            scheme = "http" if host in ("127.0.0.1", "localhost", "::1") else "https"
        self.scheme = scheme

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    @classmethod
    def from_server(cls, server: dict, token: str | None = None,
                    timeout: float = 10.0, db_path=None) -> "AgentClient":
        if token is None:
            from . import db as dbmod
            token = dbmod.decrypt_server_token(server, db_path=db_path)
        return cls(server["host"], server.get("agent_port") or 2054,
                   token, timeout=timeout)

    def _headers(self) -> dict:
        return {"X-KHP-Agent-Token": self.token,
                "Content-Type": "application/json"}

    def _request(self, method: str, path: str, **kwargs):
        try:
            resp = requests.request(method, self.base_url + path,
                                    headers=self._headers(),
                                    timeout=self.timeout, **kwargs)
        except requests.RequestException as exc:
            raise AgentError(f"{self.host}:{self.port} {path}: {exc}") from exc
        try:
            data = resp.json()
        except ValueError:
            raise AgentError(
                f"{self.host}:{self.port} {path}: non-JSON reply HTTP {resp.status_code}") from None
        if resp.status_code >= 400:
            raise AgentError(
                f"{self.host}:{self.port} {path}: HTTP {resp.status_code}: "
                f"{data.get('error', data)}")
        return data

    def health(self) -> dict:
        return self._request("GET", "/node/health")

    def status(self) -> dict:
        return self._request("GET", "/node/status")

    def apply_config(self, config: dict) -> dict:
        return self._request("POST", "/node/apply", json={"config": config})

    def sync_users(self, config: dict) -> dict:
        """Push a full config, but let the agent apply only the user
        diff over gRPC (no Xray restart) when only users changed.
        The agent falls back to a full apply (restart) whenever the
        gRPC path cannot run — e.g. the running Xray was started
        before HandlerService was enabled. Returns
        {ok, xray_running, method: "grpc"|"restart"|"restart-fallback",
         ...}.
        """
        return self._request("POST", "/node/sync", json={"config": config})

    def stats(self) -> dict:
        # reset is always False — counters are never reset on read.
        return self._request("POST", "/node/stats", json={"reset": False})

    def state(self) -> dict:
        return self._request("GET", "/node/state")

    def restore(self, data_b64: str) -> dict:
        return self._request("POST", "/node/restore", json={"data": data_b64})

    def test(self) -> dict:
        """Reachability + Xray status in one call."""
        self.health()
        return self.status()
