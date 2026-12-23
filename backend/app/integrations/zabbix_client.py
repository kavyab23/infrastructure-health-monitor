"""Zabbix JSON-RPC API client with retries, timeouts, and structured logging."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from backend.app.core.config import Settings
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class ZabbixAPIError(RuntimeError):
    """Raised when Zabbix returns a JSON-RPC error or cannot be reached."""


class ZabbixClient:
    """Secure Zabbix JSON-RPC 2.0 client."""

    def __init__(self, settings: Settings, http_client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.url = settings.zabbix_url
        self._auth_token: str | None = settings.zabbix_api_token or None
        self._request_id = 0
        self._owns_client = http_client is None
        self.client = http_client or httpx.Client(
            timeout=settings.zabbix_timeout_seconds,
            verify=settings.zabbix_verify_ssl,
        )

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> ZabbixClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    @retry(
        retry=retry_if_exception_type((httpx.TransportError, httpx.TimeoutException)),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=4),
        reraise=True,
    )
    def _rpc_call(self, method: str, params: dict[str, Any], authenticated: bool = True) -> Any:
        headers = {"Content-Type": "application/json-rpc"}
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": self._next_id(),
        }
        if authenticated:
            token = self._ensure_authenticated()
            headers["Authorization"] = f"Bearer {token}"

        response = self.client.post(self.url, json=payload, headers=headers)
        response.raise_for_status()
        body = response.json()
        if "error" in body:
            err = body["error"]
            logger.error("zabbix_rpc_error", method=method, error=err)
            raise ZabbixAPIError(f"Zabbix RPC error ({method}): {err.get('data') or err.get('message')}")
        return body.get("result")

    def _ensure_authenticated(self) -> str:
        if self._auth_token:
            return self._auth_token
        if not self.settings.zabbix_username or not self.settings.zabbix_password:
            raise ZabbixAPIError(
                "Zabbix credentials missing: configure ZABBIX_API_TOKEN or ZABBIX_USERNAME/ZABBIX_PASSWORD."
            )
        token = self._rpc_call(
            "user.login",
            {"username": self.settings.zabbix_username, "password": self.settings.zabbix_password},
            authenticated=False,
        )
        if not token:
            raise ZabbixAPIError("Zabbix user.login returned empty token.")
        self._auth_token = str(token)
        logger.info("zabbix_authenticated", url=self.url)
        return self._auth_token

    def get_hosts(self) -> list[dict[str, Any]]:
        """Retrieve monitored hosts with OS inventory and interface IP."""
        result = self._rpc_call(
            "host.get",
            {
                "output": ["hostid", "host", "name", "status", "available"],
                "selectInventory": ["os", "os_full", "type"],
                "selectInterfaces": ["ip", "type", "main"],
                "filter": {"status": "0"},
            },
        )
        return list(result or [])

    def get_host_items(self, host_ids: list[str]) -> list[dict[str, Any]]:
        """Retrieve monitoring items (metrics + Zabbix forecast/timeleft items) for hosts."""
        if not host_ids:
            return []
        result = self._rpc_call(
            "item.get",
            {
                "output": ["itemid", "hostid", "name", "key_", "lastvalue", "lastclock", "value_type", "units"],
                "hostids": host_ids,
                "filter": {"status": "0"},
            },
        )
        return list(result or [])

    def get_history(
        self,
        item_ids: list[str],
        history_type: int = 0,
        hours: int = 24,
        limit: int = 5000,
    ) -> list[dict[str, Any]]:
        """Retrieve historical values for the given Zabbix item IDs."""
        if not item_ids:
            return []
        time_till = int(datetime.now(timezone.utc).timestamp())
        time_from = int((datetime.now(timezone.utc) - timedelta(hours=hours)).timestamp())
        result = self._rpc_call(
            "history.get",
            {
                "output": "extend",
                "history": history_type,
                "itemids": item_ids,
                "time_from": time_from,
                "time_till": time_till,
                "sortfield": "clock",
                "sortorder": "ASC",
                "limit": limit,
            },
        )
        return list(result or [])

    def get_active_problems(self, host_ids: list[str] | None = None) -> list[dict[str, Any]]:
        """Retrieve active Zabbix problems/events."""
        params: dict[str, Any] = {
            "output": ["eventid", "objectid", "clock", "name", "severity", "acknowledged"],
            "selectHosts": ["hostid", "host"],
            "recent": True,
            "sortfield": ["eventid"],
            "sortorder": "DESC",
        }
        if host_ids:
            params["hostids"] = host_ids
        result = self._rpc_call("problem.get", params)
        return list(result or [])

    def health_check(self) -> bool:
        """Check Zabbix API version endpoint without requiring auth."""
        try:
            version = self._rpc_call("apiinfo.version", {}, authenticated=False)
            return bool(version)
        except Exception as exc:
            logger.warning("zabbix_health_check_failed", error=str(exc))
            return False
