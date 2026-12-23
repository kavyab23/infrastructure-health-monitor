"""Graylog REST API client with retries, timeouts, and structured logging."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from backend.app.core.config import Settings
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class GraylogAPIError(RuntimeError):
    """Raised when Graylog returns an HTTP error or invalid configuration."""


class GraylogClient:
    """Secure Graylog REST API client for Linux Filebeat and Windows Winlogbeat logs."""

    def __init__(self, settings: Settings, http_client: httpx.Client | None = None) -> None:
        self.settings = settings
        self.base_url = settings.graylog_url.rstrip("/")
        self._owns_client = http_client is None
        self.client = http_client or httpx.Client(
            timeout=settings.graylog_timeout_seconds,
            verify=settings.graylog_verify_ssl,
        )

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> GraylogClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _auth_tuple(self) -> tuple[str, str]:
        if self.settings.graylog_api_token:
            return (self.settings.graylog_api_token, "token")
        if self.settings.graylog_username and self.settings.graylog_password:
            return (self.settings.graylog_username, self.settings.graylog_password)
        raise GraylogAPIError(
            "Graylog credentials missing: configure GRAYLOG_API_TOKEN or GRAYLOG_USERNAME/GRAYLOG_PASSWORD."
        )

    @retry(
        retry=retry_if_exception_type((httpx.TransportError, httpx.TimeoutException)),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=0.5, min=0.5, max=4),
        reraise=True,
    )
    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        headers = {"Accept": "application/json", "X-Requested-By": "infra-health-monitor"}
        response = self.client.get(
            f"{self.base_url}/{path.lstrip('/')}",
            params=params,
            headers=headers,
            auth=self._auth_tuple(),
        )
        if response.status_code >= 400:
            logger.error("graylog_api_error", path=path, status_code=response.status_code)
            raise GraylogAPIError(f"Graylog API {response.status_code}: {response.text[:300]}")
        return dict(response.json())

    def search_logs(
        self,
        *,
        query: str = "level:<=4 OR winlog_level:(Error OR Critical OR Warning)",
        hours: int = 24,
        offset_hours: int = 0,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Query Graylog absolute time range for errors and warnings across Linux and Windows."""
        end_dt = datetime.now(timezone.utc) - timedelta(hours=offset_hours)
        start_dt = end_dt - timedelta(hours=hours)
        data = self._get(
            "/search/universal/absolute",
            params={
                "query": query,
                "from": start_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "to": end_dt.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "limit": limit,
                "fields": "timestamp,source,gl2_source_input,level,winlog_level,winlog_event_id,winlog_channel,syslog_program,collector_node_id,message",
            },
        )
        messages = data.get("messages", [])
        return [item.get("message", item) for item in messages]

    def health_check(self) -> bool:
        """Check Graylog cluster/system status."""
        try:
            data = self._get("/system/lbstatus")
            return bool(data)
        except Exception:
            try:
                response = self.client.get(
                    f"{self.base_url}/system/cluster/nodes",
                    headers={"Accept": "application/json"},
                    auth=self._auth_tuple(),
                )
                return response.status_code == 200
            except Exception as exc:
                logger.warning("graylog_health_check_failed", error=str(exc))
                return False
