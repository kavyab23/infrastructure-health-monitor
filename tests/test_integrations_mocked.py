"""Mocked HTTP API integration tests for Zabbix and Graylog clients."""

from __future__ import annotations

import httpx
import respx

from backend.app.collectors.service import CollectionService
from backend.app.core.config import Settings
from backend.app.database.repository import MonitoringRepository
from backend.app.integrations.graylog_client import GraylogClient
from backend.app.integrations.zabbix_client import ZabbixClient


@respx.mock
def test_zabbix_and_graylog_live_collection_mocked(
    test_settings: Settings,
    db_repo: MonitoringRepository,
    monkeypatch,
):
    monkeypatch.setattr(test_settings, "data_source_mode", "live")

    # Mock Zabbix JSON-RPC endpoints
    def zabbix_handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.content.decode("utf-8"))
        method = body["method"]
        if method == "apiinfo.version":
            return httpx.Response(200, json={"jsonrpc": "2.0", "result": "7.0.0", "id": body["id"]})
        if method == "host.get":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "result": [
                        {
                            "hostid": "2001",
                            "host": "linux-live-01",
                            "inventory": {"os_full": "Ubuntu 24.04 LTS"},
                            "interfaces": [{"ip": "10.0.0.10"}],
                        }
                    ],
                    "id": body["id"],
                },
            )
        if method == "item.get":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "result": [
                        {"itemid": "1", "hostid": "2001", "key_": "agent.ping", "lastvalue": "1", "lastclock": "1796900000"},
                        {"itemid": "2", "hostid": "2001", "key_": "system.cpu.util", "lastvalue": "88.5", "lastclock": "1796900000"},
                        {"itemid": "3", "hostid": "2001", "key_": "vfs.fs.size[/,pused]", "lastvalue": "87.0", "lastclock": "1796900000"},
                    ],
                    "id": body["id"],
                },
            )
        return httpx.Response(200, json={"jsonrpc": "2.0", "result": [], "id": body["id"]})

    respx.post(test_settings.zabbix_url).mock(side_effect=zabbix_handler)

    respx.get(f"{test_settings.graylog_url}/search/universal/absolute").mock(
        return_value=httpx.Response(
            200,
            json={
                "messages": [
                    {
                        "message": {
                            "source": "linux-live-01",
                            "syslog_program": "systemd",
                            "level": 3,
                            "message": "nginx.service failed to start",
                            "timestamp": "2026-12-10T08:00:00.000Z",
                        }
                    }
                ]
            },
        )
    )

    with ZabbixClient(test_settings) as zbx, GraylogClient(test_settings) as glg:
        assert zbx.health_check() is True
        service = CollectionService(
            settings=test_settings,
            repo=db_repo,
            zabbix_client=zbx,
            graylog_client=glg,
        )
        summary = service.collect_all()

    assert summary["mode"] == "live"
    assert summary["servers"] == 1
    assert summary["metrics_saved"] == 1
    assert summary["logs_saved"] == 1

    srv = db_repo.get_server_by_hostname("linux-live-01")
    assert srv is not None
    assert srv.os_type == "linux"
    latest = db_repo.get_latest_metric("linux-live-01")
    assert latest is not None
    assert latest.disk_usage_pct == 87.0


@respx.mock
def test_zabbix_retries_on_transient_timeout(test_settings: Settings):
    route = respx.post(test_settings.zabbix_url).mock(
        side_effect=[
            httpx.ReadTimeout("timeout 1"),
            httpx.Response(200, json={"jsonrpc": "2.0", "result": "7.0.0", "id": 1}),
        ]
    )
    with ZabbixClient(test_settings) as zbx:
        assert zbx.health_check() is True
    assert route.call_count == 2
