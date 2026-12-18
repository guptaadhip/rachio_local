"""Unit tests for Rachio Local security hardening, schemas, HTTP safety, and redaction."""
from __future__ import annotations

import asyncio
from datetime import date, datetime, timedelta, timezone
from email.utils import format_datetime
import json
from pathlib import Path
import sys
import types
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import voluptuous as vol
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPONENT_DIR = REPO_ROOT / "custom_components" / "rachio_local"


def _install_ha_stubs() -> None:
    """Install lightweight Home Assistant module stubs for standalone unit testing."""
    if "homeassistant" in sys.modules:
        return

    ha = types.ModuleType("homeassistant")
    ha.__path__ = []  # type: ignore[attr-defined]
    sys.modules["homeassistant"] = ha

    # homeassistant.const
    const_mod = types.ModuleType("homeassistant.const")
    const_mod.CONF_API_KEY = "api_key"
    const_mod.PERCENTAGE = "%"

    class Platform:
        SENSOR = "sensor"
        SWITCH = "switch"
        NUMBER = "number"
        BUTTON = "button"
        CALENDAR = "calendar"

    const_mod.Platform = Platform
    sys.modules["homeassistant.const"] = const_mod

    # homeassistant.core
    core_mod = types.ModuleType("homeassistant.core")
    core_mod.HomeAssistant = MagicMock
    core_mod.callback = lambda fn: fn
    sys.modules["homeassistant.core"] = core_mod

    # homeassistant.config_entries
    ce_mod = types.ModuleType("homeassistant.config_entries")
    ce_mod.ConfigEntry = MagicMock

    class ConfigFlow:
        def __init_subclass__(cls, **kwargs):
            super().__init_subclass__()

    ce_mod.ConfigFlow = ConfigFlow
    sys.modules["homeassistant.config_entries"] = ce_mod

    # homeassistant.data_entry_flow
    def_mod = types.ModuleType("homeassistant.data_entry_flow")
    def_mod.FlowResult = dict
    sys.modules["homeassistant.data_entry_flow"] = def_mod

    # homeassistant.util / dt
    util_mod = types.ModuleType("homeassistant.util")
    util_mod.__path__ = []  # type: ignore[attr-defined]
    dt_mod = types.ModuleType("homeassistant.util.dt")
    dt_mod.utcnow = lambda: datetime.now(timezone.utc)
    dt_mod.as_utc = lambda d: d.astimezone(timezone.utc) if d.tzinfo else d.replace(tzinfo=timezone.utc)
    dt_mod.parse_datetime = datetime.fromisoformat
    util_mod.dt = dt_mod
    sys.modules["homeassistant.util"] = util_mod
    sys.modules["homeassistant.util.dt"] = dt_mod

    # homeassistant.helpers
    helpers_mod = types.ModuleType("homeassistant.helpers")
    helpers_mod.__path__ = []  # type: ignore[attr-defined]
    sys.modules["homeassistant.helpers"] = helpers_mod

    aiohttp_client_mod = types.ModuleType("homeassistant.helpers.aiohttp_client")
    aiohttp_client_mod.async_get_clientsession = MagicMock()
    sys.modules["homeassistant.helpers.aiohttp_client"] = aiohttp_client_mod

    er_mod = types.ModuleType("homeassistant.helpers.entity_registry")
    er_mod.async_get = MagicMock()
    sys.modules["homeassistant.helpers.entity_registry"] = er_mod

    entity_mod = types.ModuleType("homeassistant.helpers.entity")

    class EntityCategory:
        CONFIG = "config"
        DIAGNOSTIC = "diagnostic"

    entity_mod.EntityCategory = EntityCategory
    sys.modules["homeassistant.helpers.entity"] = entity_mod

    ep_mod = types.ModuleType("homeassistant.helpers.entity_platform")
    ep_mod.AddEntitiesCallback = object
    ep_mod.async_get_current_platform = MagicMock()
    sys.modules["homeassistant.helpers.entity_platform"] = ep_mod

    restore_mod = types.ModuleType("homeassistant.helpers.restore_state")
    restore_mod.RestoreEntity = object
    sys.modules["homeassistant.helpers.restore_state"] = restore_mod

    storage_mod = types.ModuleType("homeassistant.helpers.storage")
    storage_mod.Store = MagicMock
    sys.modules["homeassistant.helpers.storage"] = storage_mod

    selector_mod = types.ModuleType("homeassistant.helpers.selector")

    class TextSelectorType:
        PASSWORD = "password"

    class TextSelectorConfig:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

    class TextSelector:
        def __init__(self, config):
            self.config = config

    selector_mod.TextSelector = TextSelector
    selector_mod.TextSelectorConfig = TextSelectorConfig
    selector_mod.TextSelectorType = TextSelectorType
    sys.modules["homeassistant.helpers.selector"] = selector_mod

    uc_mod = types.ModuleType("homeassistant.helpers.update_coordinator")

    class CoordinatorEntity:
        def __init__(self, coordinator):
            self.coordinator = coordinator

    uc_mod.CoordinatorEntity = CoordinatorEntity
    uc_mod.DataUpdateCoordinator = MagicMock
    sys.modules["homeassistant.helpers.update_coordinator"] = uc_mod

    # homeassistant.components
    comp_mod = types.ModuleType("homeassistant.components")
    comp_mod.__path__ = []  # type: ignore[attr-defined]
    sys.modules["homeassistant.components"] = comp_mod

    diag_mod = types.ModuleType("homeassistant.components.diagnostics")

    def _redact(data, to_redact):
        if isinstance(data, dict):
            return {
                k: "**REDACTED**" if k in to_redact else _redact(v, to_redact)
                for k, v in data.items()
            }
        if isinstance(data, list):
            return [_redact(item, to_redact) for item in data]
        return data

    diag_mod.async_redact_data = _redact
    sys.modules["homeassistant.components.diagnostics"] = diag_mod

    sensor_mod = types.ModuleType("homeassistant.components.sensor")
    sensor_mod.SensorEntity = object

    class SensorDeviceClass:
        TIMESTAMP = "timestamp"
        SIGNAL_STRENGTH = "signal_strength"
        ENUM = "enum"

    class SensorStateClass:
        TOTAL = "total"

    sensor_mod.SensorDeviceClass = SensorDeviceClass
    sensor_mod.SensorStateClass = SensorStateClass
    sys.modules["homeassistant.components.sensor"] = sensor_mod


_install_ha_stubs()
sys.path.insert(0, str(REPO_ROOT))

from custom_components.rachio_local import _handle_request  # noqa: E402
from custom_components.rachio_local.auth import RachioAuth  # noqa: E402
from custom_components.rachio_local.const import (  # noqa: E402
    DEFAULT_REQUEST_TIMEOUT,
    DOMAIN,
    MAX_RATE_LIMIT_SLEEP,
)
from custom_components.rachio_local.diagnostics import (  # noqa: E402
    TO_REDACT,
    async_get_config_entry_diagnostics,
)
from custom_components.rachio_local.schemas import (  # noqa: E402
    CREATE_PROGRAM_SCHEMA,
    ENABLE_DISABLE_PROGRAM_SCHEMA,
    UPDATE_PROGRAM_SCHEMA,
    parse_duration_seconds,
    parse_hhmm,
)
from custom_components.rachio_local.sensor import (  # noqa: E402
    RachioBaseStationConnectionSensor,
    RachioConnectionSensor,
    RachioDeviceStatusSensor,
)
from custom_components.rachio_local.utils import (  # noqa: E402
    async_http_session,
    encode_path_segment,
    get_request_timeout,
)


def test_manifest_and_services_integrity():
    manifest = json.loads((COMPONENT_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["domain"] == "rachio_local"
    assert manifest["requirements"] == []
    assert manifest["dependencies"] == []
    assert manifest["iot_class"] == "cloud_polling"

    services = yaml.safe_load((COMPONENT_DIR / "services.yaml").read_text(encoding="utf-8"))
    for service_name in ("turn_on", "turn_off", "enable_program", "disable_program", "create_program", "update_program"):
        assert service_name in services


def test_encode_path_segment_blocks_traversal_and_query_injection():
    assert encode_path_segment("abc-123") == "abc-123"
    encoded = encode_path_segment("../../person/other?admin=1#frag")
    assert "/" not in encoded
    assert "?" not in encoded
    assert "#" not in encoded


def test_request_timeout_is_bounded():
    timeout = get_request_timeout()
    assert timeout.total == DEFAULT_REQUEST_TIMEOUT
    assert timeout.total <= 30


def test_async_http_session_uses_ha_managed_session():
    fake_hass = object()
    fake_session = MagicMock()

    async def _run():
        with patch(
            "homeassistant.helpers.aiohttp_client.async_get_clientsession",
            return_value=fake_session,
        ) as mock_get:
            async with async_http_session(fake_hass) as session:
                assert session is fake_session
            mock_get.assert_called_once_with(fake_hass)

    asyncio.run(_run())


def test_service_schemas_accept_valid_and_reject_invalid():
    assert ENABLE_DISABLE_PROGRAM_SCHEMA({"program_id": "sensor.rachio_program_1"}) == {
        "program_id": "sensor.rachio_program_1"
    }
    with pytest.raises(vol.Invalid):
        ENABLE_DISABLE_PROGRAM_SCHEMA({"program_id": "not an entity!"})

    valid_create = CREATE_PROGRAM_SCHEMA(
        {
            "name": "Morning Lawn",
            "start_on_date": "2026-05-01",
            "end_on_date": date(2026, 9, 30),
            "days_of_week": ["Monday", "friday"],
            "run_1_start_time": "06:30",
            "valves": ["switch.front_valve"],
            "color": [0, 167, 225],
        }
    )
    assert valid_create["days_of_week"] == ["monday", "friday"]

    # Reject invalid day of week, out-of-range interval, invalid sun event, bad color, bad time
    with pytest.raises(vol.Invalid):
        CREATE_PROGRAM_SCHEMA({"name": "Bad", "start_on_date": "2026-05-01", "days_of_week": ["funday"]})
    with pytest.raises(vol.Invalid):
        CREATE_PROGRAM_SCHEMA({"name": "Bad", "start_on_date": "2026-05-01", "interval_days": 999})
    with pytest.raises(vol.Invalid):
        CREATE_PROGRAM_SCHEMA({"name": "Bad", "start_on_date": "2026-05-01", "run_1_sun_event": "MIDNIGHT"})
    with pytest.raises(vol.Invalid):
        UPDATE_PROGRAM_SCHEMA({"program_id": "sensor.prog_1", "color": "javascript:alert(1)"})
    with pytest.raises(vol.Invalid):
        UPDATE_PROGRAM_SCHEMA({"program_id": "sensor.prog_1", "run_1_start_time": "99:99"})


def test_safe_time_and_duration_parsers():
    assert parse_hhmm("06:15") == (6, 15)
    assert parse_hhmm("23:59:00") == (23, 59)
    with pytest.raises(vol.Invalid):
        parse_hhmm("abc:def")

    assert parse_duration_seconds("00:10:00") == 600
    assert parse_duration_seconds(300) == 300
    with pytest.raises(vol.Invalid):
        parse_duration_seconds(0)
    with pytest.raises(vol.Invalid):
        parse_duration_seconds(100000)


def test_sensors_do_not_expose_sensitive_attributes():
    handler = MagicMock()
    handler.device_id = "dev-1"
    handler.name = "Sprinkler"
    handler.model = "GENERATION3_8ZONE"
    handler.status = "ONLINE"
    handler.device_data = {
        "serialNumber": "VR123456",
        "macAddress": "AA:BB:CC:DD:EE:FF",
        "latitude": 37.7749,
        "longitude": -122.4194,
        "zip": "94107",
        "elevation": 10,
        "timeZone": "America/Los_Angeles",
        "webhooks": [{"url": "https://secret.example/hook?token=abc"}],
        "scheduleRules": [{"id": "s1"}],
        "flexScheduleRules": [],
        "baseStation": {
            "id": "bs-1",
            "name": "Hub",
            "serialNumber": "BS999",
            "macAddress": "11:22:33:44:55:66",
            "reportedState": {"connected": True},
        },
    }
    coordinator = MagicMock()

    sensitive_keys = {"serial_number", "mac_address", "latitude", "longitude", "zip", "webhooks"}
    for sensor_cls in (RachioDeviceStatusSensor, RachioConnectionSensor):
        attrs = sensor_cls(coordinator, handler).extra_state_attributes
        assert sensitive_keys.isdisjoint(attrs.keys())
        assert attrs["time_zone"] == "America/Los_Angeles"
        assert attrs["schedule_rules_count"] == 1

    bs_attrs = RachioBaseStationConnectionSensor(coordinator, handler).extra_state_attributes
    assert "serial_number" not in bs_attrs
    assert "mac_address" not in bs_attrs
    assert bs_attrs["connected"] is True


def test_diagnostics_redacts_secrets_and_pii():
    hass = MagicMock()
    entry = MagicMock()
    entry.entry_id = "entry-1"
    entry.title = "Rachio (test)"
    entry.data = {"api_key": "super-secret-bearer-token"}
    entry.options = {}

    handler = MagicMock()
    handler.name = "Sprinkler"
    handler.type = "CONTROLLER"
    handler.model = "GENERATION3_8ZONE"
    handler.status = "ONLINE"
    handler.zones = []
    handler.schedules = []
    handler.api_rate_limit = "1700"
    handler.api_rate_remaining = "1500"
    handler.api_rate_reset = "tomorrow"
    handler.device_data = {
        "serialNumber": "VR123456",
        "macAddress": "AA:BB:CC:DD:EE:FF",
        "latitude": 37.7749,
        "longitude": -122.4194,
        "zip": "94107",
        "webhooks": [{"url": "https://secret.example/hook"}],
        "status": "ONLINE",
    }
    hass.data = {DOMAIN: {"entry-1": {"num_devices": 1, "devices": {"dev-1": {"handler": handler}}}}}

    result = asyncio.run(async_get_config_entry_diagnostics(hass, entry))
    assert "api_key" in TO_REDACT
    assert result["entry"]["data"]["api_key"] == "**REDACTED**"
    dev_data = result["devices"]["dev-1"]["device_data"]
    for key in ("serialNumber", "macAddress", "latitude", "longitude", "zip", "webhooks"):
        assert dev_data[key] == "**REDACTED**"
    assert dev_data["status"] == "ONLINE"


def test_handle_request_caps_rate_limit_sleep():
    far_future = datetime.now(timezone.utc) + timedelta(hours=24)
    mock_resp = MagicMock()
    mock_resp.status = 429
    mock_resp.headers = {
        "X-RateLimit-Limit": "1700",
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Reset": format_datetime(far_future, usegmt=True),
    }

    mock_ctx = AsyncMock()
    mock_ctx.__aenter__.return_value = mock_resp
    mock_ctx.__aexit__.return_value = False

    mock_session = MagicMock()
    mock_session.request.return_value = mock_ctx

    async def _run():
        with patch("asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
            res = await _handle_request(mock_session, "GET", "https://api.rach.io/1/public/person/info", {})
            assert res is None
            mock_sleep.assert_awaited_once_with(float(MAX_RATE_LIMIT_SLEEP))

    asyncio.run(_run())


def test_auth_encodes_user_id_and_uses_bearer_header():
    auth = RachioAuth("tok-123")
    assert auth.headers == {"Authorization": "Bearer tok-123"}
    assert "tok-123" not in repr(auth.user_id)
