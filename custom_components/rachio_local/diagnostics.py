"""Diagnostics support for Rachio Local with automatic secret redaction."""
from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_API_KEY
from homeassistant.core import HomeAssistant

from .const import DOMAIN

TO_REDACT = {
    CONF_API_KEY,
    "api_key",
    "Authorization",
    "headers",
    "serialNumber",
    "serial_number",
    "macAddress",
    "mac_address",
    "latitude",
    "longitude",
    "zip",
    "webhooks",
    "user_id",
}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: ConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry with sensitive fields redacted."""
    entry_data = hass.data.get(DOMAIN, {}).get(entry.entry_id, {})
    devices_summary: dict[str, Any] = {}

    for device_id, device_info in entry_data.get("devices", {}).items():
        handler = device_info.get("handler")
        if handler is None:
            continue
        devices_summary[device_id] = {
            "name": getattr(handler, "name", None),
            "type": getattr(handler, "type", None),
            "model": getattr(handler, "model", None),
            "status": getattr(handler, "status", None),
            "zone_count": len(getattr(handler, "zones", [])),
            "schedule_count": len(getattr(handler, "schedules", [])),
            "api_rate_limit": getattr(handler, "api_rate_limit", None),
            "api_rate_remaining": getattr(handler, "api_rate_remaining", None),
            "api_rate_reset": getattr(handler, "api_rate_reset", None),
            "device_data": getattr(handler, "device_data", {}),
        }

    return async_redact_data(
        {
            "entry": {
                "entry_id": entry.entry_id,
                "title": entry.title,
                "data": dict(entry.data),
                "options": dict(entry.options),
            },
            "num_devices": entry_data.get("num_devices", 0),
            "devices": devices_summary,
        },
        TO_REDACT,
    )
