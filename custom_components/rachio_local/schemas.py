"""Voluptuous schemas and safe input parsers for Rachio Local services."""
from __future__ import annotations

from datetime import date as date_type
import re
from typing import Any

import voluptuous as vol

VALID_DAYS_OF_WEEK = {
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
}

VALID_SUN_EVENTS = {
    "BEFORE_RISE",
    "AFTER_RISE",
    "BEFORE_SET",
    "AFTER_SET",
}

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_ENTITY_ID_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
_DATE_STR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def validate_entity_id(value: Any) -> str:
    """Validate a Home Assistant entity_id string."""
    if not isinstance(value, str) or not _ENTITY_ID_RE.match(value):
        raise vol.Invalid(f"Invalid entity_id: {value!r}")
    return value


def validate_entity_id_list(value: Any) -> list[str]:
    """Validate a single entity_id or list of entity_ids."""
    if isinstance(value, str):
        return [validate_entity_id(value)]
    if isinstance(value, list) and value:
        return [validate_entity_id(item) for item in value]
    raise vol.Invalid("Expected a non-empty entity_id or list of entity_ids")


def validate_days_of_week(value: Any) -> list[str]:
    """Validate days_of_week list against allowed weekday names."""
    if not isinstance(value, list) or not value:
        raise vol.Invalid("days_of_week must be a non-empty list")
    validated: list[str] = []
    for day in value:
        if not isinstance(day, str) or day.lower() not in VALID_DAYS_OF_WEEK:
            raise vol.Invalid(f"Invalid day of week: {day!r}")
        validated.append(day.lower())
    return validated


def validate_color(value: Any) -> Any:
    """Validate a hex color (#RRGGBB) or 3-element RGB sequence (0-255)."""
    if isinstance(value, str):
        if not _HEX_COLOR_RE.match(value):
            raise vol.Invalid("Color string must be in #RRGGBB hex format")
        return value
    if isinstance(value, (list, tuple)) and len(value) == 3:
        rgb = []
        for channel in value:
            if not isinstance(channel, int) or isinstance(channel, bool) or not (0 <= channel <= 255):
                raise vol.Invalid("RGB color channels must be integers between 0 and 255")
            rgb.append(channel)
        return rgb
    raise vol.Invalid("Color must be #RRGGBB hex or [R, G, B]")


def validate_date_value(value: Any) -> Any:
    """Validate YYYY-MM-DD date string or datetime.date object."""
    if isinstance(value, date_type):
        return value
    if isinstance(value, str) and _DATE_STR_RE.match(value):
        year, month, day = (int(part) for part in value.split("-"))
        try:
            date_type(year, month, day)
        except ValueError as err:
            raise vol.Invalid(f"Invalid calendar date: {value!r}") from err
        return value
    raise vol.Invalid("Date must be YYYY-MM-DD or a date object")


def parse_hhmm(time_str: Any) -> tuple[int, int]:
    """Safely parse an HH:MM or HH:MM:SS time string into (hour, minute)."""
    if not isinstance(time_str, str) or ":" not in time_str:
        raise vol.Invalid(f"Invalid time format: {time_str!r} (expected HH:MM or HH:MM:SS)")
    parts = time_str.split(":")
    if len(parts) not in (2, 3):
        raise vol.Invalid(f"Invalid time format: {time_str!r}")
    try:
        hour = int(parts[0])
        minute = int(parts[1])
        second = int(parts[2]) if len(parts) == 3 else 0
    except ValueError as err:
        raise vol.Invalid(f"Non-numeric time component in {time_str!r}") from err
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        raise vol.Invalid(f"Time out of range: {time_str!r}")
    return hour, minute


def validate_time_string(value: Any) -> str:
    """Validate HH:MM or HH:MM:SS time string."""
    parse_hhmm(value)
    return str(value)


def parse_duration_seconds(value: Any, default: int = 300) -> int:
    """Safely parse a duration in seconds or HH:MM[:SS] string with bounds."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = int(value)
    elif isinstance(value, str) and ":" in value:
        parts = value.split(":")
        if len(parts) not in (2, 3):
            raise vol.Invalid(f"Invalid duration format: {value!r}")
        try:
            nums = [int(p) for p in parts]
        except ValueError as err:
            raise vol.Invalid(f"Non-numeric duration component in {value!r}") from err
        if len(nums) == 3:
            hours, minutes, secs = nums
            seconds = hours * 3600 + minutes * 60 + secs
        else:
            hours, minutes = nums
            seconds = hours * 3600 + minutes * 60
    elif value is None:
        return default
    else:
        raise vol.Invalid(f"Invalid duration value: {value!r}")

    if not (1 <= seconds <= 86400):
        raise vol.Invalid(f"Duration must be between 1 and 86400 seconds (got {seconds})")
    return seconds


def _run_fields(prefix: str) -> dict[Any, Any]:
    return {
        vol.Optional(f"{prefix}start_time"): validate_time_string,
        vol.Optional(f"{prefix}sun_event"): vol.In(VALID_SUN_EVENTS),
        vol.Optional(f"{prefix}sun_offset", default=0): vol.All(
            vol.Coerce(int), vol.Range(min=-120, max=120)
        ),
        vol.Optional(f"{prefix}run_concurrently", default=False): bool,
        vol.Optional(f"{prefix}cycle_and_soak", default=False): bool,
    }


ENABLE_DISABLE_PROGRAM_SCHEMA = vol.Schema(
    {
        vol.Required("program_id"): validate_entity_id,
    }
)

_COMMON_PROGRAM_FIELDS: dict[Any, Any] = {
    vol.Optional("rain_skip_enabled"): bool,
    vol.Optional("color"): validate_color,
    vol.Optional("days_of_week"): validate_days_of_week,
    vol.Optional("interval_days"): vol.All(vol.Coerce(int), vol.Range(min=1, max=30)),
    vol.Optional("valves"): validate_entity_id_list,
    vol.Optional("total_duration"): vol.Any(
        vol.All(vol.Coerce(int), vol.Range(min=1, max=86400)),
        validate_time_string,
    ),
    vol.Optional("valve_duration_1"): vol.Any(
        vol.All(vol.Coerce(int), vol.Range(min=1, max=86400)),
        validate_time_string,
    ),
    vol.Optional("valve_duration_2"): vol.Any(
        vol.All(vol.Coerce(int), vol.Range(min=1, max=86400)),
        validate_time_string,
    ),
    vol.Optional("valve_duration_3"): vol.Any(
        vol.All(vol.Coerce(int), vol.Range(min=1, max=86400)),
        validate_time_string,
    ),
    vol.Optional("valve_duration_4"): vol.Any(
        vol.All(vol.Coerce(int), vol.Range(min=1, max=86400)),
        validate_time_string,
    ),
    vol.Optional("runs"): vol.Any(list, dict),
    **_run_fields("run_1_"),
    **_run_fields("run_2_"),
    **_run_fields("run_3_"),
}

CREATE_PROGRAM_SCHEMA = vol.Schema(
    {
        vol.Required("name"): vol.All(str, vol.Length(min=1, max=120)),
        vol.Required("start_on_date"): validate_date_value,
        vol.Optional("end_on_date"): validate_date_value,
        **_COMMON_PROGRAM_FIELDS,
    }
)

UPDATE_PROGRAM_SCHEMA = vol.Schema(
    {
        vol.Required("program_id"): validate_entity_id,
        vol.Optional("enabled"): bool,
        vol.Optional("name"): vol.All(str, vol.Length(min=1, max=120)),
        **_COMMON_PROGRAM_FIELDS,
    }
)
