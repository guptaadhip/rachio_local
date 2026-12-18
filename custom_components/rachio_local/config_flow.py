"""Config flow for Rachio Local integration."""
from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol
from aiohttp import ClientResponseError
from homeassistant import config_entries
from homeassistant.const import CONF_API_KEY
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResult
from homeassistant.helpers.selector import (
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .auth import RachioAuth
from .const import DEFAULT_NAME, DOMAIN

_LOGGER = logging.getLogger(__name__)


class InvalidAuthError(Exception):
    """Error to indicate there is invalid auth."""


class RateLimitError(Exception):
    """Error to indicate the Rachio API rate limit was hit."""


API_KEY_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_API_KEY): TextSelector(
            TextSelectorConfig(type=TextSelectorType.PASSWORD)
        ),
    }
)


async def validate_input(hass: HomeAssistant, data: dict[str, Any]) -> dict[str, Any]:
    """Validate the user input allows us to connect."""
    api_key = data[CONF_API_KEY].strip()
    if not api_key:
        raise InvalidAuthError("Empty API key")

    auth = RachioAuth(api_key, hass=hass)
    try:
        user_info = await auth.async_get_user_info()
        return {
            "title": f"Rachio ({user_info.get('username', DEFAULT_NAME)})",
            "user_id": user_info.get("id"),
            "api_key": api_key,
        }
    except ClientResponseError as err:
        if err.status in (401, 403):
            _LOGGER.warning("Authentication failed against Rachio API (HTTP %s)", err.status)
            raise InvalidAuthError("Invalid API key") from err
        if err.status == 429:
            _LOGGER.error(
                "Rate limited by Rachio API - please wait a few minutes and try again"
            )
            raise RateLimitError("Rate limited") from err
        _LOGGER.error("Rachio API returned HTTP %s during validation", err.status)
        raise
    except Exception as err:
        _LOGGER.error("Failed to connect to Rachio: %s", type(err).__name__)
        raise


class RachioConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Rachio Local."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}

        if user_input is not None:
            try:
                info = await validate_input(self.hass, user_input)
                if info.get("user_id"):
                    await self.async_set_unique_id(str(info["user_id"]))
                    self._abort_if_unique_id_configured()
                return self.async_create_entry(
                    title=info["title"],
                    data={CONF_API_KEY: info["api_key"]},
                )
            except InvalidAuthError:
                errors["base"] = "invalid_auth"
            except RateLimitError:
                errors["base"] = "rate_limit"
            except Exception:
                errors["base"] = "cannot_connect"
                _LOGGER.debug("API key validation failed for Rachio connection", exc_info=True)

        return self.async_show_form(
            step_id="user",
            data_schema=API_KEY_SCHEMA,
            errors=errors,
        )

    async def async_step_reauth(
        self, entry_data: dict[str, Any]
    ) -> FlowResult:
        """Handle reauthentication when the API key is rejected."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Confirm reauthentication with a new Rachio API key."""
        errors: dict[str, str] = {}

        if user_input is not None:
            try:
                info = await validate_input(self.hass, user_input)
                entry = self.hass.config_entries.async_get_entry(
                    self.context["entry_id"]
                )
                if entry is not None:
                    self.hass.config_entries.async_update_entry(
                        entry, data={**entry.data, CONF_API_KEY: info["api_key"]}
                    )
                    await self.hass.config_entries.async_reload(entry.entry_id)
                return self.async_abort(reason="reauth_successful")
            except InvalidAuthError:
                errors["base"] = "invalid_auth"
            except RateLimitError:
                errors["base"] = "rate_limit"
            except Exception:
                errors["base"] = "cannot_connect"

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=API_KEY_SCHEMA,
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Allow rotating the Rachio API key from the UI."""
        errors: dict[str, str] = {}

        if user_input is not None:
            try:
                info = await validate_input(self.hass, user_input)
                entry = self.hass.config_entries.async_get_entry(
                    self.context["entry_id"]
                )
                if entry is not None:
                    self.hass.config_entries.async_update_entry(
                        entry, data={**entry.data, CONF_API_KEY: info["api_key"]}
                    )
                    await self.hass.config_entries.async_reload(entry.entry_id)
                return self.async_abort(reason="reconfigure_successful")
            except InvalidAuthError:
                errors["base"] = "invalid_auth"
            except RateLimitError:
                errors["base"] = "rate_limit"
            except Exception:
                errors["base"] = "cannot_connect"

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=API_KEY_SCHEMA,
            errors=errors,
        )
