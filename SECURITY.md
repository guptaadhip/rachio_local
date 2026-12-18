# Security Policy

## Reporting a Vulnerability

If you discover a security issue in this fork, please open a private security advisory on GitHub or report it responsibly without posting live API keys, device serial numbers, MAC addresses, or webhook URLs.

## Security Design Principles

- **Outbound-only HTTPS polling:** Home Assistant never needs to be exposed to inbound internet traffic or webhooks.
- **Zero third-party PyPI dependencies:** `manifest.json` keeps `"requirements": []`.
- **Managed HTTP sessions & bounded timeouts:** All API calls use Home Assistant's managed `aiohttp` session (`async_get_clientsession`) with explicit request timeouts and URL-encoded path segments.
- **Secret & PII hygiene:** API keys are masked in the config flow UI, never logged, and sensitive metadata (`webhooks`, GPS coordinates, serial numbers, MAC addresses) is excluded from entity state attributes and redacted in `diagnostics.py`.
