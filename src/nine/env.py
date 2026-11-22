"""Settings from the environment.

Every setting is read as ``NINE_<NAME>``: ``nine.env.get("ISSUER")`` returns ``NINE_ISSUER``.
Empty values count as unset.

========================== =========================================================
``NINE_ISSUER``            Your tenant, e.g. ``https://acme.9in.io`` or your login domain
``NINE_CLIENT_ID``         Application (client) ID
``NINE_CLIENT_SECRET``     Confidential applications, the Management API, introspection
``NINE_REDIRECT_URI``      Callback URL registered for the application
``NINE_AUDIENCE``          API identifier to request access tokens for (and to verify)
``NINE_ADAPTER_SECRET``    Adapter (Connections → User database) signing secret
``NINE_WEBHOOK_SECRET``    Webhook endpoint signing secret
``NINE_ALLOW_INSECURE_ISSUER``  ``true`` to accept a plain-http issuer (development only)
========================== =========================================================
"""

from __future__ import annotations

import os

__all__ = ["get", "get_bool", "get_list", "name"]

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def name(setting: str) -> str:
    """The environment variable of a setting: ``"ISSUER"`` → ``"NINE_ISSUER"``."""
    setting = setting.strip().upper()
    return setting if setting.startswith("NINE_") else "NINE_" + setting


def get(setting: str, default: str | None = None) -> str | None:
    """The value of ``NINE_<setting>``, or ``default`` when it is unset or empty.

    ``setting`` may be given with or without the prefix: ``get("ISSUER")`` and
    ``get("NINE_ISSUER")`` are the same.
    """
    value = os.environ.get(name(setting))
    if value is None or value.strip() == "":
        return default
    return value.strip()


def get_bool(setting: str, default: bool = False) -> bool:
    """``NINE_<setting>`` as a boolean (``1/true/yes/on`` or ``0/false/no/off``)."""
    value = get(setting)
    if value is None:
        return default
    lowered = value.lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    return default


def get_list(setting: str) -> list[str]:
    """``NINE_<setting>`` split on commas (several secrets while you rotate them)."""
    value = get(setting)
    if value is None:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]
