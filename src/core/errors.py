"""Typed errors for the integration core."""

from __future__ import annotations


class ConfigurationError(Exception):
    """Required configuration (e.g. the API token) is missing or invalid.

    The message must never include the token value or any prefix of it.
    """
