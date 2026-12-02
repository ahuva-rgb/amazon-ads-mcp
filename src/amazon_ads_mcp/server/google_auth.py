"""Google sign-in in front of the MCP endpoint (Gefen deployment).

Enabled only when GOOGLE_OAUTH_CLIENT_ID is set. Lets Claude (web, Chrome,
mobile) connect as a custom connector via standard MCP OAuth, while only
Google accounts listed in ALLOWED_GOOGLE_EMAILS are accepted.

Environment:
    GOOGLE_OAUTH_CLIENT_ID      Google OAuth client ID (Web application)
    GOOGLE_OAUTH_CLIENT_SECRET  Google OAuth client secret
    ALLOWED_GOOGLE_EMAILS       Comma-separated list of allowed emails (required)
    PUBLIC_BASE_URL             Public https URL of this server
                                (falls back to RENDER_EXTERNAL_URL)
    FASTMCP_JWT_SIGNING_KEY     Long random secret for signing session tokens
"""

from __future__ import annotations

import logging
import os

from fastmcp.server.auth.auth import AccessToken, TokenVerifier
from fastmcp.server.auth.providers.google import GoogleProvider

logger = logging.getLogger(__name__)

GOOGLE_REDIRECT_PATH = "/google/callback"


class EmailAllowlistVerifier(TokenVerifier):
    """Wraps Google's token verifier and rejects accounts not on the allowlist."""

    def __init__(self, inner: TokenVerifier, allowed_emails: set[str]):
        super().__init__(required_scopes=inner.required_scopes)
        self._inner = inner
        self._allowed = allowed_emails

    async def verify_token(self, token: str) -> AccessToken | None:
        result = await self._inner.verify_token(token)
        if result is None:
            return None
        claims = result.claims or {}
        email = str(claims.get("email") or "").strip().lower()
        verified = claims.get("email_verified")
        if verified in (True, "true", "True") and email in self._allowed:
            return result
        logger.warning("Rejected Google account that is not on ALLOWED_GOOGLE_EMAILS")
        return None


def _required(name: str) -> str:
    value = (os.getenv(name) or "").strip()
    if not value:
        raise RuntimeError(f"{name} must be set when GOOGLE_OAUTH_CLIENT_ID is set")
    return value


def build_google_auth() -> GoogleProvider | None:
    client_id = (os.getenv("GOOGLE_OAUTH_CLIENT_ID") or "").strip()
    if not client_id:
        return None

    client_secret = _required("GOOGLE_OAUTH_CLIENT_SECRET")
    jwt_key = _required("FASTMCP_JWT_SIGNING_KEY")
    if len(jwt_key) < 32:
        raise RuntimeError("FASTMCP_JWT_SIGNING_KEY must be at least 32 characters")

    allowed = {
        e.strip().lower()
        for e in _required("ALLOWED_GOOGLE_EMAILS").split(",")
        if e.strip()
    }
    if not allowed:
        raise RuntimeError("ALLOWED_GOOGLE_EMAILS must list at least one email")

    base_url = (
        os.getenv("PUBLIC_BASE_URL") or os.getenv("RENDER_EXTERNAL_URL") or ""
    ).strip().rstrip("/")
    if not base_url.startswith("https://"):
        raise RuntimeError("PUBLIC_BASE_URL (or RENDER_EXTERNAL_URL) must be an https URL")

    provider = GoogleProvider(
        client_id=client_id,
        client_secret=client_secret,
        base_url=base_url,
        redirect_path=GOOGLE_REDIRECT_PATH,
        required_scopes=["openid", "email"],
        jwt_signing_key=jwt_key,
    )
    provider._token_validator = EmailAllowlistVerifier(
        provider._token_validator, allowed
    )
    logger.info(
        "Google sign-in enabled for the MCP endpoint (%d allowed account(s))",
        len(allowed),
    )
    return provider
