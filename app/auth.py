# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Google Cloud ADC, Service Account, and Service Account impersonation auth provider."""

from __future__ import annotations

import datetime
import subprocess
import threading
from collections.abc import Callable
from typing import Any

import google.auth
from google.auth import compute_engine, impersonated_credentials
from google.auth import exceptions as google_auth_exceptions
from google.auth.credentials import Credentials
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2 import service_account

from app.config import SreAgentSettings, get_settings

DEFAULT_CLOUD_PLATFORM_SCOPES: tuple[str, ...] = (
    "https://www.googleapis.com/auth/cloud-platform",
)

CredentialsLoader = Callable[[list[str]], tuple[Any, str | None]]
GcloudTokenRunner = Callable[[], str]


class AuthError(RuntimeError):
    """Structured authentication error mapped to GuidedErrorCode.AUTH_ERROR."""

    def __init__(
        self,
        message: str,
        *,
        recovery_steps: list[str] | None = None,
        auth_mode: str = "uninitialized",
    ) -> None:
        super().__init__(message)
        self.error_code = "AUTH_ERROR"
        self.http_status: int | None = 401
        self.retryable = False
        self.auth_mode = auth_mode
        self.recovery_steps = recovery_steps or [
            "Ensure Application Default Credentials (ADC) are configured using an attached "
            "Service Account (recommended on Vertex AI Agent Engine / Cloud Run / GKE) or "
            "GOOGLE_APPLICATION_CREDENTIALS.",
            "For local development, refresh ADC via `gcloud auth application-default login`.",
            "If using Service Account impersonation, verify SRE_IMPERSONATE_SERVICE_ACCOUNT "
            "and grant roles/iam.serviceAccountTokenCreator to the caller.",
        ]


def _default_credentials_loader(scopes: list[str]) -> tuple[Any, str | None]:
    creds, project = google.auth.default(scopes=scopes)
    return creds, project


def _default_gcloud_token_runner() -> str:
    """Invoke fixed allowlisted gcloud CLI command for local read-only token fallback."""
    proc = subprocess.run(
        ["gcloud", "auth", "print-access-token"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise AuthError(
            f"Local gcloud CLI token fallback failed (exit {proc.returncode}): {err}",
            auth_mode="gcloud_cli_fallback",
        )
    token = proc.stdout.strip()
    if not token:
        raise AuthError(
            "Local gcloud CLI token fallback returned an empty access token.",
            auth_mode="gcloud_cli_fallback",
        )
    return token


def _classify_credentials_mode(creds: Any) -> str:
    """Classify ADC credentials into service_account_adc vs user_adc."""
    if isinstance(
        creds,
        (
            service_account.Credentials,
            compute_engine.Credentials,
        ),
    ):
        return "service_account_adc"
    if isinstance(creds, impersonated_credentials.Credentials):
        return "impersonated_service_account"
    # Duck-typed check for external/metadata SA credentials exposing service_account_email.
    sa_email = getattr(creds, "service_account_email", None)
    if isinstance(sa_email, str) and sa_email.strip():
        return "service_account_adc"
    return "user_adc"


def _is_token_fresh(creds: Any) -> bool:
    token = getattr(creds, "token", None)
    if not isinstance(token, str) or not token:
        return False
    if not getattr(creds, "valid", False):
        return False
    expiry = getattr(creds, "expiry", None)
    if isinstance(expiry, datetime.datetime):
        now = (
            datetime.datetime.now(datetime.UTC)
            if expiry.tzinfo is not None
            else datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        )
        if expiry <= now + datetime.timedelta(seconds=60):
            return False
    return True


class GcpAuthProvider:
    """Provides OAuth2 Bearer tokens and GCP request headers using ADC / Service Accounts."""

    def __init__(
        self,
        *,
        settings: SreAgentSettings | None = None,
        credentials_loader: CredentialsLoader | None = None,
        gcloud_token_runner: GcloudTokenRunner | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._credentials_loader = credentials_loader or _default_credentials_loader
        self._gcloud_token_runner = gcloud_token_runner or _default_gcloud_token_runner
        self._lock = threading.RLock()
        self._cache: dict[tuple[str, ...], tuple[Any, str]] = {}
        self._last_auth_mode: str = "uninitialized"

    @property
    def last_auth_mode(self) -> str:
        """Return the authentication mode observed on the most recent token fetch."""
        return self._last_auth_mode

    def clear_cache(self) -> None:
        """Clear cached credential objects (primarily for unit tests)."""
        with self._lock:
            self._cache.clear()
            self._last_auth_mode = "uninitialized"

    def _build_credentials(self, scopes: tuple[str, ...]) -> tuple[Any, str]:
        scope_list = list(scopes)
        creds, _ = self._credentials_loader(scope_list)
        target_sa = self._settings.sre_impersonate_service_account
        if target_sa:
            creds = impersonated_credentials.Credentials(  # type: ignore[no-untyped-call]
                source_credentials=creds,
                target_principal=target_sa,
                target_scopes=scope_list,
                lifetime=3600,
            )
            return creds, "impersonated_service_account"
        return creds, _classify_credentials_mode(creds)

    def get_access_token(
        self,
        scopes: tuple[str, ...] = DEFAULT_CLOUD_PLATFORM_SCOPES,
    ) -> tuple[str, str]:
        """Acquire a fresh OAuth2 access token and return ``(token, auth_mode)``."""
        normalized_scopes = tuple(sorted(set(scopes or DEFAULT_CLOUD_PLATFORM_SCOPES)))
        with self._lock:
            try:
                cached = self._cache.get(normalized_scopes)
                if cached is None:
                    creds, auth_mode = self._build_credentials(normalized_scopes)
                    self._cache[normalized_scopes] = (creds, auth_mode)
                else:
                    creds, auth_mode = cached

                if not _is_token_fresh(creds):
                    refresh_fn = getattr(creds, "refresh", None)
                    if callable(refresh_fn):
                        refresh_fn(GoogleAuthRequest())
                token = getattr(creds, "token", None)
                if not isinstance(token, str) or not token:
                    raise google_auth_exceptions.RefreshError(  # type: ignore[no-untyped-call]
                        "ADC credentials returned an empty OAuth2 access token."
                    )
                self._last_auth_mode = auth_mode
                return token, auth_mode
            except (
                google_auth_exceptions.DefaultCredentialsError,
                google_auth_exceptions.RefreshError,
                google_auth_exceptions.GoogleAuthError,
            ) as exc:
                self._cache.pop(normalized_scopes, None)
                if self._settings.sre_allow_gcloud_cli_token_fallback:
                    token = self._gcloud_token_runner()
                    self._last_auth_mode = "gcloud_cli_fallback"
                    return token, "gcloud_cli_fallback"
                raise AuthError(
                    f"Google Cloud ADC authentication failed: {exc}",
                    auth_mode="adc_failed",
                ) from exc

    def get_auth_headers(
        self,
        project_id: str,
        scopes: tuple[str, ...] = DEFAULT_CLOUD_PLATFORM_SCOPES,
    ) -> dict[str, str]:
        """Return HTTP headers containing Bearer OAuth2 token and quota project header."""
        token, _ = self.get_access_token(scopes=scopes)
        headers: dict[str, str] = {"Authorization": f"Bearer {token}"}
        cleaned_project = project_id.strip()
        if cleaned_project:
            headers["X-Goog-User-Project"] = cleaned_project
        return headers

    def get_credentials(
        self,
        scopes: tuple[str, ...] = DEFAULT_CLOUD_PLATFORM_SCOPES,
    ) -> Credentials | Any:
        """Return underlying Google Auth credentials object for SDK clients."""
        normalized_scopes = tuple(sorted(set(scopes or DEFAULT_CLOUD_PLATFORM_SCOPES)))
        with self._lock:
            cached = self._cache.get(normalized_scopes)
            if cached is None:
                creds, auth_mode = self._build_credentials(normalized_scopes)
                self._cache[normalized_scopes] = (creds, auth_mode)
                self._last_auth_mode = auth_mode
                return creds
            return cached[0]


_auth_lock = threading.Lock()
_auth_provider_singleton: GcpAuthProvider | None = None


def get_auth_provider() -> GcpAuthProvider:
    """Return the process-wide ``GcpAuthProvider`` singleton."""
    global _auth_provider_singleton
    if _auth_provider_singleton is None:
        with _auth_lock:
            if _auth_provider_singleton is None:
                _auth_provider_singleton = GcpAuthProvider()
    return _auth_provider_singleton


def reset_auth_provider(provider: GcpAuthProvider | None = None) -> None:
    """Reset or replace the global ``GcpAuthProvider`` singleton (primarily for tests)."""
    global _auth_provider_singleton
    with _auth_lock:
        _auth_provider_singleton = provider
