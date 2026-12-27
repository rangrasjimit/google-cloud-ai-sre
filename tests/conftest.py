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

"""Root pytest configuration ensuring isolated temporary state outside the repo."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from pathlib import Path

import pytest

_SESSION_TEMP_STATE_DIR: Path | None = None


def _ensure_isolated_state_dir() -> None:
    """Redirect SRE_STATE_DIR immediately at import time before any app.* module loads."""
    global _SESSION_TEMP_STATE_DIR
    if not os.environ.get("SRE_STATE_DIR"):
        _SESSION_TEMP_STATE_DIR = Path(tempfile.mkdtemp(prefix="sre_pytest_state_"))
        os.environ["SRE_STATE_DIR"] = str(_SESSION_TEMP_STATE_DIR)
    os.environ.setdefault("SRE_READ_ONLY_MODE", "true")
    os.environ.setdefault("SRE_ALLOW_GCLOUD_CLI_TOKEN_FALLBACK", "false")


def _cleanup_isolated_state_dir() -> None:
    try:
        from app.memory.store import reset_memory_store

        reset_memory_store(None)
    except Exception:
        pass
    if _SESSION_TEMP_STATE_DIR is not None and _SESSION_TEMP_STATE_DIR.exists():
        shutil.rmtree(_SESSION_TEMP_STATE_DIR, ignore_errors=True)


_ensure_isolated_state_dir()
atexit.register(_cleanup_isolated_state_dir)


def pytest_configure(config: pytest.Config) -> None:
    """Ensure isolated state directory is configured for the pytest session."""
    _ = config
    _ensure_isolated_state_dir()


def pytest_unconfigure(config: pytest.Config) -> None:
    """Close shared SQLite handles and delete the temporary session state directory."""
    _ = config
    _cleanup_isolated_state_dir()
