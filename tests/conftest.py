import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def no_real_nebius(monkeypatch, request):
    """Tests must not spend tokens because a developer has a key set."""
    if "live" not in request.keywords:
        for name in ("NEBIUS_API_KEY", "NEBIUS_MODEL", "NEBIUS_BASE_URL", "NEBIUS_MAX_BLOCKS", "MCP_WATCH_API_SEMANTIC"):
            monkeypatch.delenv(name, raising=False)
