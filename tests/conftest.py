from __future__ import annotations

import pytest

from ratscan.config import Config, IntegrationConfig


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    home = tmp_path / "ratscan-home"
    home.mkdir()
    monkeypatch.setenv("RATSCAN_HOME", str(home))
    monkeypatch.delenv("RATSCAN_CONFIG", raising=False)
    monkeypatch.delenv("RATSCAN_HISTORY_DB", raising=False)
    return home


@pytest.fixture
def base_config() -> Config:
    return Config(
        history_enabled=False,
        integrations=IntegrationConfig(clamav_enabled=False, yara_enabled=False),
    )


@pytest.fixture
def engine(base_config: Config):
    from ratscan.engine import ScanEngine

    return ScanEngine(base_config)
