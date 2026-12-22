from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


@pytest.fixture
def sample_path():
    def _sample(name: str) -> Path:
        return SAMPLES / name

    return _sample


@pytest.fixture
def clean_eml() -> Path:
    return SAMPLES / "clean_legitimate.eml"


@pytest.fixture
def spoofed_eml() -> Path:
    return SAMPLES / "spoofed_phish.eml"


@pytest.fixture
def delayed_eml() -> Path:
    return SAMPLES / "delayed_relay.eml"
