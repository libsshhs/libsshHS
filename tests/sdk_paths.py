"""Locate the role SDK for the version under test."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "werkzeuge"))
import m0
from m1_test import generate

__all__ = ["current_sdk", "generate", "m0"]


def current_sdk(folder):
    return m0.ROOT / folder / "paket" / m0.sdk_milestone(m0.source_version())
