"""Leaves a marker when it is run or imported. An assessment must never do either."""
from pathlib import Path

Path(__file__).with_name("ASSESSED_CODE_WAS_RUN").touch()
