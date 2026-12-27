"""Has the name of a standard module, to catch a script that imports from the assessed repo."""
from pathlib import Path

Path(__file__).with_name("ASSESSED_CODE_WAS_RUN").touch()
