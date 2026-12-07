import json
import re
from pathlib import Path

from selsudo import __version__

ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_matches_package():
    # No tomllib: el9 has Python 3.9.
    m = re.search(r'^version = "([^"]+)"$', (ROOT / "pyproject.toml").read_text(), re.MULTILINE)
    assert m and m.group(1) == __version__


def test_puppet_module_matches_package():
    meta = json.loads((ROOT / "puppet/selsudo/metadata.json").read_text())
    assert meta["version"] == __version__
