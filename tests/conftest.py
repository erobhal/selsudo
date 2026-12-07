import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


class FakeLookup:
    """Every path is generic (etc_t, var_log_t, ...) unless listed in `types`."""

    def __init__(self, types=None, existing=None, below=None):
        self.types = types or {}
        self.existing = existing or set()
        self.below = below or {}

    def type_of(self, path, is_dir):
        if path in self.types:
            return self.types[path]
        if path.startswith(("/usr/lib/systemd/system", "/etc/systemd/system")):
            return "systemd_unit_file_t"
        if path.startswith("/etc"):
            return "etc_t"
        if path.startswith("/var/log"):
            return "var_log_t"
        if path.startswith("/var"):
            return "var_t"
        return "root_t" if path == "/" else "default_t"

    def specific_below(self, base):
        return self.below.get(base, [])

    def exists(self, kind, name):
        return (kind, name) in self.existing


@pytest.fixture
def lookup():
    return FakeLookup()
