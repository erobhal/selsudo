"""selsudo lint: what only shows across role files, before anything reaches a server.

`selsudo generate` checks each role file on its own. Some mistakes need all of them at once: two role
files with the same `name`, or a group, role name or relabeled path in two of them. On a server they stop
the Puppet run of every target (two mappings for one group, two file context rules for one path).

Groups and role names come from the role files, so lint runs anywhere PyYAML does, without a build
container. Which paths are relabeled only the build knows: pass the check files `generate` wrote
(`--check out/el9/check`) to compare those too.

Output: roles.list, one line "<name> present|absent" per role file, which `selsudo::site` declares.

With --resolve-groups it also warns about groups the host's name service does not know (a group missing
from LDAP), on a host that sees the same directory as the servers.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from selsudo.model import ProblemsError


@dataclass
class Entry:
    name: str                      # the role file's `name`; its module is selsudo_<name>
    source: str                    # the role file, for messages
    groups: list[str]
    roles: list[str]
    relabel: list[str] = field(default_factory=list)


class LintError(ProblemsError):
    """Problems across role files."""


def read_entry(rolefile: str | Path, check_dir: str | Path | None = None) -> Entry:
    """A role file, with its relabeled paths from check_dir when given. Raises RoleFileError when the
    role file does not load, LintError when its check file is missing."""
    from selsudo.model import load

    rolefile = Path(rolefile)
    # force: refusals for safety reasons are generate's business, not lint's; form errors still raise.
    cfg = load(rolefile, force=True)
    e = Entry(cfg.name, rolefile.name, [r.group for r in cfg.roles], [r.name for r in cfg.roles])
    if check_dir is not None:
        check = Path(check_dir) / f"{cfg.module}.json"
        try:
            e.relabel = list(json.loads(check.read_text(encoding="utf-8")).get("relabel", []))
        except (OSError, ValueError) as err:
            raise LintError([f"{rolefile.name}: no usable check file {check} ({err}); build it first"])
    return e


def read_absent(path: str | Path | None) -> set[str]:
    """Names to declare with ensure => absent: whitespace separated, # starts a comment. No file means none;
    one that is a symlink or hides text is an error, as for role files."""
    from selsudo.model import RoleFileError, read_plain

    if path is None or not (Path(path).exists() or Path(path).is_symlink()):
        return set()
    try:
        text = read_plain(path)
    except RoleFileError as e:
        raise LintError(e.problems) from e
    names: set[str] = set()
    for line in text.split("\n"):
        names.update(line.split("#", 1)[0].split())
    return names


def unresolved_groups(entries: list[Entry], absent: set[str] | None = None) -> list[str]:
    """Groups of present role files that this host's name service (NSS: files, SSSD, ...) does not know.
    On a server such a group gets no mapping: its Puppet run reports an error and nobody gets the role.
    Only meaningful where the host sees the same directory as the servers, so it is a warning."""
    import grp

    absent = absent or set()
    missing = []
    for g in sorted({g for e in entries if e.name not in absent for g in e.groups}):
        try:
            grp.getgrnam(g)
        except KeyError:
            missing.append(g)
    return missing


def lint(entries: list[Entry], absent: set[str] | None = None) -> list[str]:
    """roles.list lines, sorted by name. Raises LintError with every problem found."""
    absent = absent or set()
    problems: list[str] = []
    by_name: dict[str, Entry] = {}
    for e in entries:
        if e.name in by_name:
            problems.append(f"{by_name[e.name].source} and {e.source} have the same name {e.name}")
        else:
            by_name[e.name] = e
    seen: dict[str, str] = {}
    for e in entries:
        # A role file on its way out keeps its group and paths until every target has run; a new role
        # file can take them over in a later publish.
        if e.name in absent:
            continue
        items = ([f"group {g}" for g in e.groups] + [f"role {r}" for r in e.roles]
                 + [f"path {p}" for p in e.relabel])
        for item in dict.fromkeys(items):
            first = seen.setdefault(item, e.source)
            if first != e.source:
                problems.append(f"{item} is in both {first} and {e.source}")
    problems += [f"the absent list names {n}, which no role file has" for n in sorted(absent - set(by_name))]
    if problems:
        raise LintError(problems)
    return [f"{n} {'absent' if n in absent else 'present'}" for n in sorted(by_name)]
