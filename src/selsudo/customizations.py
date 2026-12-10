"""selsudo customizations: a reference server's local SELinux changes as Puppet code.

Servers that are set up the same way need the same SELinux changes: a file context rule for a data
directory outside the standard paths, a port the policy does not know, a boolean. Find and fix them on one
reference server per kind of server, then let Puppet apply them to all of them. This command turns what the
reference server has into Puppet code for Vox Pupuli's puppet-selinux, to review and put in the profile
that needs it.

It reads two files, made on the reference server with the operating system's own commands (nothing is
installed there):

    semanage export > semanage.txt
    restorecon -Rnv / > restorecon.txt 2>/dev/null

`semanage export` lists the rules that were added locally (file contexts, equivalences, ports, booleans,
permissive domains). `restorecon -Rnv` changes nothing: it lists files whose label differs from the rules.
Those were labelled without a rule (`chcon`, or a Puppet `file` with `seltype`), and the next relabel resets
them. Each such tree becomes a proposed file context rule with the label it has now.

The output is a proposal. A label that was wrong to begin with is proposed as it is, so review every entry.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

# Runtime and temporary file systems: services label their own files there, and nothing there lasts.
DEFAULT_IGNORE = ("/dev", "/run", "/tmp", "/var/tmp")
PORT_PROTOCOLS = ("tcp", "udp")
REGEX_SPECIALS = re.compile(r"([.^$*+?()\[\]{}|\\])")
RELABEL = re.compile(r"^Would relabel (.+) from (\S+) to (\S+)$")
TREE_SUFFIX = "(/.*)?"


@dataclass
class Fcontext:
    pathspec: str
    seltype: str
    filetype: str = "a"
    source: str = "semanage"       # semanage: a rule the server has; restorecon: a proposed rule
    note: str = ""


@dataclass
class Equivalence:
    path: str
    target: str


@dataclass
class Port:
    seltype: str
    protocol: str
    low: int
    high: int


@dataclass
class Customizations:
    fcontexts: list[Fcontext] = field(default_factory=list)
    equivalences: list[Equivalence] = field(default_factory=list)
    ports: list[Port] = field(default_factory=list)
    booleans: dict[str, bool] = field(default_factory=dict)
    permissive: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)    # lines that are not converted, with the reason


def _type(context: str) -> str:
    """The type field of user:role:type:level."""
    parts = context.split(":")
    return parts[2] if len(parts) >= 3 else context


def parse_semanage(text: str, c: Customizations | None = None) -> Customizations:
    """The output of `semanage export`."""
    c = c or Customizations()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            words = shlex.split(line)
        except ValueError:
            c.skipped.append(f"{line}  (cannot be read)")
            continue
        kind, args = words[0], words[1:]
        if args == ["-D"]:
            continue                  # the export starts by clearing each kind; nothing to convert
        opts, rest = _options(args)
        if kind == "fcontext" and "-e" in opts and len(rest) == 1:
            c.equivalences.append(Equivalence(path=rest[0], target=opts["-e"]))
        elif kind == "fcontext" and "-t" in opts and len(rest) == 1:
            c.fcontexts.append(Fcontext(rest[0], opts["-t"], opts.get("-f", "a")))
            _check_level(c, line, opts)
        elif kind == "port" and "-t" in opts and "-p" in opts and len(rest) == 1:
            if opts["-p"] not in PORT_PROTOCOLS:
                c.skipped.append(f"{line}  (puppet-selinux handles tcp and udp only)")
                continue
            low, _, high = rest[0].partition("-")
            c.ports.append(Port(opts["-t"], opts["-p"], int(low), int(high or low)))
            _check_level(c, line, opts)
        elif kind == "boolean" and "-m" in opts and len(rest) == 1 and opts.get("value") in ("0", "1"):
            c.booleans[rest[0]] = opts["value"] == "1"
        elif kind == "permissive" and "-a" in opts and len(rest) == 1:
            c.permissive.append(rest[0])
        elif kind == "login":
            c.skipped.append(f"{line}  (login mappings: selsudo's own modules and puppet-selinux's "
                             "selinux::login set these)")
        else:
            c.skipped.append(f"{line}  (not converted)")
    return c


def _options(args: list[str]) -> tuple[dict[str, str], list[str]]:
    """semanage's options: flags with a value, `-m -1`/`-m -0` for booleans, then the object."""
    opts: dict[str, str] = {}
    rest: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-a", "-m", "-d"):
            opts[a] = ""
        elif a in ("-0", "-1"):
            opts["value"] = a[1]
        elif a.startswith("-") and len(a) == 2 and i + 1 < len(args):
            opts[a] = args[i + 1]
            i += 1
        else:
            rest.append(a)
        i += 1
    return opts, rest


def _check_level(c: Customizations, line: str, opts: dict[str, str]) -> None:
    level = opts.get("-r")
    if level and level != "s0":
        c.skipped.append(f"{line}  (MLS level {level} is not carried over: puppet-selinux sets the default)")


def parse_restorecon(text: str, c: Customizations | None = None,
                     ignore: list[str] | None = None) -> Customizations:
    """The output of `restorecon -Rnv`: each tree whose label differs from the rules becomes a proposed
    rule with the label it has now. A path is folded into its closest listed parent when both have the
    same label. Paths under ignore are left out (DEFAULT_IGNORE when None)."""
    c = c or Customizations()
    ignore = [p.rstrip("/") for p in (DEFAULT_IGNORE if ignore is None else ignore)]
    found: dict[str, tuple[str, str]] = {}
    for raw in text.splitlines():
        m = RELABEL.match(raw.strip())
        if not m:
            continue
        path, now, rule = m.group(1), _type(m.group(2)), _type(m.group(3))
        if any(path == p or path.startswith(p + "/") for p in ignore):
            continue
        found[path.rstrip("/") or "/"] = (now, rule)
    for path in sorted(found):
        now, rule = found[path]
        parent = _closest_parent(path, found)
        if parent is not None and found[parent][0] == now:
            continue
        c.fcontexts.append(Fcontext(escape_path(path) + TREE_SUFFIX, now, source="restorecon",
                                    note=f"{path} has {now}, the rules give {rule}"))
    return c


def _closest_parent(path: str, found: dict[str, tuple[str, str]]) -> str | None:
    p = path
    while "/" in p.strip("/"):
        p = p.rsplit("/", 1)[0] or "/"
        if p in found:
            return p
    return None


def escape_path(path: str) -> str:
    """A literal path as a semanage file context regular expression."""
    return REGEX_SPECIALS.sub(r"\\\1", path)


def restorecon_path(pathspec: str) -> str | None:
    """The directory to relabel for a rule, when the rule names one plain path (with or without the
    usual (/.*)? suffix). None for other regular expressions."""
    base = pathspec[: -len(TREE_SUFFIX)] if pathspec.endswith(TREE_SUFFIX) else pathspec
    plain = re.sub(r"\\(.)", r"\1", base)
    if not plain.startswith("/") or REGEX_SPECIALS.search(re.sub(r"\\.", "", base)):
        return None
    return plain


def _q(s: str) -> str:
    """A Puppet single-quoted string."""
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def to_puppet(c: Customizations, class_name: str, sources: list[str], version: str) -> str:
    out = [
        f"# Generated by selsudo customizations {version} from {', '.join(sources)}.",
        "# Review every entry before use. Entries from restorecon are proposals: the files have this label",
        "# now, without a rule, so the next relabel would reset them. If the files mirror a standard",
        "# directory (for example /var/lib/pgsql), an equivalence is simpler: selinux::fcontext::equivalence.",
        f"class {class_name} {{",
    ]
    relabel: dict[str, str] = {}
    for f in c.fcontexts:
        title = f.pathspec if f.filetype == "a" else f"{f.pathspec} ({f.filetype})"
        out.append("")
        if f.note:
            out.append(f"  # Proposed: {f.note}.")
        out.append(f"  selinux::fcontext {{ {_q(title)}:")
        attrs = [("seltype", _q(f.seltype))]
        if title != f.pathspec:
            attrs.insert(0, ("pathspec", _q(f.pathspec)))
        if f.filetype != "a":
            attrs.append(("filetype", _q(f.filetype)))
        out += _attrs(attrs)
        out.append("  }")
        path = restorecon_path(f.pathspec)
        if path:
            relabel.setdefault(path, f"Selinux::Fcontext[{_q(title)}]")
        else:
            out.append("  # Not a plain path: relabel the matching files yourself (selinux::exec_restorecon).")
    for e in c.equivalences:
        out += ["", f"  selinux::fcontext::equivalence {{ {_q(e.path)}:"]
        out += _attrs([("target", _q(e.target))])
        out.append("  }")
        relabel.setdefault(e.path, f"Selinux::Fcontext::Equivalence[{_q(e.path)}]")
    for p in c.ports:
        title = f"{p.seltype} {p.protocol} {p.low}" + (f"-{p.high}" if p.high != p.low else "")
        attrs = [("seltype", _q(p.seltype)), ("protocol", _q(p.protocol))]
        attrs.append(("port", str(p.low)) if p.low == p.high else ("port_range", f"[{p.low}, {p.high}]"))
        out += ["", f"  selinux::port {{ {_q(title)}:"] + _attrs(attrs) + ["  }"]
    for name, on in sorted(c.booleans.items()):
        out += ["", f"  selinux::boolean {{ {_q(name)}:"] + _attrs([("ensure", _q("on" if on else "off"))])
        out.append("  }")
    for domain in sorted(c.permissive):
        out += ["", f"  # {domain} is not confined at all while it is permissive: a stopgap, not a fix.",
                f"  selinux::permissive {{ {_q(domain)}: }}"]
    if relabel:
        out += ["", "  # Give existing files the label of the new rules. Runs only when a rule changes."]
        for path, ref in relabel.items():
            out += [f"  selinux::exec_restorecon {{ {_q(path)}:"] + _attrs([("subscribe", ref)]) + ["  }"]
    if c.skipped:
        out += ["", "  # Not converted:"] + [f"  #   {s}" for s in c.skipped]
    out.append("}")
    return "\n".join(out) + "\n"


def _attrs(pairs: list[tuple[str, str]]) -> list[str]:
    width = max(len(k) for k, _ in pairs)
    return [f"    {k.ljust(width)} => {v}," for k, v in pairs]


def is_empty(c: Customizations) -> bool:
    return not (c.fcontexts or c.equivalences or c.ports or c.booleans or c.permissive)


def run(semanage: str | None, restorecon: str | None, class_name: str, ignore: list[str] | None,
        version: str) -> tuple[str, Customizations]:
    c = Customizations()
    sources = []
    if semanage:
        parse_semanage(Path(semanage).read_text(encoding="utf-8"), c)
        sources.append(Path(semanage).name)
    if restorecon:
        parse_restorecon(Path(restorecon).read_text(encoding="utf-8"), c, ignore)
        sources.append(Path(restorecon).name)
    return to_puppet(c, class_name, sources, version), c
