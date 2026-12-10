"""selsudo generate | lint | check | web | customizations"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from selsudo import __version__

DEVEL_MAKEFILE = Path("/usr/share/selinux/devel/Makefile")


def detect_target(os_release: Path = Path("/etc/os-release")) -> str:
    """el9 or el10, from the build container's /etc/os-release."""
    info = dict(line.split("=", 1) for line in os_release.read_text().splitlines() if "=" in line)
    major = info.get("VERSION_ID", "").strip('"').split(".")[0]
    if not major.isdigit():
        raise SystemExit("cannot tell the target from /etc/os-release; run in a build container")
    return f"el{major}"


def compile_policy(policy_dir: Path, modules: list[str]) -> None:
    """Builds .pp files with the target's selinux-policy-devel. The three guards are CIL and need no build."""
    targets = [f"{m}.pp" for m in modules]
    r = subprocess.run(["make", "-f", str(DEVEL_MAKEFILE), *targets], cwd=policy_dir,
                       capture_output=True, text=True, check=False)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(f"policy build failed in {policy_dir}")
    subprocess.run(["make", "-f", str(DEVEL_MAKEFILE), "clean-tmp"], cwd=policy_dir, capture_output=True,
                   check=False)


def _warn(warnings: list[str]) -> None:
    for w in warnings:
        print(f"WARNING {w}", file=sys.stderr)


def cmd_generate(args: argparse.Namespace) -> int:
    from selsudo.model import RoleFileError, load, sudo_all_warnings
    from selsudo.policy import LOGIN_MODULE, GenerateError, SystemLookup, generate

    try:
        cfg = load(args.rolefile, force=args.force)
    except RoleFileError as e:
        for p in e.problems:
            print(f"ERROR {p}", file=sys.stderr)
        return 1
    target = detect_target()
    if args.target and args.target != target:
        print(f"ERROR --target {args.target}, but this build container is {target}: the policy is looked up "
              f"and compiled with the container's own. Build in a {args.target} container.", file=sys.stderr)
        return 1
    try:
        files, notes = generate(cfg, SystemLookup(), target)
    except GenerateError as e:
        _warn(cfg.warnings)
        for line in str(e).splitlines():
            print(f"ERROR {line}", file=sys.stderr)
        return 1
    _warn(cfg.warnings)
    _warn(sudo_all_warnings(cfg))
    out = Path(args.output) / target
    for name, text in files.items():
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    if not args.no_compile:
        if not DEVEL_MAKEFILE.exists():
            print(f"ERROR {DEVEL_MAKEFILE} missing: run in a build container or pass --no-compile",
                  file=sys.stderr)
            return 1
        compile_policy(out / "policy", [LOGIN_MODULE, cfg.module])
    for n in notes:
        print(f"NOTE  {n}")
    print(f"wrote {out}")
    return 0


def cmd_lint(args: argparse.Namespace) -> int:
    from selsudo.lint import LintError, lint, read_absent, read_entry, unresolved_groups
    from selsudo.model import RoleFileError

    problems: list[str] = []
    entries = []
    for f in args.rolefiles:
        try:
            entries.append(read_entry(f, args.check))
        except RoleFileError as e:
            problems += [f"{Path(f).name}: {p}" for p in e.problems]
        except LintError as e:
            problems += e.problems
    lines: list[str] = []
    absent: set[str] = set()
    if not problems:
        try:
            absent = read_absent(args.absent)
            lines = lint(entries, absent)
        except LintError as e:
            problems += e.problems
    for p in problems:
        print(f"ERROR {p}", file=sys.stderr)
    if problems:
        return 1
    if args.resolve_groups:
        for g in unresolved_groups(entries, absent):
            print(f"WARNING group {g} is not known to this host's name service (missing from LDAP?): on a "
                  "server it gets no mapping, the Puppet run reports an error and nobody gets its role",
                  file=sys.stderr)
    text = "".join(f"{ln}\n" for ln in lines)
    if args.roles_list:
        out = Path(args.roles_list)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


CLASS_NAME = r"[a-z][a-z0-9_]*(::[a-z][a-z0-9_]*)*"


def cmd_customizations(args: argparse.Namespace) -> int:
    import re

    from selsudo.customizations import DEFAULT_IGNORE, is_empty, run

    if not (args.semanage or args.restorecon):
        print("ERROR give --semanage, --restorecon or both", file=sys.stderr)
        return 1
    if not re.fullmatch(CLASS_NAME, args.class_name):
        print(f"ERROR --class {args.class_name}: not a Puppet class name", file=sys.stderr)
        return 1
    try:
        ignore = args.ignore if args.no_default_ignore else [*DEFAULT_IGNORE, *args.ignore]
        text, c = run(args.semanage, args.restorecon, args.class_name, ignore, __version__)
    except (OSError, UnicodeDecodeError) as e:
        print(f"ERROR {e}", file=sys.stderr)
        return 1
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    proposed = sum(1 for f in c.fcontexts if f.source == "restorecon")
    print(f"NOTE  {len(c.fcontexts) - proposed} file context rules, {len(c.equivalences)} equivalences, "
          f"{len(c.ports)} ports, {len(c.booleans)} booleans, {len(c.permissive)} permissive domains; "
          f"{proposed} proposed from restorecon; {len(c.skipped)} lines not converted", file=sys.stderr)
    if is_empty(c):
        print("NOTE  nothing to convert: no local SELinux rules, and no labels that differ from the rules. "
              "AVC records can still show what is missing: fix it on this server with semanage, then "
              "export again", file=sys.stderr)
    if args.output:
        print(f"wrote {args.output}", file=sys.stderr)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    from selsudo import check

    return check.main(args.files)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="selsudo", description=__doc__)
    ap.add_argument("--version", action="version", version=f"selsudo {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="role file to policy and plain files (run in a build container)")
    g.add_argument("rolefile")
    g.add_argument("-o", "--output", default="out")
    g.add_argument("--target", help="el9 or el10: refuse to build unless the build container is that target")
    g.add_argument("--no-compile", action="store_true", help="write sources only")
    g.add_argument("--force", action="store_true",
                   help="turn refusals for safety reasons into warnings; they are written into the module "
                        "and the check file, and selsudo check reports them")
    g.set_defaults(func=cmd_generate)
    lt = sub.add_parser("lint", help="checks across all role files; writes roles.list for selsudo::site")
    lt.add_argument("rolefiles", nargs="+", metavar="rolefile")
    lt.add_argument("--check", metavar="DIR",
                    help="the check files generate wrote (out/<target>/check): compare relabeled paths too")
    lt.add_argument("--absent", metavar="FILE",
                    help="names to declare with ensure => absent, whitespace separated, # comments")
    lt.add_argument("--roles-list", metavar="FILE", help="write roles.list here; default: standard output")
    lt.add_argument("--resolve-groups", action="store_true",
                    help="warn about groups this host's name service does not know (on a host that sees the "
                         "servers' directory, for example through SSSD)")
    lt.set_defaults(func=cmd_lint)
    from selsudo import customizations

    cu = sub.add_parser("customizations", help="a reference server's local SELinux changes as Puppet code",
                        description=customizations.__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cu.add_argument("--semanage", metavar="FILE", help="output of `semanage export` on the reference server")
    cu.add_argument("--restorecon", metavar="FILE",
                    help="output of `restorecon -Rnv /` (or of chosen directories) on the reference server")
    cu.add_argument("--class", dest="class_name", default="profile::selinux_customizations",
                    help="name of the Puppet class to write (default: %(default)s)")
    cu.add_argument("--ignore", action="append", default=[], metavar="PATH",
                    help="leave out restorecon findings under this path; repeat for more")
    cu.add_argument("--no-default-ignore", action="store_true",
                    help=f"also report {', '.join(customizations.DEFAULT_IGNORE)} (runtime and temporary "
                         "files, left out by default)")
    cu.add_argument("-o", "--output", help="write here; default: standard output")
    cu.set_defaults(func=cmd_customizations)
    c = sub.add_parser("check", help="read-only report on a server")
    c.add_argument("files", nargs="*", help="check/*.json from generate; default /etc/selsudo/*.json")
    c.set_defaults(func=cmd_check)
    from selsudo import web

    w = sub.add_parser("web", help="edit role files in a browser: in a git working copy, or a directory",
                       description=web.__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    web.add_arguments(w)
    w.set_defaults(func=web.serve)
    args = ap.parse_args(argv)
    return args.func(args)
