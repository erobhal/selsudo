"""selsudo web: edit role files in a browser. Standard library only, apart from selsudo lint in git mode.

Two ways to keep the role files:

- Directory mode (--roles DIR --publish CMD), for a trial or a small setup: the files are written in
  place and CMD builds and publishes them (run with --test and --force when asked).
- Git mode (--git CLONE), for production: a working copy of the repository that holds the role files,
  used by this interface alone. Each save fetches, starts from the branch (--branch, made from --base
  the first time), writes the file, runs selsudo lint over every role file, and only if that passes
  commits and pushes to that branch. It never pushes anywhere else: protect the base branch so that a
  merge needs approval, and let CI build (selsudo generate, with --force if you allow it) and publish.

It never deletes a role file; removing one stays with git, or with whoever manages the directory. It
passes --force only when its box is ticked, in directory mode. With --login off it asks nobody to sign in: everyone who
reaches the port can propose a role, full root included, which in git mode still has to pass review.
"""

from __future__ import annotations

import argparse
import base64
import hmac
import html
import ipaddress
import os
import re
import secrets
import shlex
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\.yaml")
# A new role file's name, as the form's pattern and as the server checks it: also the role file's `name`.
NEW_NAME = "[a-z][a-z0-9_]{0,30}"
DEFAULT_BRANCH = "selsudo-web"
DEFAULT_BASE = "main"
DEFAULT_EMAIL = "selsudo-web@localhost"
DEFAULT_AUTHOR = f"selsudo web <{DEFAULT_EMAIL}>"
DEFAULT_USER = "admin"
MAX_BODY = 256 * 1024
GROUP_HINT = "A new group must exist in your directory (LDAP or AD) before its role works on the servers."

TEMPLATE = """\
name: {name}
roles:
  {name}admin:
    group: {name}-admins
    files:
      - {{path: "/etc/{name}(/.*)?", access: manage}}
    commands:
      - /usr/bin/ls
      - /usr/bin/cat
      - /usr/bin/vi
"""

# Full root with exceptions: everything root may do, apart from the deny paths.
FULL_ROOT_TEMPLATE = """\
name: {name}
roles:
  {name}admin:
    group: {name}-admins
    full_root: true
    deny:
      - /etc/shadow
"""

# Shown at the end of every page. The tests build the examples and check each path in the two lists.
HELP_FILES = """\
name: webshop
roles:
  webshopadmin:
    group: webshop-admins
    files:
      - {path: "/etc/webshop(/.*)?", access: manage}     # a directory with everything in it
      - {path: "/etc/webshop-extra.conf", access: read}  # one file
      - {path: "/var/log/webshop(/.*)?", access: read}
    services:
      - {unit: webshop.service, allow: [start, stop, reload, status]}
    connect: [postgresql]            # use a service as a client (optional)
    logs: [journal]                  # sudo journalctl (optional)
    commands:                        # what members may run through sudo
      - /usr/bin/less
      - /usr/bin/vi
      - /usr/bin/tail -n 200 /var/log/webshop/*
"""

HELP_FULL_ROOT = """\
name: ops
roles:
  opsadmin:
    group: ops-admins
    full_root: true
    deny:
      - /etc/shadow                   # one file
      - "/etc/webshop/secret(/.*)?"   # a directory with everything in it
      - "/srv/payroll(/.*)?"          # one line per exception
    deny_types:
      - user_tmp_t                    # every file with this type, also ones made later
"""

PATHS_ACCEPTED = (
    ("/etc/webshop/db.conf", "that one file"),
    ("/etc/webshop(/.*)?", "the directory and everything below it, also files made later"),
)
PATHS_REJECTED = (
    ("/etc/webshop/*.key", "no wildcards. Move the keys to a directory of their own and name the directory"),
    ("/etc/webshop/key[0-9]+", "no patterns other than (/.*)? at the end"),
    ("/tmp/kerberos_[0-9]+", ("names that vary, such as one file per user id, cannot be written as a path; "
                              "a full root role can deny their type instead (deny_types, see ls -Z)")),
    ("/etc(/.*)?", "a whole system directory is too broad (under files, only with Force)"),
)


def help_page(group_hint: str = GROUP_HINT) -> str:
    e = html.escape
    rows = "".join(f"<tr><td><code>{e(p)}</code></td><td>{e(t)}</td></tr>" for p, t in PATHS_ACCEPTED)
    no = "".join(f"<tr><td><code>{e(p)}</code></td><td>{e(t)}</td></tr>" for p, t in PATHS_REJECTED)
    return (
        '<div class="help"><h2>How to write a role file</h2>'
        "<h3>Only what is listed: files and services</h3>"
        "<p>The role gets these paths and services, and little else (README section 6 lists the gaps). "
        "A role that may change a service's configuration and restart it can also act through that service. "
        "<code>access</code> is <code>read</code>, "
        "<code>append</code> or <code>manage</code>; allow takes <code>start</code>, <code>stop</code>, "
        "<code>reload</code>, <code>status</code>, <code>enable</code>, <code>disable</code>.</p>"
        "<p><code>commands</code> lists the programs members may run through sudo, with fixed arguments if "
        "you like (<code>*</code> matches anything). The <code>systemctl</code> commands of the services are "
        "added by themselves (<code>restart</code> too, when both start and stop are allowed), each also with <code>--no-ask-password</code>, "
        "which spares members a misleading Permission denied. Without "
        "<code>commands</code> sudo allows every command, only SELinux limits the role, the build warns, and "
        "a role with services can then enable or disable any service on the server. Programs that can start "
        "a shell (<code>vi</code>, <code>less</code>) give one, still inside the role, but from it a role with "
        "services can enable or disable any service too.</p>"
        "<p><code>connect</code> lets the role use a service as a client, by name: today "
        "<code>postgresql</code> (its socket, never the database's files).</p>"
        "<p><code>logs</code> lets the role read logs, by name: today <code>journal</code>, which adds "
        "<code>sudo journalctl</code>. Read only, but every log: the journal shares its type with "
        "<code>/var/log/messages</code> and <code>/var/log/secure</code>.</p>"
        "<p><code>types</code> gives files of an existing SELinux type as they are, wherever they are, for "
        "example <code>{type: postgresql_db_t, access: manage, paths: [/data/pgsql]}</code>. The role gets "
        "every file of that type on the server. <code>paths</code> only lets it reach them; nothing is "
        "relabeled. Generic and system-wide types such as <code>etc_t</code> or <code>root_t</code> are refused: give the path under "
        "<code>files</code>.</p>"
        "<p><code>policy</code> is the way out for anything else: names of the platform's own SELinux "
        "interfaces, which the role's domain gets, for example <code>policy: [mysql_stream_connect]</code>. "
        "<code>audit2allow -R</code> suggests them from what the role was denied. The build checks that each "
        "exists and refuses by name, unless Force, those that take the role out of its domain, reach SELinux "
        "itself, change generic system files, reach everything of a kind or reach secrets. That only catches "
        "obvious mistakes: everything else they allow, the role gets. The build warns, so read them before "
        "publishing.</p>"
        f"<pre>{e(HELP_FILES)}</pre>"
        "<h3>Everything except what is listed: full root</h3>"
        "<p>Exclusions work only here, under <code>deny</code> (paths) and <code>deny_types</code> (SELinux "
        "types, for files made later under names not known in advance). The role may not read, change, move "
        "or delete them. It can still reach them in other ways, for example with systemd-run, cron or the raw "
        "disk. A denied path whose type other files share is denied with all of them (/etc/shadow also "
        "denies /etc/gshadow), and a denied type covers every file with it. Full root roles on the same "
        "server share their deny lists.</p>"
        f"<pre>{e(HELP_FULL_ROOT)}</pre>"
        f"<h3>Writing paths</h3><table><tr><th>Works</th><th>Meaning</th></tr>{rows}</table>"
        f"<table><tr><th>Does not work</th><th>Why, and what to do</th></tr>{no}</table>"
        "<h3>Before publishing</h3><ul>"
        "<li>Role file names, role names, groups and paths must not repeat across role files.</li>"
        f"<li>{e(group_hint)}</li>"
        "<li>Indent with spaces, as in the examples. Quote a path that ends in <code>(/.*)?</code>.</li>"
        "<li>Force turns safety refusals into warnings. It does not fix typing mistakes or repeated names.</li>"
        "</ul></div>"
    )


STYLE = """
body { font-family: system-ui, sans-serif; margin: 0; background: #f6f7f9; color: #1b232e; }
header { background: #1f2a37; color: #fff; padding: .8rem 1.2rem; font-weight: 600; }
main { display: flex; flex-wrap: wrap; gap: 1.2rem; padding: 1.2rem; }
nav { min-width: 14rem; } section { flex: 1; min-width: 20rem; }
nav a { display: block; padding: .25rem 0; color: #3d5a80; } nav a.on { font-weight: 700; }
textarea { width: 100%; height: 26rem; box-sizing: border-box; font: 14px/1.4 monospace; padding: .6rem; }
button { padding: .45rem 1rem; margin: .6rem .5rem 0 0; }
summary { cursor: pointer; padding: .2rem 0; } summary.good { color: #1d7a6e; }
pre { background: #1f2a37; color: #eef1f4; padding: .8rem; overflow: auto; white-space: pre-wrap; }
.help { margin-top: 2.5rem; max-width: 60rem; border-top: 1px solid #c9d1d9; }
table { border-collapse: collapse; margin-bottom: 1rem; } td, th { text-align: left; vertical-align: top;
padding: .3rem 1rem .3rem 0; border-bottom: 1px solid #dde3e9; }
.msg { font-weight: 600; } .bad { color: #b0402a; } .note { color: #5c6b7a; font-size: .9rem; }
"""


class GitError(Exception):
    pass


@dataclass
class GitRepo:
    """A working copy that only this interface uses: every action starts from the remote branch again, so
    nothing half done stays behind. Commands get argument lists, never a shell."""

    path: Path
    roles: str = "roles"                     # the role files' directory inside the repository
    branch: str = DEFAULT_BRANCH
    base: str = DEFAULT_BASE
    author: str = DEFAULT_AUTHOR
    remote: str = "origin"

    @property
    def roles_dir(self) -> Path:
        return self.path / self.roles

    def git(self, *args: str) -> str:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
        try:
            r = subprocess.run(["git", "-C", str(self.path), *args], capture_output=True, text=True,
                               errors="replace", timeout=120, check=False, env=env)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise GitError(f"git {args[0]}: {e}") from e
        if r.returncode != 0:
            # Shown on the page: hide credentials a remote URL may carry (https://user:token@host/...).
            text = re.sub(r"(://)[^/@\s]+@", r"\1***@", (r.stderr or r.stdout).strip())
            raise GitError(f"git {' '.join(args)}: {text}")
        return r.stdout

    def sync(self) -> None:
        """The working copy as the branch is on the remote, or as the base branch for a new branch."""
        self.git("fetch", "--quiet", "--prune", self.remote)
        start = f"{self.remote}/{self.branch}"
        try:
            self.git("rev-parse", "--verify", "--quiet", f"refs/remotes/{start}")
        except GitError:
            start = f"{self.remote}/{self.base}"
        self.git("checkout", "--quiet", "--force", "-B", self.branch, start)
        self.git("reset", "--quiet", "--hard", start)
        self.git("clean", "--quiet", "-fd", "--", self.roles)

    def commit(self, name: str, message: str) -> str:
        """Commits one role file and pushes the branch. The short hash, or "" if the file did not change."""
        path = f"{self.roles}/{name}"
        self.git("add", "--", path)
        if not self.git("status", "--porcelain", "--", path).strip():
            return ""
        match = re.fullmatch(r"(.*?)\s*<(.*)>", self.author)
        user, email = (match.group(1), match.group(2)) if match else (self.author, DEFAULT_EMAIL)
        self.git("-c", f"user.name={user}", "-c", f"user.email={email}", "commit", "--quiet",
                 "-m", message, "--", path)
        self.git("push", "--quiet", self.remote, f"HEAD:refs/heads/{self.branch}")
        return self.git("rev-parse", "--short", "HEAD").strip()


def lint_dir(roles: Path) -> tuple[bool, str]:
    """selsudo lint over every role file in a directory, with absent.txt there if it exists."""
    from selsudo.lint import LintError, lint, read_absent, read_entry
    from selsudo.model import RoleFileError

    problems, entries = [], []
    for path in sorted(roles.glob("*.yaml")):
        try:
            entries.append(read_entry(path))  # without a check_dir it raises RoleFileError only
        except RoleFileError as e:
            problems += [f"{path.name}: {p}" for p in e.problems]
    if not problems:
        try:
            return True, "".join(f"{ln}\n" for ln in lint(entries, read_absent(roles / "absent.txt")))
        except LintError as e:
            problems += e.problems
    return False, "".join(f"ERROR {p}\n" for p in problems)


class App:
    def __init__(self, roles: Path | None = None, password=None, publish: list[str] | None = None,
                 check: list[str] | None = None, targets: tuple[str, ...] = (), git: GitRepo | None = None,
                 user: str = DEFAULT_USER, group_hint: str = GROUP_HINT):
        self.git = git
        self.roles = git.roles_dir if git else roles
        self.password = password  # callable: the password as it is now; None: no sign-in
        self.user = user
        self.publish = publish or []
        self.check = check or []  # takes a target's name
        self.targets = targets
        self.group_hint = group_hint
        self.token = secrets.token_hex(32)  # against requests forged by another site
        self.lock = threading.Lock()       # one git action, or one build or publish, at a time

    def files(self) -> list[str]:
        if not self.roles.is_dir():
            return []
        return sorted(p.name for p in self.roles.iterdir() if NAME.fullmatch(p.name) and p.is_file())

    def read(self, name: str) -> str:
        return (self.roles / name).read_text(encoding="utf-8", errors="replace")

    def save(self, name: str, text: str) -> None:
        text = text.replace("\r\n", "\n")
        if not text.endswith("\n"):
            text += "\n"
        self.roles.mkdir(parents=True, exist_ok=True)
        tmp = self.roles / f".{name}.{secrets.token_hex(4)}.tmp"
        try:
            tmp.write_bytes(text.encode("utf-8"))  # LF as typed; Python 3.9 has no write_text(newline=)
            tmp.chmod(0o644)
            tmp.replace(self.roles / name)
        finally:
            tmp.unlink(missing_ok=True)

    def build(self, test: bool, force: bool) -> tuple[bool, str]:
        cmd = self.publish + (["--test"] if test else []) + (["--force"] if force else [])
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                               errors="replace", timeout=600, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            return False, str(e)
        return r.returncode == 0, r.stdout

    def check_target(self, target: str) -> tuple[bool, str, str]:
        """Whether all is well, a summary and the report of selsudo check on one target."""
        try:
            r = subprocess.run(self.check + [target], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors="replace", timeout=60, check=False)
            out = r.stdout
        except (OSError, subprocess.TimeoutExpired) as e:
            out = str(e)
        levels = [line.split(" ", 1)[0] for line in out.splitlines()]
        errors, warnings = levels.count("ERROR"), levels.count("WARN")
        if errors or warnings:
            return False, f"errors: {errors}, warnings: {warnings}", out
        if "OK" not in levels:
            # A check command may exit 0 for a target it cannot reach: missing report lines are the sign.
            return False, "no report: the server did not answer, or selsudo is not on it yet", out
        return True, "no errors or warnings", out

    def check_report(self) -> str:
        e = html.escape
        parts = [('<h3>Servers</h3><p class="note">What is on each server now. A change arrives with its '
                  'next Puppet run.</p>')]
        for target in self.targets:
            good, summary, out = self.check_target(target)
            parts.append(f'<details{"" if good else " open"}><summary class="msg {"good" if good else "bad"}">'
                         f'{e(target)}: {e(summary)}</summary><pre>{e(out)}</pre></details>')
        return "".join(parts)

    def can_check(self) -> bool:
        return bool(self.check and self.targets)

    @staticmethod
    def _editor(name: str, text: str, token: str, controls: str, note: str) -> str:
        """The editor for one role file. HTML drops the newline right after <textarea>, so the file's first
        line, even an empty one, stays."""
        e = html.escape
        return (f'<h2>{e(name)}</h2><form method="post" action="/">{token}'
                f'<input type="hidden" name="file" value="{e(name)}">'
                f'<textarea name="text" spellcheck="false">\n{e(text)}</textarea><br>'
                f'{controls}</form><p class="note">{note}</p>')

    def page(self, name: str = "", text: str | None = None, message: str = "", ok: bool = True,
             output: str = "", report: str = "") -> str:
        e = html.escape
        names = self.files()
        if text is None:
            text = self.read(name) if name in names else ""
        links = "".join(f'<a class="{"on" if n == name else ""}" href="/?file={e(n)}">{e(n)}</a>' for n in names)
        token = f'<input type="hidden" name="token" value="{self.token}">'
        check = '<button name="action" value="check">Check servers</button>' if self.can_check() else ""
        editor = (f'<p class="note">Choose a role file, or create one.</p><form method="post" action="/">{token}'
                  f'{check}</form>')
        if name and self.git:
            g = self.git
            editor = self._editor(
                name, text, token,
                '<button name="action" value="lint">Check (selsudo lint)</button>'
                '<button name="action" value="commit">Save and commit</button>' + check,
                f'Save and commit runs selsudo lint over every role file and, only if it passes, commits to '
                f'branch <code>{e(g.branch)}</code> and pushes it. Nothing reaches the servers until it is '
                f'merged into <code>{e(g.base)}</code> and your CI has built and published it; --force is '
                'decided there. Removing a role file is done in git.')
        elif name:
            editor = self._editor(
                name, text, token,
                '<label><input type="checkbox" name="force" value="1"> Force (<code>--force</code>): refusals '
                'for safety reasons become warnings, in every role file of this build</label><br>'
                '<button name="action" value="save">Save</button>'
                '<button name="action" value="test">Save and test build</button>'
                '<button name="action" value="publish">Save and publish</button>' + check,
                f'Building and publishing cover every role file. {e(self.group_hint)} Removing a role file '
                'is not done here. After a forced publish, every later build needs the box ticked while the '
                'forced role file is there.')
        status = f'<p class="msg{"" if ok else " bad"}">{e(message)}</p>' if message else ""
        log = f"<pre>{e(output)}</pre>" if output else ""
        warn = ('<p class="msg bad">No sign-in: everyone who reaches this page can propose role files.</p>'
                if self.password is None else "")
        return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width, initial-scale=1">'
                f'<title>selsudo admin</title><style>{STYLE}</style></head><body>'
                f'<header>selsudo admin</header><main><nav><h2>Role files</h2>{links}'
                f'<form method="post" action="/">{token}<p><input name="new" placeholder="name" size="12" '
                f'pattern="{NEW_NAME}" required></p><p><button name="action" value="new">New</button> '
                '<button name="action" value="newfull" title="Everything root may do, apart from the deny paths">'
                'New full root</button></p>'
                f'</form></nav><section>{warn}{status}{editor}{log}{report}{help_page(self.group_hint)}'
                '</section></main></body></html>')

    def post(self, form: dict[str, str]) -> tuple[int, str]:
        action, name = form.get("action", ""), form.get("file", "")
        if not hmac.compare_digest(form.get("token", "").encode(), self.token.encode()):
            keep = name if NAME.fullmatch(name) else ""
            return 403, self.page(keep, form.get("text"), "The page was out of date; nothing was done. "
                                  "Send it again.", ok=False)
        if action == "check" and self.can_check():  # reads only: nothing is saved, the editor keeps its text
            # In git mode a new role file is only in the editor until it is committed.
            keep = name if name in self.files() or (self.git and NAME.fullmatch(name)) else ""
            return 200, self.page(keep, form.get("text") if keep else None, report=self.check_report())
        if action in ("new", "newfull"):
            return self.post_new(action, form.get("new", ""))
        if self.git:
            return self.post_git(action, name, form.get("text", ""))
        return self.post_dir(action, name, form)

    def post_new(self, action: str, stem: str) -> tuple[int, str]:
        """A new role file from a template: saved in directory mode, only in the editor in git mode."""
        if not re.fullmatch(NEW_NAME, stem):
            return 400, self.page(message="A name starts with a lower case letter, then lower case letters, "
                                  "digits and _.", ok=False)
        name = f"{stem}.yaml"
        if name in self.files():
            return 400, self.page(name, message=f"{name} already exists.", ok=False)
        template = (FULL_ROOT_TEMPLATE if action == "newfull" else TEMPLATE).format(name=stem)
        if self.git:  # nothing is committed until Save and commit
            return 200, self.page(name, template, message=f"{name} is not saved yet: edit it, then Save "
                                  "and commit.")
        self.save(name, template)
        return 200, self.page(name, message=f"Created {name}. It is not published yet.")

    def post_dir(self, action: str, name: str, form: dict[str, str]) -> tuple[int, str]:
        """Directory mode: save, then build for a test or publish."""
        if action not in ("save", "test", "publish") or not NAME.fullmatch(name) or name not in self.files():
            return 400, self.page(message="Unknown request.", ok=False)
        with self.lock:
            self.save(name, form.get("text", ""))
            if action == "save":
                return 200, self.page(name, message="Saved. Not published yet.")
            ok, output = self.build(test=action == "test", force=form.get("force") == "1")
        if not ok:
            message = "The build failed. What was published before stays."
        elif action == "test":
            message = "Test build passed. Nothing was published."
        else:
            message = "Published. The servers fetch it at their next Puppet run."
        if ok and any(line.startswith("WARNING ") for line in output.splitlines()):
            message += " Read the warnings below."
        return 200, self.page(name, message=message, ok=ok, output=output)

    def post_git(self, action: str, name: str, text: str) -> tuple[int, str]:
        # A new role file may be committed too, by name; absent.txt and the like never match NAME.
        if action not in ("lint", "commit") or not NAME.fullmatch(name):
            return 400, self.page(message="Unknown request.", ok=False)
        g = self.git
        with self.lock:
            try:
                g.sync()
                self.save(name, text)
                ok, output = lint_dir(self.roles)
                if not ok:
                    g.sync()
                    return 200, self.page(name, text, "Not committed: the role files do not pass selsudo lint. "
                                          "Fix the errors below and send it again.", ok=False, output=output)
                if action == "lint":
                    g.sync()
                    return 200, self.page(name, text, "selsudo lint passed. Nothing was committed.",
                                          output=output)
                short = g.commit(name, f"selsudo web: {name}\n\nSaved through the selsudo web interface"
                                 f"{'' if self.password else ' (no sign-in)'}.")
            except GitError as e:
                try:
                    g.sync()
                except GitError:
                    pass
                return 200, self.page(name, text, "Not committed: git failed. The text is still here; send it "
                                      "again.", ok=False, output=str(e))
            if not short:
                return 200, self.page(name, message="No change: the branch already has this text.")
            return 200, self.page(name, message=f"Committed {short} to branch {g.branch} and pushed. It "
                                  f"reaches the servers once it is merged into {g.base} and your CI has "
                                  "published it.", output=output)

    def _sync(self) -> str:
        """With the lock held: the working copy as the branch is now; an error message if git fails."""
        try:
            self.git.sync()
        except GitError as e:
            return str(e)
        return ""

    def refresh(self) -> str:
        """In git mode, the working copy as the branch is now; an error message if git fails."""
        if not self.git:
            return ""
        with self.lock:
            return self._sync()

    def view(self, name: str) -> str:
        """The page for a GET. In git mode the working copy is synced and read under one lock, so the page
        never shows a file another request is saving or committing."""
        def show(problem: str) -> str:
            return self.page(name if name in self.files() else "",
                             message=f"git failed: {problem}" if problem else "", ok=not problem)
        if not self.git:
            return show("")
        with self.lock:
            return show(self._sync())


def allowed_host(host: str, names: tuple[str, ...]) -> bool:
    """With no sign-in, only by address or by a name given on the command line, so that a web page elsewhere
    cannot point a name of its own here and use the visitor's browser (DNS rebinding)."""
    if host == "localhost" or host in names:
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def handler(app: App, delay: float = 1.0, hosts: tuple[str, ...] = ()):
    class Handler(BaseHTTPRequestHandler):
        timeout = 30
        server_version = "selsudo-web"
        sys_version = ""

        def authorized(self) -> bool:
            if app.password is None:
                host = urlsplit("//" + self.headers.get("Host", "")).hostname or ""
                if allowed_host(host, hosts):
                    return True
                self.reply(403, "Use the server's address.")
                return False
            scheme, _, value = self.headers.get("Authorization", "").partition(" ")
            if scheme.lower() == "basic":
                try:
                    given = base64.b64decode(value.strip(), validate=True)
                except ValueError:                  # binascii.Error included
                    given = b""
                try:
                    password = app.password()
                except OSError:
                    self.reply(500, "The server cannot read its password file. Nothing was done.")
                    return False
                if password and hmac.compare_digest(given, f"{app.user}:{password}".encode()):
                    return True
                time.sleep(delay)  # slows down guessing
            self.reply(401, "Sign in.", {"WWW-Authenticate": 'Basic realm="selsudo admin"'})
            return False

        def reply(self, status: int, body: str, extra: dict[str, str] | None = None) -> None:
            data = body.encode("utf-8")
            self.send_response(status)
            headers = {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Length": str(len(data)),
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                                           "frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                **(extra or {}),
            }
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if not self.authorized():
                return
            url = urlsplit(self.path)
            if url.path != "/":
                self.reply(404, "Not found.")
                return
            self.reply(200, app.view(parse_qs(url.query).get("file", [""])[0]))

        def do_POST(self) -> None:
            if not self.authorized():
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self.reply(411, "The request needs a Content-Length.")
                return
            if not 0 <= length <= MAX_BODY:
                self.reply(413, "Request too large.")
                return
            body = self.rfile.read(length).decode("utf-8", errors="replace")
            form = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
            self.reply(*app.post(form))

    return Handler


def read_password(path: Path, user: str) -> str:
    """The password of user in a file of "<user> <password>" lines."""
    for line in path.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] == user:
            return fields[1]
    return ""


def add_arguments(ap: argparse.ArgumentParser) -> None:
    mode = ap.add_argument_group("where the role files are (one of)")
    mode.add_argument("--git", metavar="CLONE", help="git mode: a working copy only this interface uses")
    mode.add_argument("--roles", metavar="DIR",
                      help="directory mode: the role files; in git mode their directory in the repository "
                           "(default roles)")
    ap.add_argument("--branch", default=DEFAULT_BRANCH, help="git mode: the branch it commits to")
    ap.add_argument("--base", default=DEFAULT_BASE, help="git mode: where a new branch starts, and the merge target")
    ap.add_argument("--author", default=DEFAULT_AUTHOR, help="git mode: commit author")
    ap.add_argument("--publish", metavar="CMD", help="directory mode: builds and publishes (--test, --force)")
    ap.add_argument("--check", metavar="CMD", help="optional: CMD <target> prints a selsudo check report")
    ap.add_argument("--targets", default="", help="for --check: target names, comma separated")
    ap.add_argument("--login", choices=("basic", "off"), default="basic",
                    help="basic: one account from --password-file; off: no sign-in (anyone who reaches it)")
    ap.add_argument("--user", default=DEFAULT_USER, help="the account for --login basic")
    ap.add_argument("--password-file", metavar="FILE", help='"<user> <password>" lines, read at each sign-in')
    ap.add_argument("--host", action="append", default=[],
                    help="with --login off: a host name the page may be reached by (besides addresses)")
    ap.add_argument("--bind", default="127.0.0.1", help="address to listen on (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", required=True, help="TLS certificate (PEM)")
    ap.add_argument("--key", required=True, help="TLS private key (PEM)")
    ap.add_argument("--group-hint", default=GROUP_HINT, help="shown in the help: how a new group is made")


def serve(args: argparse.Namespace) -> int:
    if bool(args.git) == bool(args.publish):
        raise SystemExit("selsudo web: give either --git CLONE, or --roles DIR and --publish CMD")
    if args.git:
        git = GitRepo(Path(args.git), args.roles or "roles", args.branch, args.base, args.author)
        roles = None
    else:
        if not args.roles:
            raise SystemExit("selsudo web: directory mode needs --roles DIR")
        git, roles = None, Path(args.roles)
    if args.login == "basic":
        if not args.password_file:
            raise SystemExit("selsudo web: --login basic needs --password-file (or --login off)")
        passwords = Path(args.password_file)

        def password() -> str:
            return read_password(passwords, args.user)
    else:
        password = None
    targets = tuple(t for t in args.targets.split(",") if t)
    app = App(roles, password, shlex.split(args.publish or ""), shlex.split(args.check or ""), targets, git,
              args.user, args.group_hint)
    problem = app.refresh()
    if problem:
        raise SystemExit(f"selsudo web: {problem}")
    server = ThreadingHTTPServer((args.bind, args.port), handler(app, hosts=tuple(args.host)))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    # The handshake happens in the request's own thread, so a slow client does not hold up the others.
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    where = f"git {args.git}, branch {args.branch}" if git else f"directory {roles}"
    print(f"selsudo web on {args.bind}:{args.port} ({where})" + ("" if password else ", NO SIGN-IN"), flush=True)
    server.serve_forever()
    return 0
