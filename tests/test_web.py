"""selsudo web over plain HTTP. Directory mode with a stand-in publish command, as in the demo; git mode
against a bare repository on disk, as in production."""

import argparse
import base64
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from selsudo import web
from selsudo.model import RoleFileError, from_dict, load


@pytest.fixture
def site(tmp_path):
    roles = tmp_path / "roles"
    roles.mkdir()
    (roles / "myapp.yaml").write_text("name: myapp\n", encoding="utf-8")
    publish = tmp_path / "publish.py"
    # Prints its arguments; fails when a role file says BROKEN.
    publish.write_text(
        "import pathlib, sys\n"
        "print('args', sys.argv[1:])\n"
        f"if any('WARNME' in p.read_text() for p in pathlib.Path({str(roles)!r}).glob('*.yaml')):\n"
        "    print('WARNING something')\n"
        f"sys.exit(any('BROKEN' in p.read_text() for p in pathlib.Path({str(roles)!r}).glob('*.yaml')))\n",
        encoding="utf-8")
    check = tmp_path / "check.py"
    # Prints <target>.txt, or only a heading, like "demo check" for a server it cannot reach.
    check.write_text(
        "import pathlib, sys\n"
        f"p = pathlib.Path({str(tmp_path)!r}) / (sys.argv[1] + '.txt')\n"
        "print(p.read_text() if p.exists() else '=== demo-' + sys.argv[1])\n",
        encoding="utf-8")
    app = web.App(roles, lambda: "s3cret", [sys.executable, str(publish)], [sys.executable, str(check)],
                  ("el9", "el10"), user="demoadmin")
    server = ThreadingHTTPServer(("127.0.0.1", 0), web.handler(app, delay=0, hosts=("puppet.selsudo.test",)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/"

    def call(path="", form=None, password="s3cret", token=True, host=None):
        data = None
        if form is not None:
            if token:
                form = {"token": app.token, **form}
            data = urllib.parse.urlencode(form).encode()
        request = urllib.request.Request(url + path, data=data)
        if host:
            request.add_header("Host", host)
        if password is not None:
            request.add_header("Authorization", "Basic " + base64.b64encode(f"demoadmin:{password}".encode()).decode())
        try:
            with urllib.request.urlopen(request, timeout=30) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    call.app = app
    yield roles, call
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("password", [None, "", "wrong", "s3cre"])
def test_needs_the_password(site, password):
    roles, call = site
    assert call(password=password)[0] == 401
    assert call(form={"action": "new", "new": "other"}, password=password)[0] == 401
    assert not (roles / "other.yaml").exists()


def test_without_sign_in(site):
    roles, call = site
    call.app.password = None
    assert call(password=None)[0] == 200
    assert call(password=None, host="attacker.example:2280")[0] == 403
    assert call(form={"action": "new", "new": "other"}, password=None, host="attacker.example")[0] == 403
    assert call(form={"action": "new", "new": "other"}, password=None, token=False)[0] == 403
    assert not (roles / "other.yaml").exists()
    assert call(form={"action": "new", "new": "other"}, password=None, host="192.0.2.7:2280")[0] == 200


def test_lists_and_shows_files_escaped(site):
    roles, call = site
    (roles / "x.yaml").write_text("</textarea><script>alert(1)</script>\n", encoding="utf-8")
    status, body = call("?file=x.yaml")
    assert status == 200 and "myapp.yaml" in body
    assert "<script>" not in body and "&lt;script&gt;" in body


def test_forged_request_changes_nothing(site):
    roles, call = site
    for token in ("", "0" * 64, "ö"):
        form = {"action": "publish", "file": "myapp.yaml", "text": "changed", "token": token}
        status, body = call(form=form, token=False)
        assert status == 403 and "args" not in body
    assert (roles / "myapp.yaml").read_text(encoding="utf-8") == "name: myapp\n"


@pytest.mark.parametrize("name", ["../publish.py", "/etc/passwd", "absent.txt", "none.yaml", ".x.yaml"])
def test_only_existing_role_files_are_written(site, name):
    roles, call = site
    before = {p: p.read_bytes() for p in roles.parent.rglob("*") if p.is_file()}
    assert call(form={"action": "save", "file": name, "text": "x"})[0] == 400
    assert {p: p.read_bytes() for p in roles.parent.rglob("*") if p.is_file()} == before


def test_save_writes_unix_line_ends_and_does_not_build(site):
    roles, call = site
    status, body = call(form={"action": "save", "file": "myapp.yaml", "text": "name: myapp\r\n# x"})
    assert status == 200 and "args" not in body
    assert (roles / "myapp.yaml").read_bytes() == b"name: myapp\n# x\n"
    assert [p.name for p in roles.iterdir()] == ["myapp.yaml"]


@pytest.mark.parametrize("action, args", [("test", "[&#x27;--test&#x27;]"), ("publish", "[]")])
def test_build_runs_publish_without_force(site, action, args):
    _, call = site
    status, body = call(form={"action": action, "file": "myapp.yaml", "text": "name: myapp"})
    assert status == 200 and f"args {args}" in body and "--force&#x27;" not in body


@pytest.mark.parametrize("action, args", [("test", "[&#x27;--test&#x27;, &#x27;--force&#x27;]"),
                                          ("publish", "[&#x27;--force&#x27;]")])
def test_force_only_when_ticked(site, action, args):
    _, call = site
    body = call(form={"action": action, "file": "myapp.yaml", "text": "name: myapp", "force": "1"})[1]
    assert f"args {args}" in body
    # Not remembered: the next page has the box unticked.
    assert 'name="force" value="1">' in body and "checked" not in body


def test_failed_build_is_reported(site):
    _, call = site
    body = call(form={"action": "publish", "file": "myapp.yaml", "text": "BROKEN"})[1]
    assert "The build failed" in body


@pytest.mark.parametrize("text, pointed_out", [("name: myapp", False), ("# WARNME", True)])
def test_warnings_are_pointed_out(site, text, pointed_out):
    _, call = site
    body = call(form={"action": "test", "file": "myapp.yaml", "text": text})[1]
    assert ("Read the warnings below" in body) == pointed_out


@pytest.mark.parametrize("report, summary", [
    ("OK    a\nOK    b", "no errors or warnings"),
    ("OK    a\nWARN  b\nERROR c\nERROR d", "errors: 2, warnings: 1"),
    (None, "no report"),
])
def test_check_servers_saves_nothing(site, report, summary):
    roles, call = site
    if report is not None:
        (roles.parent / "el9.txt").write_text(report + "\n<b>x</b>", encoding="utf-8")
    status, body = call(form={"action": "check", "file": "myapp.yaml", "text": "unsaved"})
    assert status == 200 and f"el9: {summary}" in body and "el10: no report" in body
    assert "unsaved" in body and "args" not in body and "<b>" not in body
    assert (roles / "myapp.yaml").read_text(encoding="utf-8") == "name: myapp\n"
    assert call(form={"action": "check"})[0] == 200


def test_new_file_is_a_valid_role_file(site):
    roles, call = site
    assert call(form={"action": "new", "new": "webshop"})[0] == 200
    cfg = load(roles / "webshop.yaml")
    assert cfg.module == "selsudo_webshop" and not cfg.warnings
    assert call(form={"action": "new", "new": "webshop"})[0] == 400
    assert call(form={"action": "new", "new": "../x"})[0] == 400


def test_new_full_root_file_is_a_valid_role_file(site):
    roles, call = site
    status, body = call(form={"action": "newfull", "new": "ops"})
    assert status == 200 and "full_root: true" in body
    cfg = load(roles / "ops.yaml")
    assert cfg.module == "selsudo_ops" and not cfg.warnings
    assert cfg.roles[0].full_root and [r.path for r in cfg.roles[0].deny] == ["/etc/shadow"]


@pytest.mark.parametrize("example", ["HELP_FILES", "HELP_FULL_ROOT"])
def test_help_examples_build_without_warnings(tmp_path, example):
    path = tmp_path / "example.yaml"
    path.write_text(getattr(web, example), encoding="utf-8")
    assert not load(path).warnings


def role_file(path, kind):
    role = {"group": "g", "full_root": True, "deny": [path]} if kind == "deny" else \
        {"group": "g", "files": [{"path": path, "access": "read"}]}
    return {"name": "x", "roles": {"xadmin": role}}


@pytest.mark.parametrize("kind", ["files", "deny"])
def test_help_lists_tell_the_truth(kind):
    for path, _ in web.PATHS_ACCEPTED:
        assert not from_dict(role_file(path, kind)).warnings
    for path, _ in web.PATHS_REJECTED:
        with pytest.raises(RoleFileError):
            from_dict(role_file(path, kind))


def test_page_ends_with_the_help(site):
    _, call = site
    assert "How to write a role file" in call()[1]


def test_reads_the_password_file(tmp_path):
    path = tmp_path / "passwords.txt"
    path.write_text("dave aaa\ndemoadmin bbb\n", encoding="utf-8")
    assert web.read_password(path, "demoadmin") == "bbb"


# Git mode: a bare repository stands in for the remote, a clone for the interface's working copy.

ROLE = 'name: {n}\nroles:\n  {n}admin:\n    group: {g}\n    files:\n      - {{path: "/etc/{n}(/.*)?", access: manage}}\n'


def git(cwd, *args):
    return subprocess.run(["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          capture_output=True, text=True, check=True).stdout


@pytest.fixture
def repo(tmp_path):
    if not shutil.which("git"):
        pytest.skip("git is not installed")
    origin = tmp_path / "origin.git"
    git(tmp_path, "init", "--quiet", "--bare", "-b", "main", str(origin))
    seed = tmp_path / "seed"
    git(tmp_path, "clone", "--quiet", str(origin), str(seed))
    (seed / "roles").mkdir()
    (seed / "roles" / "myapp.yaml").write_text(ROLE.format(n="myapp", g="myapp-admins"), encoding="utf-8")
    (seed / "README").write_text("control repository\n", encoding="utf-8")
    git(seed, "checkout", "--quiet", "-b", "main")
    git(seed, "add", ".")
    git(seed, "commit", "--quiet", "-m", "seed")
    git(seed, "push", "--quiet", "origin", "main")
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "--quiet", str(origin), str(clone))
    app = web.App(git=web.GitRepo(clone), password=None)
    assert app.refresh() == ""

    def post(**form):
        return app.post({"token": app.token, **form})

    def remote(ref, path):
        return git(origin, "show", f"{ref}:{path}")

    return app, post, remote, origin


def branches(origin):
    return git(origin, "for-each-ref", "--format=%(refname:short)", "refs/heads").split()


def test_git_commit_goes_to_its_branch_only(repo):
    _app, post, remote, origin = repo
    text = ROLE.format(n="myapp", g="myapp-admins") + "# changed\n"
    status, body = post(action="commit", file="myapp.yaml", text=text)
    assert status == 200 and "Committed" in body and "to branch selsudo-web and pushed" in body
    assert remote("selsudo-web", "roles/myapp.yaml") == text
    assert "# changed" not in remote("main", "roles/myapp.yaml")          # main is untouched
    log = git(origin, "log", "-1", "--format=%an <%ae>|%s|%b", "selsudo-web")
    assert log.startswith("selsudo web <selsudo-web@localhost>|selsudo web: myapp.yaml|") and "no sign-in" in log
    # The next commit builds on the branch, not on main again.
    post(action="commit", file="myapp.yaml", text=text + "# again\n")
    assert git(origin, "rev-list", "--count", "main..selsudo-web").strip() == "2"


def test_git_lint_failure_commits_nothing(repo):
    app, post, _remote, origin = repo
    clash = ROLE.format(n="other", g="myapp-admins")                         # myapp's group
    status, body = post(action="commit", file="other.yaml", text=clash)
    assert status == 200 and "Not committed" in body
    assert "group myapp-admins is in both myapp.yaml and other.yaml" in body
    assert "other.yaml" not in app.files() and "group: myapp-admins" in body  # the text stays in the editor
    assert branches(origin) == ["main"]


def test_git_lint_only_commits_nothing(repo):
    app, post, _remote, origin = repo
    _, body = post(action="lint", file="new.yaml", text=ROLE.format(n="new", g="new-admins"))
    assert "selsudo lint passed. Nothing was committed." in body and "myapp present" in body
    assert "new.yaml" not in app.files() and branches(origin) == ["main"]


def test_git_new_file_is_committed_only_when_saved(repo):
    app, post, remote, origin = repo
    status, body = post(action="new", new="webshop")
    assert status == 200 and "not saved yet" in body and "webshop.yaml" not in app.files()
    assert branches(origin) == ["main"]
    text = ROLE.format(n="webshop", g="webshop-admins")
    assert "Committed" in post(action="commit", file="webshop.yaml", text=text)[1]
    assert remote("selsudo-web", "roles/webshop.yaml") == text
    assert "webshop.yaml" in app.files()


def test_git_unchanged_text_is_no_commit(repo):
    _app, post, _remote, origin = repo
    body = post(action="commit", file="myapp.yaml", text=ROLE.format(n="myapp", g="myapp-admins"))[1]
    assert "No change" in body and branches(origin) == ["main"]


@pytest.mark.parametrize("name", ["../x.yaml", "absent.txt", ".x.yaml", "roles/x.yaml"])
def test_git_only_role_file_names(repo, name):
    _app, post, _remote, origin = repo
    assert post(action="commit", file=name, text="x")[0] == 400
    assert branches(origin) == ["main"]


def test_git_push_failure_keeps_the_text(repo, tmp_path):
    app, post, _remote, origin = repo
    text = ROLE.format(n="myapp", g="myapp-admins") + "# lost?\n"
    # The remote refuses every push.
    hook = origin / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho refused >&2\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    _, body = post(action="commit", file="myapp.yaml", text=text)
    assert "Not committed: git failed" in body and "# lost?" in body and "refused" in body
    assert branches(origin) == ["main"]
    assert "# lost?" not in app.read("myapp.yaml")                           # the working copy is clean again


def test_git_page_warns_without_sign_in(repo):
    app, _post, _remote, _origin = repo
    page = app.page("myapp.yaml")
    assert "No sign-in" in page and "Save and commit" in page and 'name="force"' not in page
    assert "Check servers" not in page                                        # no --check given


def _raw_server(tmp_path, password):
    """A bare server on a directory, for requests urllib cannot make (no Content-Length)."""
    roles = tmp_path / "roles"
    roles.mkdir()
    app = web.App(roles, password, [sys.executable, "-c", "pass"], user="demoadmin")
    server = ThreadingHTTPServer(("127.0.0.1", 0), web.handler(app, delay=0))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _raw_request(server, method, headers):
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=30)
    try:
        conn.putrequest(method, "/", skip_accept_encoding=True)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        r = conn.getresponse()
        return r.status, r.read().decode()
    finally:
        conn.close()
        server.shutdown()
        server.server_close()


def test_post_without_length_is_411_not_413(tmp_path):
    server = _raw_server(tmp_path, lambda: "s3cret")
    auth = "Basic " + base64.b64encode(b"demoadmin:s3cret").decode()
    status, body = _raw_request(server, "POST", {"Authorization": auth})
    assert status == 411 and "Content-Length" in body


def test_unreadable_password_file_is_a_server_error(tmp_path):
    def unreadable():
        raise PermissionError(13, "Permission denied")

    server = _raw_server(tmp_path, unreadable)
    auth = "Basic " + base64.b64encode(b"demoadmin:x").decode()
    status, body = _raw_request(server, "GET", {"Authorization": auth})
    assert status == 500 and "password file" in body


@pytest.mark.parametrize("host,ok", [
    ("192.0.2.7", True), ("::1", True), ("localhost", True), ("puppet.example", True),
    ("cafe", False), ("beef", False), ("attacker.example", False), ("", False),
])
def test_allowed_host_without_sign_in(host, ok):
    # Only real addresses, localhost and names given with --host: an all-hex name like "cafe" is a name.
    assert web.allowed_host(host, ("puppet.example",)) is ok


def test_git_errors_hide_credentials_in_urls(tmp_path, monkeypatch):
    def failing(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 128, "", "fatal: repository 'https://bob:s3cret@git.example/r/' not found")
    monkeypatch.setattr(web.subprocess, "run", failing)
    with pytest.raises(web.GitError) as e:
        web.GitRepo(tmp_path).git("fetch")
    assert "s3cret" not in str(e.value) and "https://***@git.example/r/" in str(e.value)


def test_sign_in_page_does_not_name_the_account(site):
    _, call = site
    status, body = call(password="wrong")
    assert status == 401 and "demoadmin" not in body


# serve: what the command line turns into. The server and the TLS context are stand-ins, so nothing listens.

def parse(*argv):
    ap = argparse.ArgumentParser()
    web.add_arguments(ap)
    return ap.parse_args(["--cert", "c.pem", "--key", "k.pem", *argv])


@pytest.fixture
def served(monkeypatch):
    seen = {}

    class Server:
        socket = "plain socket"

        def __init__(self, address, handler):
            seen["address"], seen["server"] = address, self

        def serve_forever(self):
            seen["served"] = self.socket

    class Context:
        def __init__(self, protocol):
            seen["protocol"], seen["context"] = protocol, self

        def load_cert_chain(self, cert, key):
            seen["cert"] = (cert, key)

        def wrap_socket(self, sock, **kw):
            seen["wrapped"] = (sock, kw)
            return "TLS socket"

    def handler(app, hosts=()):
        seen["app"], seen["hosts"] = app, hosts

    monkeypatch.setattr(web, "ThreadingHTTPServer", Server)
    monkeypatch.setattr(web.ssl, "SSLContext", Context)
    monkeypatch.setattr(web, "handler", handler)
    return seen


def test_arguments_default_to_a_local_signed_in_server():
    args = parse()
    assert (args.login, args.user, args.bind, args.port) == ("basic", "admin", "127.0.0.1", 8443)
    assert (args.branch, args.base, args.author) == ("selsudo-web", "main", "selsudo web <selsudo-web@localhost>")
    assert (args.git, args.roles, args.publish, args.check, args.password_file) == (None,) * 5
    assert args.targets == "" and args.host == [] and args.group_hint == web.GROUP_HINT


@pytest.mark.parametrize("missing", ["--cert", "--key"])
def test_arguments_require_tls(missing):
    ap = argparse.ArgumentParser()
    web.add_arguments(ap)
    other = {"--cert": "--key", "--key": "--cert"}[missing]
    with pytest.raises(SystemExit):
        ap.parse_args([other, "x.pem"])


@pytest.mark.parametrize("argv, message", [
    ((), "give either --git CLONE"),
    (("--git", "c", "--publish", "p"), "give either --git CLONE"),
    (("--publish", "p"), "directory mode needs --roles DIR"),
    (("--publish", "p", "--roles", "r"), "--login basic needs --password-file"),
])
def test_serve_refuses_to_start(served, argv, message):
    with pytest.raises(SystemExit, match=message):
        web.serve(parse(*argv))
    assert "address" not in served


def test_serve_directory_mode(served, tmp_path, capsys):
    passwords = tmp_path / "passwords.txt"
    passwords.write_text("admin aaa\ndave bbb\n", encoding="utf-8")
    args = parse("--roles", str(tmp_path), "--publish", "build 'a b'", "--check", "check -q",
                 "--targets", "el9,,el10", "--password-file", str(passwords), "--user", "dave",
                 "--host", "one.example", "--host", "two.example", "--bind", "192.0.2.1", "--port", "9",
                 "--group-hint", "ask us")
    assert web.serve(args) == 0
    app = served["app"]
    assert app.git is None and app.roles == tmp_path
    assert app.publish == ["build", "a b"] and app.check == ["check", "-q"] and app.targets == ("el9", "el10")
    assert app.user == "dave" and app.password() == "bbb" and app.group_hint == "ask us"
    passwords.write_text("dave ccc\n", encoding="utf-8")
    assert app.password() == "ccc"                                            # read at each sign-in
    assert served["hosts"] == ("one.example", "two.example") and served["address"] == ("192.0.2.1", 9)
    assert served["protocol"] == web.ssl.PROTOCOL_TLS_SERVER and served["cert"] == ("c.pem", "k.pem")
    assert served["context"].minimum_version == web.ssl.TLSVersion.TLSv1_2
    assert served["wrapped"] == ("plain socket", {"server_side": True, "do_handshake_on_connect": False})
    assert served["served"] == "TLS socket"
    assert capsys.readouterr().out == f"selsudo web on 192.0.2.1:9 (directory {tmp_path})\n"


def test_serve_without_sign_in_says_so(served, tmp_path, capsys):
    assert web.serve(parse("--roles", str(tmp_path), "--publish", "p", "--login", "off")) == 0
    assert served["app"].password is None
    assert capsys.readouterr().out.endswith(", NO SIGN-IN\n")


@pytest.mark.parametrize("argv, roles", [((), "roles"), (("--roles", "site/roles"), "site/roles")])
def test_serve_git_mode(served, monkeypatch, tmp_path, capsys, argv, roles):
    synced = []
    monkeypatch.setattr(web.GitRepo, "sync", lambda self: synced.append(self))
    args = parse("--git", str(tmp_path), "--branch", "b", "--base", "m", "--author", "A <a@example>",
                 "--login", "off", *argv)
    assert web.serve(args) == 0
    git_repo = served["app"].git
    assert git_repo == web.GitRepo(tmp_path, roles, "b", "m", "A <a@example>")
    assert synced == [git_repo] and served["app"].roles == tmp_path / roles
    assert f"(git {tmp_path}, branch b)" in capsys.readouterr().out


def test_serve_does_not_start_when_git_fails(served, monkeypatch, tmp_path):
    def fail(self):
        raise web.GitError("git fetch: no remote")
    monkeypatch.setattr(web.GitRepo, "sync", fail)
    with pytest.raises(SystemExit, match="selsudo web: git fetch: no remote"):
        web.serve(parse("--git", str(tmp_path), "--login", "off"))
    assert "address" not in served
