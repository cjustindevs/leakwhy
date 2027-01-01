import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from leakwhy import cli, explain
from leakwhy.history import Commit, is_vague, purpose_of

sys.path.insert(0, str(Path(__file__).parent.parent / "examples"))
from make_demo import build  # noqa: E402


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    d = tmp_path_factory.mktemp("x") / "demo"
    build(str(d))
    return d


def by_file(demo):
    return {f.file: (f, w, a) for f, w, a, _ in cli.collect(str(demo))[0]}


def test_origin_ignores_reformatting(demo):
    _, why, advice = by_file(demo)["auth.py"]
    assert why.origin.subject.startswith("Debug login error")
    assert why.blamed != why.origin.sha
    assert advice.action == "remove"


def test_required_record_is_masked_not_removed(demo):
    assert by_file(demo)["records.py"][2].action == "mask"


def test_vague_commit_is_not_guessed(demo):
    _, why, advice = by_file(demo)["notify.py"]
    assert why.vague and why.purpose == "unknown" and advice.action == "review"


@pytest.mark.parametrize("m,v", [("update", True), ("Fix bug", True), ("first commit", True),
                                 ("Debug login timeout", False), ("Send SMS to guardians", False)])
def test_vague(m, v):
    assert is_vague(Commit("a", "", m)) is v


def test_filipino_purpose():
    assert purpose_of(Commit("a", "", "pansamantala lang para sa login")) == "diagnostic"


def test_subfolder_and_uncommitted_line(demo):
    f = demo / "sub"
    f.mkdir(exist_ok=True)
    (f / "x.py").write_text("def a(email):\n    print(email)\n")
    items = cli.collect(str(f))[0]
    assert items[0][1].origin is None and items[0][2].action == "review"


def test_exit_codes_and_formats(demo, capsys):
    assert cli.main(["scan", str(demo), "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"]
    assert cli.main(["scan", str(demo), "--format", "sarif", "--fail-on", "never"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
    assert cli.main(["scan", str(demo / "nope")]) == 2


def test_no_git(tmp_path):
    (tmp_path / "a.py").write_text("def a(email):\n    print(email)\n")
    assert cli.collect(str(tmp_path), history=False)[0][0][1] is None


@pytest.mark.parametrize("answer,kept", [("Added to debug a login error.", True),
                                         ("Added in commit deadbee1.", False)])
def test_ai_answer_with_unknown_commit_is_dropped(demo, answer, kept):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"response": answer}).encode())

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    f, w, a = by_file(demo)["auth.py"]
    got = explain.explain(f, w, a, "m", url=f"http://127.0.0.1:{srv.server_port}/")
    srv.shutdown()
    assert (got == answer) is kept


def test_ai_offline_is_fine(demo):
    f, w, a = by_file(demo)["auth.py"]
    assert explain.explain(f, w, a, "m", url="http://127.0.0.1:9/") is None


def test_hidden_terminal_codes_are_not_printed(demo):
    from leakwhy.report import text
    items = cli.collect(str(demo))[0]
    items[0][1].origin.subject = "ok\x1b[2J\u202e"
    assert "\x1b" not in text(items, 1, [], False) and "\u202e" not in text(items, 1, [], False)


@pytest.mark.parametrize("m,closed", [("Fixes #80", True), ("Does not fix #80 yet", False),
                                      ("Doesn't fix #80", False), ("See #80", False)])
def test_closing_words(m, closed):
    import re
    from leakwhy.history import CLOSES
    assert bool(re.search(CLOSES % "80", m, re.I)) is closed


def test_history_works_for_other_languages(tmp_path):
    pytest.importorskip("tree_sitter")
    def commit(msg, code):
        (tmp_path / "app.js").write_text(code)
        for a in (["add", "-A"], ["-c", "user.name=a", "-c", "user.email=a@b.c", "commit", "-qm", msg]):
            subprocess.run(["git", "-C", str(tmp_path), *a], check=True)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    commit("Start", "function go(user) {\n  run(user);\n}\n")
    commit("Debug empty cart #5", "function go(user) {\n  console.log(user.email);\n  run(user);\n}\n")
    commit("Fixes #5", "function go(user) {\n  console.log(user.email);\n  run(user, 1);\n}\n")
    commit("Format", "function go(user) {\n  console.log(\n    user.email,\n  );\n  run(user, 1);\n}\n")
    _, why, advice, _ = cli.collect(str(tmp_path))[0][0]
    assert why.origin.subject == "Debug empty cart #5" and advice.action == "remove"
