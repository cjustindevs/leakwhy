import pytest

from leakwhy.scanner import scan

pytest.importorskip("tree_sitter")


def lines(tmp_path, name, code):
    (tmp_path / name).write_text(code, encoding="utf-8")
    return [(f.line, f.sink) for f in scan(str(tmp_path))[0]]


@pytest.mark.parametrize("name,code,want", [
    ("a.js", 'const { email } = req.body;\nconsole.log(`hi ${email}`);\nconsole.log(email.length);\n'
             'localStorage.setItem("me", email);\n', [(2, "console"), (4, "storage")]),
    ("a.tsx", 'export function P({ student }: Props) {\n  console.log(student.gpa);\n  return <p>{student.gpa}</p>;\n}\n',
     [(2, "console")]),
    ("a.vue", '<template><p>{{ email }}</p></template>\n<script setup lang="ts">\nconst email = user.email\n'
              'console.log(email)\n</script>\n', [(4, "console")]),
    ("a.html", '<p>email</p>\n<script>\nconsole.log(user.email);\n</script>\n', [(3, "console")]),
    ("a.php", '<?php\n$e = $_POST["email"];\nerror_log("x $e");\necho $e;\n'
              'error_log(password_hash($_POST["password"], 1));\n', [(3, "console")]),
    ("A.java", 'class A { void f(String email) {\n  String x = email.trim();\n  System.out.println("a" + x);\n'
               '  log.info("n {}", email.length());\n} }\n', [(3, "console")]),
    ("a.cs", 'class A { void F(User user) {\n  _logger.LogInformation($"a {user.Email}");\n} }\n', [(2, "log")]),
    ("a.rb", 'def f\n  x = params[:birthday]\n  Rails.logger.info("x #{x}")\n  raise "no"\nend\n', [(3, "log")]),
    ("a.go", 'package m\nfunc f() {\n\tlog.Printf("%s", r.FormValue("birthday"))\n\tfmt.Println(len(email))\n}\n',
     [(3, "log")]),
])
def test_each_language(tmp_path, name, code, want):
    assert lines(tmp_path, name, code) == want


def test_helper_in_the_same_file(tmp_path):
    assert lines(tmp_path, "a.js", 'function note(m) { console.log(m); }\nnote(user.email);\nnote("ok");\n') == [(2, "console")]


def test_allow_comment_with_slashes(tmp_path):
    (tmp_path / "a.js").write_text("console.log(user.email); // leakwhy: allow shown to the owner\n")
    assert scan(str(tmp_path))[0][0].allowed == "shown to the owner"


def test_minified_file_is_skipped(tmp_path):
    assert lines(tmp_path, "a.min.js", "console.log(user.email)") == []


def test_missing_parser_is_reported(tmp_path, monkeypatch):
    from leakwhy import web
    monkeypatch.setattr(web, "available", lambda ext: (None, "PHP"))
    (tmp_path / "a.php").write_text("<?php")
    assert "leakwhy[web]" in scan(str(tmp_path))[1][0]


# ---- added in 0.3.1, each from a mistake found in public projects
@pytest.mark.parametrize("name,code", [
    ("a.js", "logger.info({ email_id: email.id, maxAgeMs });\n"),
    ("a.cs", "class A { void F(Plan plan) {\n throw new E(Keys.BillingAddress, plan.PasswordManager.Seats);\n} }\n"),
    ("a.go", "package m\nfunc f(u User) {\n\terr := send(u.Email)\n\tlog.Println(\"failed\", err)\n}\n"),
    ("a.rb", "Rails.logger.warn(\"sent #{channel_emails_sent_today}\")\n")])
def test_names_about_data_are_not_data(tmp_path, name, code):
    assert lines(tmp_path, name, code) == []
