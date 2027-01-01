import textwrap

import pytest

from leakwhy.scanner import scan
from leakwhy.taxonomy import classify


def leaks(tmp_path, code, **files):
    (tmp_path / "app.py").write_text(textwrap.dedent(code), encoding="utf-8")
    for name, body in files.items():
        (tmp_path / f"{name}.py").write_text(textwrap.dedent(body), encoding="utf-8")
    return scan(str(tmp_path))[0]


@pytest.mark.parametrize("name,law", [
    ("student_no", "PI"), ("studentNo", "PI"), ("email", "PI"), ("birthDate", "SPI"),
    ("gwa", "SPI"), ("philhealth_no", "SPI"), ("password", "CRED"), ("pangalan", "PI"),
    ("student_name", "PI"), ("guardian_email_address", "PI"), ("address_line_1", "PI")])
def test_personal_names(name, law):
    assert classify(name).law == law


@pytest.mark.parametrize("name", ["file_name", "ip_address", "email_sent", "is_email", "grade_count",
                                  "password_field", "name", "upgrade", "page", "message", "address_list_url", "email_id",
                                  "passwordManager", "maxAgeMs", "learner_can_edit_password_setting"])
def test_other_names(name):
    assert classify(name) is None


def test_owner_gives_name_its_meaning():
    assert classify("name", "student") and not classify("name", "file")


def test_direct_and_fstring(tmp_path):
    f = leaks(tmp_path, """
        def a(student_no): print(f"login {student_no}")
    """)
    assert [(x.line, x.sink, x.severity) for x in f] == [(2, "console", "MEDIUM")]


def test_renamed_variable(tmp_path):
    f = leaks(tmp_path, """
        import logging
        def a(email):
            x = email.lower()
            logging.info(x)
    """)
    assert f[0].fields == ["email"]


def test_masked_value_is_clean(tmp_path):
    assert not leaks(tmp_path, """
        def a(email):
            email = mask(email)
            print(email, len(email))
    """)


def test_dictionary_is_field_sensitive(tmp_path):
    f = leaks(tmp_path, """
        def a(email):
            d = {"email": email, "ok": True}
            print(d["ok"])
            print(d)
    """)
    assert [x.line for x in f] == [5]


def test_helper_function_reports_the_call(tmp_path):
    f = leaks(tmp_path, """
        def note(msg): print(msg)
        def a(grade): note(grade)
        def b(): note("ready")
    """)
    assert [x.line for x in f] == [3] and "note()" in f[0].via


def test_helper_in_another_file(tmp_path):
    f = leaks(tmp_path, """
        from util import note
        def a(grade): note(grade)
    """, util="def note(msg):\n    print(msg)\n")
    assert [(x.file, x.line) for x in f] == [("app.py", 3)]


def test_dataclass_shows_its_fields(tmp_path):
    f = leaks(tmp_path, """
        from dataclasses import dataclass, field
        @dataclass
        class Student:
            email: str
            gpa: float = field(repr=False)
        def a(s: Student): print(s)
    """)
    assert f[0].fields == ["email"]


def test_network_and_exception(tmp_path):
    f = leaks(tmp_path, """
        import requests
        def a(email, gpa):
            requests.post("https://x.test", json={"to": email})
            raise ValueError(f"bad {gpa}")
    """)
    assert [x.sink for x in f] == ["network", "exception"]


def test_allow_needs_a_reason(tmp_path):
    f = leaks(tmp_path, """
        def a(email):
            print(email)  # leakwhy: allow the user asked to see it
            print(email)  # leakwhy: allow
    """)
    assert f[0].allowed and not f[1].allowed


def test_bad_file_is_reported_not_fatal(tmp_path):
    (tmp_path / "old.py").write_text("print 'x'\n")
    assert scan(str(tmp_path))[1] == ["old.py"]


# ---- added in 0.2.0, each from a mistake found in the evaluation
def test_list_append_and_star_args(tmp_path):
    f = leaks(tmp_path, """
        def note(*parts): print(*parts)
        def a(email):
            rows = []
            rows.append(email)
            print(rows)
            note("to", email)
    """)
    assert [x.line for x in f] == [6, 7]


def test_inherited_dataclass_and_dict(tmp_path):
    f = leaks(tmp_path, """
        from dataclasses import dataclass
        @dataclass
        class Person:
            full_name: str
        @dataclass
        class Student(Person):
            section: str
        def a(s: Student): print(s)
        class User:
            def __init__(self, email): self.email = email
        def b(u: User): print(u.__dict__)
    """)
    assert [x.line for x in f] == [9, 12]


def test_settings_and_error_fields_are_not_people(tmp_path):
    assert not leaks(tmp_path, """
        import requests
        def a(settings, apiAddress):
            print(settings.ALERT_EMAILS)
            requests.get(apiAddress)
            raise ValidationError({"password_repeat": "does not match"})
    """)


def test_blood_type():
    assert classify("blood_type").law == "SPI"


def test_password_sent_to_a_service_is_not_removed(tmp_path):
    from leakwhy.advise import advise
    f = leaks(tmp_path, """
        import requests
        def a(password):
            requests.post("https://db.test", data={"p": password})
            print(password)
    """)
    assert [advise(x, None).action for x in f] == ["review", "remove"]
