"""Build a small enrollment system with a Git history that leaks on purpose.

    python examples/make_demo.py demo
    leakwhy scan demo
All names and numbers are made up.
"""
import os
import subprocess
import sys

STEPS = [
    ("2026-03-02", "Add login and enrollment", {"auth.py": '''import logging

logger = logging.getLogger(__name__)


def login(student_no, password, db):
    user = db.find(student_no)
    if user is None:
        return None
    return user if user.check(password) else None
''', "records.py": '''import requests


def show_grades(student):
    return {"grades": student.grades}
'''}),
    ("2026-04-10", "Debug login error for transferees, see #212", {"auth.py": '''import logging

logger = logging.getLogger(__name__)


def login(student_no, password, db):
    print("login attempt", student_no)
    user = db.find(student_no)
    if user is None:
        return None
    return user if user.check(password) else None
'''}),
    ("2026-04-18", "Fixes #212: pad old student numbers with zeros", {"auth.py": '''import logging

logger = logging.getLogger(__name__)


def login(student_no, password, db):
    print("login attempt", student_no)
    user = db.find(student_no.zfill(9))
    if user is None:
        return None
    return user if user.check(password) else None
'''}),
    ("2026-05-20", "Record grade changes for the registrar audit", {"records.py": '''import logging

logger = logging.getLogger(__name__)


def show_grades(student):
    return {"grades": student.grades}


def change_grade(student, subject, grade):
    logger.info("grade change %s %s %s", student.student_no, subject, grade)
    student.grades[subject] = grade
'''}),
    ("2026-06-11", "Reformat with black", {"auth.py": '''import logging

logger = logging.getLogger(__name__)


def login(student_no, password, db):
    print(
        "login attempt",
        student_no,
    )
    user = db.find(student_no.zfill(9))
    if user is None:
        return None
    return user if user.check(password) else None
'''}),
    ("2026-06-30", "update", {"notify.py": '''import requests


def text_guardian(student):
    message = f"{student.full_name} is now enrolled."
    requests.post("https://sms.example.com/send", json={"to": student.phone, "text": message})
'''}),
]


def build(folder):
    os.makedirs(folder, exist_ok=False)
    def git(*a, **env):
        subprocess.run(["git", "-C", folder, *a], check=True, capture_output=True,
                       env={**os.environ, **env})
    git("init", "-q", "-b", "main")
    for date, message, files in STEPS:
        for name, body in files.items():
            with open(os.path.join(folder, name), "w", encoding="utf-8") as fh:
                fh.write(body)
        git("add", "-A")
        stamp = f"{date}T09:00:00+08:00"
        git("-c", "user.name=Demo", "-c", "user.email=demo@example.com", "-c", "commit.gpgsign=false",
            "commit", "-q", "-m", message, GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp)


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "demo")
