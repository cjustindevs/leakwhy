"""Held-out detection cases. Written after version 0.1.0 was frozen; run once.

`# LEAK:x` marks a line where a report is correct. A mark used on two lines means
either line is accepted. Any report on an unmarked line is a false alarm.
"""
CASES = {}


def case(group, name, code):
    CASES[f"{group}/{name}"] = code


# ---- direct: the personal name stands in the sink itself
case("direct", "print_arg", '''
def find(student_no):
    print("searching", student_no)  # LEAK:a
''')
case("direct", "log_percent", '''
import logging
log = logging.getLogger("app")
def enroll(student):
    log.info("enrolled %s (%s)", student.full_name, student.section)  # LEAK:a
''')
case("direct", "format_call", '''
def greet(patient):
    print("Patient: {}".format(patient["diagnosis"]))  # LEAK:a
''')
case("direct", "percent_operator", '''
def pay(employee):
    print("salary is %d" % employee.salary)  # LEAK:a
''')
case("direct", "exception_text", '''
def check(email):
    if "@" not in email:
        raise ValueError("bad email " + email)  # LEAK:a
''')
case("direct", "http_params", '''
import requests
def verify(philhealth_no):
    return requests.get("https://api.test/verify", params={"id": philhealth_no})  # LEAK:a
''')
case("direct", "camel_case", '''
def save(contactNumber, birthDate):
    print(contactNumber)  # LEAK:a
    print(birthDate)  # LEAK:b
''')
case("direct", "filipino", '''
def itala(pangalan, edad):
    print(f"{pangalan}, {edad} taon")  # LEAK:a
''')
case("direct", "self_logger", '''
class Service:
    def __init__(self, logger):
        self.logger = logger
    def reset(self, user, otp):
        self.logger.warning("code for %s: %s", user.id, otp)  # LEAK:a
''')
case("direct", "flask_app_logger", '''
from flask import current_app, request
def register():
    current_app.logger.debug("signup %s", request.form["email"])  # LEAK:a
''')

# ---- flow: the value is renamed, built or unpacked first
case("flow", "rename_twice", '''
def notify(user):
    a = user.email
    b = a.strip().lower()
    print("sending to", b)  # LEAK:a
''')
case("flow", "fstring_variable", '''
import logging
def enroll(student_no, subject):
    line = f"{student_no} -> {subject}"
    logging.info(line)  # LEAK:a
''')
case("flow", "tuple_unpack", '''
def split(record):
    student_no, gpa = record
    who = student_no
    print(who)  # LEAK:a
''')
case("flow", "augmented", '''
def build(patient):
    out = "Report: "
    out += patient.diagnosis
    print(out)  # LEAK:a
''')
case("flow", "loop", '''
def dump(grades):
    for g in grades:
        print(g)  # LEAK:a
''')
case("flow", "comprehension", '''
def dump(students):
    mails = [s.email for s in students]
    print(mails)  # LEAK:a
''')
case("flow", "branch", '''
def show(user, short):
    if short:
        text = "user"
    else:
        text = user.phone
    print(text)  # LEAK:a
''')
case("flow", "dict_then_json", '''
import json
def dump(student):
    row = {"lrn": student.lrn, "year": 4}
    print(json.dumps(row))  # LEAK:a
''')
case("flow", "list_append", '''
def dump(user):
    parts = []
    parts.append(user.email)
    print(parts)  # LEAK:a
''')
case("flow", "dict_update", '''
def dump(user):
    row = {}
    row.update(mail=user.email)
    print(row)  # LEAK:a
''')
case("flow", "database_row", '''
def dump(cursor):
    cursor.execute("SELECT email FROM users")
    row = cursor.fetchone()
    print(row[0])  # LEAK:a
''')
case("flow", "walrus", '''
def dump(request):
    if (m := request.args.get("mobile")):
        print(m)  # LEAK:a
''')

# ---- across functions
case("calls", "wrapper", '''
import logging
def audit(text):
    logging.info(text)  # LEAK:a
def drop(student_no):
    audit("dropped " + student_no)  # LEAK:a
''')
case("calls", "two_levels", '''
def out(x):
    print(x)  # LEAK:a
def relay(y):
    out(y)  # LEAK:a
def run(passport_no):
    relay(passport_no)  # LEAK:a
''')
case("calls", "return_value", '''
def label(student):
    return student.last_name + ", " + student.first_name
def run(student):
    print(label(student))  # LEAK:a
''')
case("calls", "method", '''
class Mailer:
    def _trace(self, item):
        print(item)  # LEAK:a
    def send(self, email):
        self._trace(email)  # LEAK:a
''')
case("calls", "keyword_argument", '''
def note(level, text):
    print(level, text)  # LEAK:a
def run(blood_type):
    note("info", text=blood_type)  # LEAK:a
''')
case("calls", "called_before_defined", '''
def run(gwa):
    show(gwa)  # LEAK:a
def show(v):
    print(v)  # LEAK:a
''')
case("calls", "attribute_between_methods", '''
class Form:
    def load(self, request):
        self.value = request.form["birthday"]
    def dump(self):
        print(self.value)  # LEAK:a
''')
case("calls", "nested_function", '''
def outer(email):
    def inner():
        print(email)  # LEAK:a
    inner()
''')
case("calls", "instance_method", '''
class Log:
    def write_line(self, text):
        print(text)  # LEAK:a
def run(email):
    log_file = Log()
    log_file.write_line(email)  # LEAK:a
''')
case("calls", "star_args", '''
def note(*parts):
    print(*parts)  # LEAK:a
def run(email):
    note("to", email)  # LEAK:a
''')

# ---- objects that show their fields
case("objects", "dataclass", '''
from dataclasses import dataclass
@dataclass
class Patient:
    full_name: str
    diagnosis: str
def admit(p: Patient):
    print("admitted", p)  # LEAK:a
''')
case("objects", "custom_str", '''
class Student:
    def __init__(self, n, g):
        self.student_no = n
        self.gpa = g
    def __str__(self):
        return f"{self.student_no}: {self.gpa}"
def show(n, g):
    s = Student(n, g)
    print(s)  # LEAK:a
''')
case("objects", "vars", '''
from dataclasses import dataclass
@dataclass
class User:
    email: str
def show(u: User):
    print(vars(u))  # LEAK:a
''')
case("objects", "dunder_dict", '''
class User:
    def __init__(self, email):
        self.email = email
def show(email):
    u = User(email)
    print(u.__dict__)  # LEAK:a
''')
case("objects", "whole_form", '''
from flask import request
def register():
    print(request.form)  # LEAK:a
''')
case("objects", "inherited_dataclass", '''
from dataclasses import dataclass
@dataclass
class Person:
    full_name: str
@dataclass
class Student(Person):
    section: str
def show(s: Student):
    print(s)  # LEAK:a
''')

# ---- safe code that looks risky
case("safe", "masked", '''
def run(email):
    print(mask_email(email))
''')
case("safe", "hashed", '''
import hashlib
def run(student_no):
    key = hashlib.sha256(student_no.encode()).hexdigest()
    print(key)
''')
case("safe", "length", '''
def run(password):
    print("length", len(password))
''')
case("safe", "count", '''
def run(students):
    email_count = sum(1 for s in students if s.active)
    print(email_count)
''')
case("safe", "message_only", '''
def run(email):
    if not email:
        print("Email is required")
''')
case("safe", "input_prompt", '''
def run():
    email = input("Enter email: ")
    save(email)
    print("Saved")
''')
case("safe", "file_name", '''
def run(file_name, host_address):
    print(file_name)
''')
case("safe", "ip_address", '''
def run(ip_address):
    print("request from", ip_address)
''')
case("safe", "comparison", '''
def run(grade):
    print(grade >= 75)
''')
case("safe", "dict_safe_key", '''
def run(email):
    row = {"email": email, "status": "ok"}
    print(row["status"])
''')
case("safe", "overwritten", '''
def run(user):
    text = user.email
    text = "hidden"
    print(text)
''')
case("safe", "repr_hidden", '''
from dataclasses import dataclass, field
@dataclass
class User:
    id: int
    email: str = field(repr=False)
def run(u: User):
    print(u)
''')
case("safe", "error_field_name", '''
def run(form):
    raise ValueError("missing field: email")
''')
case("safe", "email_subject", '''
def run(email_subject, email_template):
    print(email_subject, email_template)
''')
case("safe", "return_to_caller", '''
def run(student):
    return {"email": student.email}
''')
case("safe", "sliced_last_four", '''
def run(card_number):
    print("card ending in", card_number[-4:])
''')
case("safe", "grade_level_menu", '''
GRADES = ["A", "B", "C"]
def run():
    print("Allowed:", GRADES)
''')
case("safe", "age_of_cache", '''
def run(cache):
    age = cache.now() - cache.created
    print("cache age", age)
''')
case("safe", "web_page_address", '''
def run(server):
    address = f"http://{server.host}:{server.port}"
    print("listening on", address)
''')
case("safe", "function_named_mail", '''
def run(mailer, user):
    sent = mailer.deliver(user.email)
    print("sent?", sent)
''')
case("safe", "asterisks", '''
def run(password):
    print("*" * len(password))
''')
case("safe", "constant_sample", '''
def run():
    email = "sample@example.com"
    print(email)
''')
