"""Which identifiers look like personal data, in English and Filipino.

Classes follow the Philippine Data Privacy Act of 2012 (RA 10173), Section 3:
PI = personal information, SPI = sensitive personal information.
CRED (passwords, one-time codes) is not a class in the Act; it is kept separate.
"""
from __future__ import annotations

import re
from typing import NamedTuple, Optional, Tuple


class Kind(NamedTuple):
    category: str
    law: str  # PI, SPI or CRED


_TERMS = {
    Kind("identity", "PI"): """full_name first_name last_name middle_name surname given_name
        family_name pangalan apelyido""",
    Kind("contact", "PI"): """email e_mail phone mobile cellphone contact_no contact_number
        home_address street_address mailing_address address tirahan telepono""",
    Kind("identifier", "PI"): """student_no student_number student_id lrn employee_no employee_id
        patient_id roll_no roll_number matric_no""",
    Kind("government_id", "SPI"): """sss sss_no gsis tin tin_no philhealth pagibig pag_ibig umid
        passport passport_no national_id philsys ssn license_no aadhar aadhaar""",
    Kind("demographic", "SPI"): """birthday birthdate birth_date date_of_birth dob age civil_status
        marital_status religion ethnicity kaarawan edad relihiyon""",
    Kind("education", "SPI"): "grade grades gpa gwa cgpa transcript marka",
    Kind("health", "SPI"): """diagnosis diagnoses medical_history medical_record prescription
        blood_type allergies disability sakit""",
    Kind("financial", "PI"): """salary bank_account account_number card_number credit_card cvv
        sahod sweldo""",
    Kind("credential", "CRED"): "password passwd passcode otp otp_code pin_code",
}

# person_name, student.name and patient["name"] are personal; file.name is not.
PERSON = set("""student user patient customer employee teacher member client applicant resident
    guardian parent person faculty instructor professor estudyante pasyente empleyado guro
    magulang""".split())

# When one of these ends the identifier, it describes the data instead of holding it.
NOT_DATA = set("""template count field fields column columns label format form length valid
    enabled sent regex pattern error errors status type subject host server port backend path
    url required validator message msg body list_url exists confirmed verified hash hashed masked
    redacted service client sender limit max min level scale system report schema model class
    entry widget button serializer table page view title header policy strength id_type""".split())

_PHRASES = sorted(
    ((tuple(t.split("_")), kind) for kind, terms in _TERMS.items() for t in terms.split()),
    key=lambda p: -len(p[0]),
)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


# email_id points to a message and passwordManager is a product. A personal name has to end the
# identifier, or be followed only by words that still describe the same value.
SAME_VALUE = set("""value values string str text raw input old new current original normalized lower
    upper trimmed plain line field_value first second primary home work mobile number numbers no
    address addresses list array data info param arg var by for of in to from and with""".split())


def tokens(name: str) -> Tuple[str, ...]:
    parts = re.split(r"[^A-Za-z0-9]+", _CAMEL.sub("_", name))
    return tuple(p.lower() for p in parts if p)


def is_person(name: str) -> bool:
    toks = tokens(name)
    return bool(toks) and (toks[-1] in PERSON or toks[-1].rstrip("s") in PERSON)


# settings.ALERT_EMAILS and messages["email"] are about personal data, not from a person.
CONFIG_OWNERS = {"settings", "config", "configuration", "environ", "options", "messages", "constants"}
NOT_A_HOME = {"ip", "mac", "server", "host", "memory", "bind", "api", "web", "url", "listen"}


def classify(name: str, owner: str = "") -> Optional[Kind]:
    """Return the kind of personal data that `name` seems to hold, or None."""
    toks = tokens(name)
    kind = _classify(toks, owner)
    if kind and kind.law != "CRED":
        otoks = tokens(owner)
        if (otoks and otoks[-1] in CONFIG_OWNERS) or (name.isupper() and len(toks) > 1):
            return None
    return kind


def _classify(toks: Tuple[str, ...], owner: str) -> Optional[Kind]:
    if not toks or toks[0] in ("is", "has", "can", "should", "num", "n", "count"):
        return None
    if toks[-1] in NOT_DATA and toks[-2:] != ("blood", "type"):
        return None
    if toks[-1] in ("name", "names"):
        if (len(toks) > 1 and toks[-2] in PERSON) or (len(toks) == 1 and owner and is_person(owner)):
            return Kind("identity", "PI")
    for phrase, kind in _PHRASES:
        n = len(phrase)
        for i in range(len(toks) - n + 1):
            window = toks[i:i + n]
            if window == phrase or window == phrase[:-1] + (phrase[-1] + "s",):
                if phrase == ("address",) and i and toks[i - 1] in NOT_A_HOME:
                    return None
                rest = toks[i + n:]
                if any(w not in SAME_VALUE and not w.isdigit() and not _known(rest) for w in rest):
                    continue
                return kind
    return None


def _known(toks: Tuple[str, ...]) -> bool:
    """True when the remaining words are themselves a personal name, as in email_password."""
    return any(toks[-len(p):] == p for p, _ in _PHRASES)
