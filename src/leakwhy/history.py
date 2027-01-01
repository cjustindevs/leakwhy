"""Find the commit that first let a personal field reach a sink, and what it says."""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from typing import List, Optional

from .taxonomy import tokens

GIT = ["git", "--no-pager", "-c", "core.fsmonitor=false", "-c", "core.quotepath=false"]
ISSUE = re.compile(r"(?<![\w/])#(\d+)\b")
CLOSES = r"(?<!not )(?<!n't )\b(?:fix(?:e[sd])?|close[sd]?|resolve[sd]?|naayos)\b[^\n]{0,60}?#%s\b"

PURPOSES = [  # first match wins
    ("diagnostic", r"\bdebug\w*|\btrac(?:e|ing)\b|\btemp(?:orary|orarily)?\b|\binvestigat\w*|"
                   r"\btroubleshoot\w*|\bdiagnos(?:e|ing|tic|tics)\b|\breproduce\b|\bpang-?debug|"
                   r"\bpansamantala\b"),
    ("required", r"\baudit\w*|\bcompliance\b|\bregulat\w*|\bpolicy\b|\brequired by\b|\blegal\b"),
    ("functional", r"\bnotif\w*|\bsms\b|\bsend\w*|\bsync\w*|\bintegrat\w*|\bexport\w*|\breceipt\w*|"
                   r"\bdisplay\w*|\bshow\w*|\bmenu\b|\breport\w*"),
    ("mechanical", r"\breformat\w*|\bformat(?:ting)?\b|\bblack\b|\blint\w*|\brename\w*|\brefactor\w*|"
                   r"\bmove[ds]?\b|\bcleanup\b|\bclean up\b"),
]
VAGUE = set("""update updates updated fix fixes fixed change changes changed wip misc stuff commit
    initial first final done test testing minor small add added files file code edit edited new
    more some the a an and to of via upload uploaded save work version v main app py project
    latest modified modify improve improved improvements bug bugs readme create created""".split())


@dataclass
class Commit:
    sha: str
    date: str
    subject: str
    body: str = ""

    @property
    def text(self) -> str:
        return f"{self.subject}\n{self.body}"


@dataclass
class Why:
    origin: Optional[Commit] = None
    blamed: Optional[str] = None
    purpose: str = "unknown"
    vague: bool = True
    issues: List[str] = field(default_factory=list)
    resolved_by: Optional[Commit] = None
    note: str = ""


def _git(repo: str, *args: str) -> str:
    r = subprocess.run(GIT + ["-C", repo, *args], capture_output=True, text=True,
                       errors="replace", timeout=60)
    if r.returncode:
        raise RuntimeError(r.stderr.strip() or "git failed")
    return r.stdout


def repo_root(path: str) -> Optional[str]:
    start = path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
    try:
        return _git(start, "rev-parse", "--show-toplevel").strip()
    except (RuntimeError, FileNotFoundError):
        return None


def is_vague(c: Commit) -> bool:
    """True when the message has fewer than two words that carry information."""
    words = [w for w in tokens(re.sub(r"#\d+|https?://\S+", " ", c.text)) if not w.isdigit()]
    return len([w for w in words if w not in VAGUE and len(w) > 1]) < 2


def purpose_of(c: Commit) -> str:
    for name, pattern in PURPOSES:
        if re.search(pattern, c.text, re.I):
            return name
    return "unknown"


_SEP = "\x1e"
_FMT = f"--format={_SEP}%H%x1f%as%x1f%s%x1f%b%x1f"


def _parse(chunk: str):
    sha, date, subject, body, rest = chunk.split("\x1f", 4)
    return Commit(sha, date, subject.strip(), body.strip()), rest


def _needle(label: str) -> str:
    """`patient['email']` and `student.email` are both looked for as `email`."""
    m = re.search(r"\[['\"](.+?)['\"]\]", label)
    return m.group(1) if m else label.rstrip("()").split(".")[-1]


def trace(repo: str, rel: str, line: int, end: int, fields: List[str]) -> Why:
    """Explain one finding. `rel` is the file path relative to the repository root."""
    why = Why()
    try:
        first = _git(repo, "blame", "-w", "--porcelain", "-L", f"{line},{line}", "--", rel)
        why.blamed = first.split(" ", 1)[0]
        if set(why.blamed) == {"0"}:
            why.note = "This line has not been committed yet."
            return why
        log = _git(repo, "log", "--no-ext-diff", "--no-textconv", _FMT, "-L", f"{line},{end}:{rel}")
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        why.note = f"History is not available: {str(e).splitlines()[0]}"
        return why

    needles = [_needle(f) for f in fields]
    origin = None
    for chunk in log.split(_SEP)[1:]:  # newest first
        commit, diff = _parse(chunk)
        after = "\n".join(l[1:] for l in diff.splitlines()
                          if l[:1] in "+ " and not l.startswith("+++"))
        if not any(re.search(rf"(?<![A-Za-z0-9]){re.escape(n)}(?![A-Za-z0-9])", after) for n in needles):
            if origin is not None:
                break  # the field was not in this statement yet
            origin = commit  # indirect flow: the field name is not on the line itself
            continue
        origin = commit
    if origin is None:
        why.note = "No commit was found for this line."
        return why

    why.origin = origin
    why.vague = is_vague(origin)
    why.purpose = purpose_of(origin)
    why.issues = ISSUE.findall(origin.text)
    for num in why.issues:
        out = _git(repo, "log", "--reverse", _FMT, f"{origin.sha}..HEAD")
        for chunk in out.split(_SEP)[1:]:
            later, _ = _parse(chunk)
            if re.search(CLOSES % num, later.text, re.I):
                why.resolved_by = later
                return why
    return why
