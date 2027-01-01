"""Turn evidence into one of four recommendations. No model is involved."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .history import Why
from .scanner import Finding


@dataclass
class Advice:
    action: str   # remove, mask, review, accepted
    reason: str


def advise(f: Finding, why: Optional[Why]) -> Advice:
    if f.allowed and ("CRED" not in f.law or f.sink == "network"):
        return Advice("accepted", f"Accepted in the code: {f.allowed}")
    if "CRED" in f.law and f.sink == "network":
        return Advice("review", "A password may be needed to sign in here. Check that the address is "
                                "the right service and that it uses HTTPS.")
    if "CRED" in f.law:
        return Advice("remove", "Passwords and one-time codes should never be written out.")
    if why is None or why.origin is None:
        note = why.note if why and why.note else "No Git history was used."
        return Advice("review", f"{note} Decide if this output is still needed.")
    sha = why.origin.sha[:7]
    if why.purpose == "diagnostic" and why.resolved_by:
        return Advice("remove", f"Added for debugging in {sha}. Issue #{why.issues[0]} was "
                                f"closed by {why.resolved_by.sha[:7]}.")
    if why.purpose == "diagnostic":
        return Advice("mask", f"Added for debugging in {sha}. Nothing shows that the problem was "
                              "closed, so hide the value and keep the message.")
    if why.purpose == "required":
        return Advice("mask", f"Commit {sha} says this record is required. Keep the event and "
                              "hide the value.")
    if why.purpose == "functional":
        return Advice("review", f"Commit {sha} says this is part of a feature. Check that the "
                                "person who receives the data is meant to have it.")
    return Advice("review", f"Commit {sha} does not say why this was added.")
