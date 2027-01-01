from __future__ import annotations

import json
from dataclasses import asdict
from typing import List

from . import __version__

COLORS = {"HIGH": "31", "MEDIUM": "33", "remove": "31", "mask": "33", "review": "36", "accepted": "32"}


def paint(s: str, key: str, on: bool) -> str:
    return f"\033[{COLORS[key]}m{s}\033[0m" if on else s


def text(items, lines: int, skipped: List[str], color: bool) -> str:
    out = []
    for f, why, a, extra in items:
        out.append(f"{paint(f.severity, f.severity, color):<6}  {', '.join(f.fields)} -> {f.sink}"
                   f"   {f.file}:{f.line}")
        out.append(f"        code    {f.code}")
        if f.via:
            out.append(f"        via     {f.via}")
        if why and why.origin:
            o = why.origin
            out.append(f"        when    {o.sha[:7]}  {o.date}")
            said = "not stated" if why.vague and why.purpose == "unknown" else why.purpose
            out.append(f"        why     {said}: \"{o.subject}\"")
            if why.resolved_by:
                out.append(f"        now     closed by {why.resolved_by.sha[:7]}: \"{why.resolved_by.subject}\"")
        out.append(f"        advice  {paint(a.action.upper(), a.action, color)}. {a.reason}")
        if extra:
            out.append(f"        ai      {extra}")
        out.append("")
    n = len([1 for _, _, a, _ in items if a.action != "accepted"])
    out.append(f"{n} leak{'s' if n != 1 else ''} found in {lines} lines.")
    if skipped:
        out.append(f"{len(skipped)} file(s) could not be read: {', '.join(skipped[:5])}")
    return "\n".join(out)


def as_json(items, lines, skipped) -> str:
    return json.dumps({"version": __version__, "lines": lines, "skipped": skipped, "findings": [
        {**asdict(f), "why": asdict(w) if w else None, "advice": asdict(a), "ai": x}
        for f, w, a, x in items]}, indent=2)


def as_sarif(items) -> str:
    level = {"HIGH": "error", "MEDIUM": "warning"}
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "leakwhy", "version": __version__, "rules": [
            {"id": f"leakwhy/{s}", "shortDescription": {"text": f"Personal data reaches a {s} sink"}}
            for s in ("console", "log", "network", "exception")]}},
            "results": [{
                "ruleId": f"leakwhy/{f.sink}", "level": level[f.severity],
                "message": {"text": f"{', '.join(f.fields)} reaches a {f.sink} sink. {a.reason}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.file.replace("\\", "/")},
                    "region": {"startLine": f.line, "endLine": f.end_line}}}]}
                for f, _, a, _ in items if a.action != "accepted"]}]}, indent=2)
