from __future__ import annotations

import argparse
import os
import sys

from . import __version__, report
from .advise import advise
from .explain import explain
from .history import repo_root, trace
from .scanner import scan


def collect(path, history=True, model=None, interprocedural=True):
    findings, skipped, lines = scan(path, interprocedural)
    base = os.path.abspath(path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path)))
    root = repo_root(base) if history else None
    items = []
    for f in findings:
        why = None
        if root:
            rel = os.path.relpath(os.path.realpath(os.path.join(base, f.file)), os.path.realpath(root))
            why = trace(root, rel.replace(os.sep, "/"), f.line, f.end_line, f.fields)
        a = advise(f, why)
        items.append((f, why, a, explain(f, why, a, model) if model else None))
    return items, skipped, lines


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="leakwhy", description=__doc__ or
                                "Find personal data leaks in source code, and why each one was added.")
    p.add_argument("--version", action="version", version=f"leakwhy {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a folder or a file")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    s.add_argument("--no-history", action="store_true", help="skip Git and only report leaks")
    s.add_argument("--ai", metavar="MODEL", help="explain with a local Ollama model, e.g. qwen2.5:3b")
    s.add_argument("--fail-on", choices=("high", "any", "never"), default="any",
                   help="which findings make the exit code 1 (default: any)")
    a = p.parse_args(argv)
    if not os.path.exists(a.path):
        print(f"leakwhy: no such file or folder: {a.path}", file=sys.stderr)
        return 2
    items, skipped, lines = collect(a.path, not a.no_history, a.ai)
    if a.format == "json":
        print(report.as_json(items, lines, skipped))
    elif a.format == "sarif":
        print(report.as_sarif(items))
    else:
        print(report.text(items, lines, skipped, sys.stdout.isatty() and "NO_COLOR" not in os.environ))
    live = [f for f, _, x, _ in items if x.action != "accepted"]
    if a.fail_on == "never":
        return 0
    return int(any(f.severity == "HIGH" for f in live) if a.fail_on == "high" else bool(live))
