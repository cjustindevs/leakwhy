"""Compare leakwhy with simpler detectors on the held-out cases."""
import json, os, re, subprocess, sys, tempfile
from collections import defaultdict
from leakwhy.scanner import scan, LOG_METHODS, CLEANERS
from leakwhy.taxonomy import _TERMS, PERSON
from detection_cases import CASES

MARK = re.compile(r"# LEAK:(\w+)")
TERMS = sorted({t for v in _TERMS.values() for t in v.split()}, key=len, reverse=True)
WORD = re.compile(r"(?<![A-Za-z])(?:%s)s?(?![A-Za-z])" % "|".join(t.replace("_", "_?") for t in TERMS), re.I)
SINK = re.compile(r"\bprint\(|\.(?:%s)\(|requests\.\w+\(|\braise\b" % "|".join(LOG_METHODS))

def regex(path):
    return {i for i, l in enumerate(open(path), 1) if SINK.search(l) and WORD.search(l.split("# LEAK")[0])}

def semgrep_rule(path):
    name = r"(?i)^(.*_)?(%s)s?$" % "|".join(t.replace("_", "_?") for t in TERMS)
    clean = r"(?i).*(%s).*" % "|".join(sorted(CLEANERS))
    rule = {"rules": [{"id": "pii", "mode": "taint", "languages": ["python"], "severity": "WARNING",
        "message": "personal data",
        "pattern-sources": [
            {"patterns": [{"pattern": "$X"}, {"metavariable-regex": {"metavariable": "$X", "regex": name}}]},
            {"patterns": [{"pattern": "$O.$X"}, {"metavariable-regex": {"metavariable": "$X", "regex": name}}]},
            {"patterns": [{"pattern-either": [{"pattern": "$O[\"$X\"]"}, {"pattern": "$O.get(\"$X\", ...)"}]},
                          {"metavariable-regex": {"metavariable": "$X", "regex": name}}]}],
        "pattern-sanitizers": [
            {"patterns": [{"pattern-either": [{"pattern": "$F(...)"}, {"pattern": "$M.$F(...)"}]},
                          {"metavariable-regex": {"metavariable": "$F", "regex": clean}}]},
            {"pattern": "len(...)"}],
        "pattern-sinks": [{"pattern-either": [{"pattern": "print(...)"}, {"pattern": "requests.$H(...)"},
                                               {"pattern": "raise $E(...)"}]},
            {"patterns": [{"pattern": "$L.$M(...)"}, {"metavariable-regex": {"metavariable": "$L", "regex": r"(.*\.)?(log|logger|logging)$"}},
                          {"metavariable-regex": {"metavariable": "$M", "regex": "^(%s)$" % "|".join(sorted(LOG_METHODS))}}]}]}]}
    json.dump(rule, open(path, "w"))

def main():
    tmp = tempfile.mkdtemp()
    paths = {}
    for k, code in CASES.items():
        d = os.path.join(tmp, "c", k.replace("/", "__")); os.makedirs(d)
        paths[k] = os.path.join(d, "app.py"); open(paths[k], "w").write(code)
    rule = os.path.join(tmp, "rule.json"); semgrep_rule(rule)
    r = subprocess.run(["semgrep", "scan", "--metrics=off", "--disable-version-check", "--no-git-ignore",
                        "--json", "--config", rule, os.path.join(tmp, "c")], capture_output=True, text=True)
    out = json.loads(r.stdout); assert not out["errors"], out["errors"]
    sem = defaultdict(set)
    for x in out["results"]: sem[x["path"]].add(x["start"]["line"])
    tools = {
        "Regex": lambda p: regex(p),
        "Semgrep taint": lambda p: sem[p],
        "leakwhy, no summaries": lambda p: {f.line for f in scan(p, False)[0]},
        "leakwhy": lambda p: {f.line for f in scan(p)[0]}}
    res = {}
    for t, fn in tools.items():
        tot, groups, wrong = [0, 0, 0], defaultdict(lambda: [0, 0, 0]), []
        for k, code in CASES.items():
            marks = defaultdict(set)
            for i, l in enumerate(code.splitlines(), 1):
                m = MARK.search(l)
                if m: marks[m[1]].add(i)
            got = fn(paths[k]); ok = set().union(*marks.values()) if marks else set()
            tp = sum(bool(v & got) for v in marks.values()); fn_ = len(marks) - tp; fp = len(got - ok)
            g = k.split("/")[0]
            for a in (tot, groups[g]): a[0] += tp; a[1] += fp; a[2] += fn_
            if fp or fn_: wrong.append(f"{k} fp={fp} fn={fn_}")
        tp, fp, fn_ = tot
        P = tp / (tp + fp) if tp + fp else 0; R = tp / (tp + fn_)
        res[t] = dict(tp=tp, fp=fp, fn=fn_, precision=round(P, 3), recall=round(R, 3),
                      f1=round(2 * P * R / (P + R), 3), groups={g: v for g, v in groups.items()}, wrong=wrong)
    res["_cases"] = len(CASES)
    json.dump(res, open(sys.argv[1], "w"), indent=1); print(json.dumps(res, indent=1))
main()
