"""Scan cloned public repositories. Only totals are kept; no repository is named."""
import json, os, sys, time, random, subprocess
from collections import Counter
from leakwhy.cli import collect
root, out, sample = sys.argv[1:4]
tot, per, allf = Counter(), [], []
for d in sorted(os.listdir(root)):
    p = os.path.join(root, d)
    commits = subprocess.run(["git", "-C", p, "rev-list", "--count", "HEAD"], capture_output=True, text=True).stdout.strip()
    t = time.time()
    try: items, skipped, lines = collect(p, history=True)
    except Exception as e: print("ERR", d, type(e), e); continue
    per.append(dict(id=d, lines=lines, commits=int(commits or 0), findings=len(items), skipped=len(skipped), seconds=round(time.time() - t, 2)))
    for f, w, a, _ in items:
        allf.append(dict(id=d, file=f.file, line=f.line, end=f.end_line, sink=f.sink, law=f.law, cats=f.categories, sev=f.severity, fields=f.fields, code=f.code, via=f.via,
            origin=w.origin.sha if w and w.origin else None, subject=w.origin.subject if w and w.origin else None, body=w.origin.body if w and w.origin else None,
            blamed=w.blamed if w else None, vague=w.vague if w else None, purpose=w.purpose if w else None,
            issues=w.issues if w else [], resolved=bool(w and w.resolved_by), action=a.action, note=w.note if w else ""))
json.dump(dict(per=per, findings=allf), open(sample, "w"), indent=1)
S = lambda k: dict(Counter(f[k] for f in allf))
py = [r for r in per if r["lines"]]
summ = dict(repos=len(per), repos_with_python=len(py), lines=sum(r["lines"] for r in py), commits=sum(r["commits"] for r in py),
    repos_with_findings=sum(r["findings"] > 0 for r in py), findings=len(allf), skipped_files=sum(r["skipped"] for r in py),
    sink=S("sink"), severity=S("sev"), purpose=S("purpose"), vague=S("vague"), action=S("action"),
    categories=dict(Counter(c for f in allf for c in f["cats"])), with_issue=sum(bool(f["issues"]) for f in allf),
    resolved=sum(f["resolved"] for f in allf), origin_differs_from_blame=sum(bool(f["origin"]) and f["origin"] != f["blamed"] for f in allf),
    no_origin=sum(f["origin"] is None for f in allf), origin_commits=len({(f["id"], f["origin"]) for f in allf if f["origin"]}),
    seconds=round(sum(r["seconds"] for r in per), 1))
json.dump(summ, open(out, "w"), indent=1); print(json.dumps(summ, indent=1))
