import json, os, subprocess, sys, tempfile
from leakwhy.cli import collect
from history_cases import CASES
ENV = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@b.c", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@b.c"}
def g(d, *a): return subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, text=True, env=ENV).stdout.strip()
rows = []
for name, steps, purpose, action in CASES:
    d = tempfile.mkdtemp(); g(d, "init", "-q"); path = "app.py"; origin = None
    for s in steps:
        if s[0] == "MOVE":
            os.makedirs(d + "/core"); g(d, "mv", "app.py", "core/app.py"); path = "core/app.py"; msg = "Move app into core"
        else:
            open(os.path.join(d, path), "w").write(s[1]); msg = s[0]
        g(d, "add", "-A"); g(d, "commit", "-q", "-m", msg)
        if len(s) > 2: origin = g(d, "rev-parse", "HEAD")
    items, _, _ = collect(d)
    assert len(items) == 1, (name, len(items))
    f, w, a, _ = items[0]
    plain = g(d, "blame", "--porcelain", "-L", f"{f.line},{f.line}", "--", path).split()[0]
    rows.append(dict(case=name, origin_ok=bool(w.origin) and w.origin.sha == origin, blame_ok=plain == origin,
                     purpose=w.purpose, purpose_ok=w.purpose == purpose, action=a.action, want=action, action_ok=a.action == action,
                     truth_purpose=purpose))
n = len(rows); s = lambda k: sum(r[k] for r in rows)
out = dict(n=n, origin=s("origin_ok"), blame=s("blame_ok"), purpose=s("purpose_ok"), action=s("action_ok"),
           wrong_remove=[r["case"] for r in rows if r["action"] == "remove" and r["want"] != "remove"], rows=rows)
json.dump(out, open(sys.argv[1], "w"), indent=1)
print({k: v for k, v in out.items() if k != "rows"})
for r in rows:
    if not (r["origin_ok"] and r["purpose_ok"] and r["action_ok"]): print(r)
