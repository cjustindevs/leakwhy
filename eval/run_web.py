import json, os, sys, tempfile
from collections import defaultdict
from leakwhy.scanner import scan
from web_cases import C
res, wrong = defaultdict(lambda: [0, 0, 0]), []
for k, (ext, code) in C.items():
    d = tempfile.mkdtemp(); open(os.path.join(d, "a" + ext), "w").write(code)
    found, skipped, _ = scan(d); assert not skipped, (k, skipped)
    want = {i for i, l in enumerate(code.splitlines(), 1) if "LEAK" in l}
    got = {f.line for f in found}; lang = k.split("/")[0]
    tp, fp, fn = len(want & got), len(got - want), len(want - got)
    for i, v in enumerate((tp, fp, fn)): res[lang][i] += v
    if fp or fn: wrong.append(f"{k} fp={fp} fn={fn}")
t = [sum(v[i] for v in res.values()) for i in range(3)]; P, R = t[0] / (t[0] + t[1]), t[0] / (t[0] + t[2])
out = dict(cases=len(C), total=t, precision=round(P, 3), recall=round(R, 3), f1=round(2 * P * R / (P + R), 3), by_language=res, wrong=wrong)
json.dump(out, open(sys.argv[1], "w"), indent=1); print(json.dumps(out, indent=1))
