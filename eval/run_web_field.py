"""Scan cloned projects with the web scanner only. Totals go to OUT, details to RAW."""
import json, os, sys, time
from collections import Counter
from leakwhy import web
from leakwhy.scanner import _files, _read
root, out, raw = sys.argv[1:4]
ps, per, allf = {}, {}, []
for d in sorted(os.listdir(root)):
    paths, base = _files(os.path.join(root, d))
    for p in paths:
        ext = os.path.splitext(p)[1].lower()
        if ext not in web.LANGUAGES: continue
        try: src = _read(p)
        except (UnicodeDecodeError, OSError): continue
        if web.looks_generated(src, os.path.basename(p)): continue
        if ext not in ps: ps[ext] = web.available(ext)
        parser, lang = ps[ext]; r = per.setdefault(lang, Counter()); t = time.perf_counter()
        try: found = web.FileScan(parser, lang, os.path.relpath(p, base), src).run()
        except RecursionError: r["failed"] += 1; continue
        r["files"] += 1; r["lines"] += src.count("\n") + 1; r["findings"] += len(found); r["seconds"] += time.perf_counter() - t
        allf += [dict(lang=lang, repo=d, **vars(f)) for f in found]
json.dump({k: {a: round(b, 1) for a, b in v.items()} for k, v in per.items()}, open(out, "w"), indent=1)
json.dump(allf, open(raw, "w"), indent=1)
for k, v in per.items(): print(k, {a: round(b, 1) for a, b in v.items()})
print(Counter(f["sink"] for f in allf), Counter(c for f in allf for c in f["categories"]).most_common(8))
