"""Follow personal data from where it is named to where it leaves the program.

The analysis is static: scanned code is parsed with `ast` and never executed.
It is flow-sensitive inside a function and uses summaries between functions.
"""
from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

from .taxonomy import Kind, classify, is_person, tokens

SKIP_DIRS = {".git", "venv", ".venv", "env", "node_modules", "__pycache__", "site-packages",
             "migrations", "build", "dist", ".tox", "vendor", "bower_components", ".next", ".nuxt",
             "target", "obj", "coverage", ".gradle"}
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "exception", "log"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "request"}
HTTP_MODULES = {"requests", "httpx"}
CLEANERS = {"mask", "masked", "redact", "redacted", "anonymize", "anonymise", "pseudonymize",
            "hash", "hashed", "sha256", "sha1", "md5", "hexdigest", "bcrypt", "hashpw", "encrypt",
            "scrub", "censor"}
CLEAN_BUILTINS = {"len", "bool", "type", "isinstance", "id", "any", "all", "hasattr", "callable",
                  "range"}
PASS_THROUGH = {"str", "repr", "format", "dumps", "dict", "list", "tuple", "set", "sorted", "vars",
                "asdict", "jsonify", "pformat", "int", "float", "reversed", "enumerate", "zip",
                "map", "filter", "next", "max", "min", "sum", "join", "round", "iter", "deepcopy",
                "copy"}
GETTERS = {"get", "getlist", "pop", "setdefault", "getvalue"}
GROWERS = {"append", "extend", "insert", "add", "update", "appendleft"}
FETCH_PREFIX = {"get", "fetch", "load", "find", "read", "lookup"}
ALLOW = re.compile(r"(?:#|//|/\*)\s*leakwhy:\s*allow\b[ :,-]*(.*)")


@dataclass(frozen=True)
class Taint:
    label: str
    kind: Optional[Kind] = None
    param: int = -1  # >= 0 marks "whatever the caller passes here"


@dataclass
class Val:
    taints: FrozenSet[Taint] = frozenset()
    clean: bool = False                       # masked, hashed or a constant
    fields: Optional[Dict[str, "Val"]] = None  # known dict keys
    obj: Optional[str] = None                 # name of a local class


@dataclass
class Summary:
    returns: FrozenSet[Taint] = frozenset()
    sinks: Dict[int, Set[Tuple[str, str, int]]] = field(default_factory=dict)
    params: List[str] = field(default_factory=list)
    method: bool = False
    star: int = -1  # position used for everything passed to *args


@dataclass
class Finding:
    file: str
    line: int
    end_line: int
    sink: str           # console, log, network, exception
    fields: List[str]
    categories: List[str]
    law: List[str]
    severity: str
    code: str
    via: str = ""
    allowed: str = ""


EMPTY = Val()


def _union(vals: Iterable[Val]) -> Val:
    out: Set[Taint] = set()
    for v in vals:
        out |= v.taints
    return Val(frozenset(out))


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


class Module:
    def __init__(self, path: str, rel: str, source: str):
        self.path, self.rel = path, rel
        self.lines = source.splitlines()
        self.tree = ast.parse(source)
        self.name = rel[:-3].replace(os.sep, ".")
        if self.name.endswith(".__init__"):
            self.name = self.name[:-9]
        self.imports: Dict[str, str] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom):
                base = node.module or ""
                for a in node.names:
                    self.imports[a.asname or a.name] = f"{base}.{a.name}".lstrip(".")
            elif isinstance(node, ast.Import):
                for a in node.names:
                    self.imports[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]


class Project:
    def __init__(self, modules: List[Module], interprocedural: bool = True):
        self.modules = modules
        self.inter = interprocedural
        self.summaries: Dict[str, Summary] = {}
        self.class_repr: Dict[str, FrozenSet[Taint]] = {}
        self.class_fields: Dict[str, FrozenSet[Taint]] = {}
        self.class_names: Set[str] = set()
        self.findings: Dict[Tuple[str, int, str], Finding] = {}

    def resolve(self, mod: Module, name: str, cls: str = "") -> Optional[str]:
        """Map a called name to a function or class defined in the scanned project."""
        if not name:
            return None
        known = self.summaries
        if name.startswith("self.") and cls:
            key = f"{mod.name}:{cls}.{name[5:]}"
            return key if key in known or key in self.class_names else None
        key = f"{mod.name}:{name}"
        if key in known or key in self.class_names:
            return key
        head, _, rest = name.partition(".")
        target = mod.imports.get(head)
        if target:
            full = f"{target}.{rest}" if rest else target
            modname, _, fn = full.rpartition(".")
            for m in self.modules:
                if m.name == modname or m.name.endswith("." + modname):
                    key = f"{m.name}:{fn}"
                    if key in known or key in self.class_names:
                        return key
        return None

    def run(self) -> List[Finding]:
        for m in self.modules:
            for node in m.tree.body:
                if isinstance(node, ast.ClassDef):
                    self.class_names.add(f"{m.name}:{node.name}")
        for _ in range(4 if self.inter else 1):
            before = self._state()
            self.findings.clear()
            for m in self.modules:
                Analyzer(self, m).module()
            if self._state() == before:
                break
        return sorted(self.findings.values(), key=lambda f: (f.file, f.line))

    def _state(self):
        return {k: (s.returns, {p: frozenset(x) for p, x in s.sinks.items()})
                for k, s in self.summaries.items()}


class Analyzer:
    def __init__(self, project: Project, mod: Module):
        self.p, self.m = project, mod
        self.cls = ""
        self.summary: Optional[Summary] = None
        self.globals: Dict[str, Val] = {}

    # ---- structure -------------------------------------------------------
    def module(self) -> None:
        env: Dict[str, Val] = {}
        self.globals = env
        self.block(self.m.tree.body, env)

    def function(self, node, outer: Dict[str, Val]) -> None:
        saved = self.summary
        args = node.args
        names = [a.arg for a in args.posonlyargs + args.args]
        method = bool(self.cls) and bool(names) and names[0] in ("self", "cls")
        env = {k: v for k, v in outer.items() if "." not in k}
        summ = Summary(params=names, method=method)
        self.summary = summ
        for i, a in enumerate(args.posonlyargs + args.args + args.kwonlyargs):
            kind = classify(a.arg)
            ts = {Taint(a.arg, kind)} if kind else {Taint(a.arg, None, i)}
            ann = _dotted(a.annotation) if a.annotation is not None else ""
            obj = self.p.resolve(self.m, ann) if ann else None
            env[a.arg] = Val(frozenset(ts), obj=obj if obj in self.p.class_names else None)
        if args.vararg:
            i = len(args.posonlyargs + args.args + args.kwonlyargs)
            summ.star = i
            env[args.vararg.arg] = Val(frozenset({Taint(args.vararg.arg, None, i)}))
        if args.kwarg:
            env[args.kwarg.arg] = EMPTY
        self.block(node.body, env)
        self.summary = saved
        key = f"{self.m.name}:{self.cls + '.' if self.cls else ''}{node.name}"
        self.p.summaries[key] = summ
        if self.cls and node.name in ("__repr__", "__str__"):
            ck = f"{self.m.name}:{self.cls}"
            real = frozenset(t for t in summ.returns if t.kind)
            self.p.class_repr[ck] = self.p.class_repr.get(ck, frozenset()) | real

    def klass(self, node: ast.ClassDef, env) -> None:
        saved, self.cls = self.cls, node.name
        names = {t.attr for st in ast.walk(node) if isinstance(st, ast.Assign) for t in st.targets
                 if isinstance(t, ast.Attribute) and _dotted(t.value) == "self"}
        names |= {st.target.id for st in node.body
                  if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name)}
        self.p.class_fields[f"{self.m.name}:{node.name}"] = frozenset(
            Taint(x, classify(x, node.name)) for x in names if classify(x, node.name))
        decorators = {_dotted(d).split(".")[-1] for d in node.decorator_list}
        bases = {_dotted(b).split(".")[-1] for b in node.bases}
        if "dataclass" in decorators or bases & {"NamedTuple", "BaseModel"}:
            shown = set()
            for b in node.bases:
                shown |= self.p.class_repr.get(self.p.resolve(self.m, _dotted(b)) or "", frozenset())
            for st in node.body:
                if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                    hidden = isinstance(st.value, ast.Call) and any(
                        k.arg == "repr" and getattr(k.value, "value", True) is False
                        for k in st.value.keywords)
                    kind = classify(st.target.id, node.name)
                    if kind and not hidden:
                        shown.add(Taint(st.target.id, kind))
            self.p.class_repr[f"{self.m.name}:{node.name}"] = frozenset(shown)
        self.block([s for s in node.body], dict(env))
        self.cls = saved

    def block(self, body, env) -> None:
        for st in body:
            self.stmt(st, env)

    def stmt(self, st, env) -> None:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.function(st, env)
        elif isinstance(st, ast.ClassDef):
            self.klass(st, env)
        elif isinstance(st, ast.Assign):
            v = self.ev(st.value, env)
            for t in st.targets:
                self.bind(t, v, env, st.value)
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            self.bind(st.target, self.ev(st.value, env), env, st.value)
        elif isinstance(st, ast.AugAssign):
            v = _union([self.ev(st.target, env), self.ev(st.value, env)])
            key = _dotted(st.target)
            if key:
                env[key] = v
        elif isinstance(st, ast.Return):
            if st.value is not None:
                v = self.text(self.ev(st.value, env))
                if self.summary is not None:
                    self.summary.returns |= v.taints
        elif isinstance(st, ast.Raise):
            if isinstance(st.exc, ast.Call):
                vals = []
                for a in st.exc.args:
                    vals += [self.ev(x, env) for x in a.values] if isinstance(a, ast.Dict) else [self.ev(a, env)]
                self.sink("exception", st, vals)
            elif st.exc is not None:
                self.ev(st.exc, env)
        elif isinstance(st, ast.If):
            self.ev(st.test, env)
            a, b = dict(env), dict(env)
            self.block(st.body, a)
            self.block(st.orelse, b)
            self.merge(env, a, b)
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            it = self.ev(st.iter, env)
            for _ in range(2):
                inner = dict(env)
                self.bind(st.target, Val(it.taints), inner, None)
                self.block(st.body, inner)
                self.merge(env, env, inner)
            self.block(st.orelse, env)
        elif isinstance(st, ast.While):
            self.ev(st.test, env)
            for _ in range(2):
                inner = dict(env)
                self.block(st.body, inner)
                self.merge(env, env, inner)
            self.block(st.orelse, env)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                v = self.ev(item.context_expr, env)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, v, env, None)
            self.block(st.body, env)
        elif isinstance(st, ast.Try) or type(st).__name__ == "TryStar":
            self.block(st.body, env)
            for h in st.handlers:
                inner = dict(env)
                self.block(h.body, inner)
                self.merge(env, env, inner)
            self.block(st.orelse, env)
            self.block(st.finalbody, env)
        elif type(st).__name__ == "Match":
            self.ev(st.subject, env)
            for c in st.cases:
                inner = dict(env)
                self.block(c.body, inner)
                self.merge(env, env, inner)
        elif isinstance(st, ast.Expr):
            self.ev(st.value, env)
        elif isinstance(st, ast.Delete):
            for t in st.targets:
                env.pop(_dotted(t), None)

    @staticmethod
    def merge(env, a, b) -> None:
        for k in set(a) | set(b):
            x, y = a.get(k), b.get(k)
            if x is None or y is None:
                env[k] = x or y
            elif x is y:
                env[k] = x
            else:
                env[k] = Val(x.taints | y.taints, x.clean and y.clean,
                             x.fields if x.fields == y.fields else None,
                             x.obj if x.obj == y.obj else None)

    def bind(self, target, v: Val, env, value) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            vals = value.elts if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts) else None
            for i, t in enumerate(target.elts):
                if vals is not None:
                    self.bind(t, self.ev(vals[i], env), env, vals[i])
                else:
                    self.bind(t, Val(v.taints, v.clean), env, None)
            return
        if isinstance(target, ast.Starred):
            target = target.value
        if isinstance(target, ast.Subscript):
            base = _dotted(target.value)
            key = target.slice.value if isinstance(target.slice, ast.Constant) else None
            if base in env and isinstance(key, str):
                old = env[base]
                fields = dict(old.fields or {})
                fields[key] = self.named(key, base, v)
                env[base] = Val(old.taints | fields[key].taints, False, fields, old.obj)
            return
        key = _dotted(target)
        if not key:
            return
        owner = _dotted(target.value) if isinstance(target, ast.Attribute) else ""
        env[key] = self.named(key.split(".")[-1], owner, v)

    @staticmethod
    def named(name: str, owner: str, v: Val) -> Val:
        """A variable called `grade` holds a grade unless it was masked or is a constant."""
        if v.clean or any(t.kind for t in v.taints) or v.obj:
            return v
        kind = classify(name, owner)
        return Val(v.taints | {Taint(name, kind)}, False, v.fields, v.obj) if kind else v

    # ---- expressions -----------------------------------------------------
    def text(self, v: Val) -> Val:
        """What a value shows when it is turned into text."""
        extra = self.p.class_repr.get(v.obj, frozenset()) if v.obj else frozenset()
        return Val(v.taints | extra, v.clean and not extra)

    def ev(self, n, env) -> Val:
        if n is None:
            return EMPTY
        if isinstance(n, ast.Constant):
            return Val(clean=True)
        if isinstance(n, ast.Name):
            if n.id in env:
                return env[n.id]
            kind = classify(n.id)
            return Val(frozenset({Taint(n.id, kind)})) if kind else EMPTY
        if isinstance(n, ast.Attribute):
            key = _dotted(n)
            if key in env:
                return env[key]
            owner = _dotted(n.value).split(".")[-1]
            if owner == "self" and self.cls:
                owner = self.cls
            base = self.ev(n.value, env)
            if n.attr == "__dict__" and base.obj:
                return Val(self.p.class_fields.get(base.obj, frozenset()))
            kind = classify(n.attr, owner)
            if kind:
                return Val(frozenset({Taint(key, kind)}))
            return Val(frozenset(t for t in base.taints if t.kind and not is_person(owner)))
        if isinstance(n, ast.Subscript):
            base = self.ev(n.value, env)
            if isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
                key = n.slice.value
                if base.fields and key in base.fields:
                    return base.fields[key]
                owner = _dotted(n.value).split(".")[-1]
                kind = classify(key, owner)
                if kind:
                    return Val(frozenset({Taint(f"{owner}[{key!r}]" if owner else key, kind)}))
                return Val(frozenset(t for t in base.taints if t.param >= 0))
            self.ev(n.slice, env)
            return Val(base.taints, base.clean)
        if isinstance(n, ast.JoinedStr):
            return _union(self.text(self.ev(v.value, env)) for v in n.values
                          if isinstance(v, ast.FormattedValue))
        if isinstance(n, ast.FormattedValue):
            return self.text(self.ev(n.value, env))
        if isinstance(n, ast.BinOp):
            return _union([self.text(self.ev(n.left, env)), self.text(self.ev(n.right, env))])
        if isinstance(n, ast.BoolOp):
            return _union(self.ev(v, env) for v in n.values)
        if isinstance(n, ast.IfExp):
            self.ev(n.test, env)
            a, b = self.ev(n.body, env), self.ev(n.orelse, env)
            return Val(a.taints | b.taints, a.clean and b.clean)
        if isinstance(n, ast.Compare):
            for c in [n.left] + n.comparators:
                self.ev(c, env)
            return Val(clean=True)
        if isinstance(n, ast.UnaryOp):
            v = self.ev(n.operand, env)
            return Val(clean=True) if isinstance(n.op, ast.Not) else v
        if isinstance(n, ast.Dict):
            fields, all_t = {}, set()
            for k, v in zip(n.keys, n.values):
                val = self.ev(v, env)
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    val = self.named(k.value, "", val)
                    fields[k.value] = val
                all_t |= self.text(val).taints
            return Val(frozenset(all_t), False, fields)
        if isinstance(n, (ast.Tuple, ast.List, ast.Set)):
            return _union(self.text(self.ev(e, env)) for e in n.elts)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            for g in n.generators:
                self.bind(g.target, Val(self.ev(g.iter, inner).taints), inner, None)
                for c in g.ifs:
                    self.ev(c, inner)
            if isinstance(n, ast.DictComp):
                return _union([self.ev(n.key, inner), self.ev(n.value, inner)])
            return self.text(self.ev(n.elt, inner))
        if isinstance(n, ast.NamedExpr):
            v = self.ev(n.value, env)
            self.bind(n.target, v, env, n.value)
            return env.get(n.target.id, v)
        if isinstance(n, (ast.Await, ast.Starred, ast.YieldFrom)):
            return self.ev(n.value, env)
        if isinstance(n, ast.Yield):
            return self.ev(n.value, env)
        if isinstance(n, ast.Lambda):
            return EMPTY
        if isinstance(n, ast.Call):
            return self.call(n, env)
        return EMPTY

    def call(self, n: ast.Call, env) -> Val:
        name = _dotted(n.func)
        last = name.split(".")[-1]
        args = [self.ev(a, env) for a in n.args]
        kws = {k.arg: self.ev(k.value, env) for k in n.keywords}
        values = args + list(kws.values())

        kind = self.sink_kind(n, name, last, env)
        if kind:
            if kind == "network" and not any(k in kws for k in ("json", "data", "params", "content")):
                self.sink(kind, n, args)
            else:
                self.sink(kind, n, values)
            return EMPTY

        toks = set(tokens(last))
        if toks & CLEANERS or name in CLEAN_BUILTINS:
            return Val(clean=True)

        target = self.p.resolve(self.m, name, self.cls)
        if target in self.p.class_names:
            return Val(obj=target)
        if target and self.p.inter:
            return self.local_call(n, target, args, kws)

        receiver = EMPTY
        if isinstance(n.func, ast.Attribute):
            receiver = self.ev(n.func.value, env)
        if last in GETTERS and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
            key = n.args[0].value
            owner = _dotted(n.func.value).split(".")[-1] if isinstance(n.func, ast.Attribute) else ""
            if receiver.fields and key in receiver.fields:
                return receiver.fields[key]
            k = classify(key, owner)
            return Val(frozenset({Taint(f"{owner}[{key!r}]", k)})) if k else Val(
                frozenset(t for t in receiver.taints if t.param >= 0))
        if last in PASS_THROUGH:
            vals = [self.text(v) for v in values] + [receiver]
            if last == "vars" and args and args[0].obj:
                vals.append(Val(self.p.class_fields.get(args[0].obj, frozenset())))
            return _union(vals)
        ftoks = tokens(last)
        if len(ftoks) > 1 and ftoks[0] in FETCH_PREFIX:
            k = classify("_".join(ftoks[1:]))
            if k:
                return Val(frozenset({Taint(f"{last}()", k)}))
        if last in GROWERS and isinstance(n.func, ast.Attribute):
            base = _dotted(n.func.value)
            if base in env:
                old = env[base]
                env[base] = Val(old.taints | _union(self.text(v) for v in values).taints, False,
                                None, old.obj)
            return EMPTY
        # Methods of a personal value (email.lower()) still return that value.
        return Val(receiver.taints, receiver.clean and not receiver.taints)

    def local_call(self, n, target, args, kws) -> Val:
        s = self.p.summaries[target]
        shift = 1 if s.method else 0
        bound = {i + shift: v for i, v in enumerate(args)}
        extra = [v for i, v in bound.items() if i >= len(s.params)]
        if s.star >= 0 and extra:
            bound[s.star] = _union(self.text(v) for v in extra)
        for k, v in kws.items():
            if k in s.params:
                bound[s.params.index(k)] = v
        for i, v in bound.items():
            for kind, where, line in s.sinks.get(i, ()):
                self.sink(kind, n, [v], via=f"{target.split(':')[1]}() at {where}:{line}")
        out = {t for t in s.returns if t.kind}
        for t in s.returns:
            if t.param >= 0 and t.param in bound:
                out |= self.text(bound[t.param]).taints
        return Val(frozenset(out))

    # ---- sinks -----------------------------------------------------------
    def sink_kind(self, n, name, last, env) -> Optional[str]:
        if name in ("print", "pprint", "pprint.pprint", "sys.stdout.write", "sys.stderr.write"):
            return "console"
        if isinstance(n.func, ast.Attribute):
            owner = _dotted(n.func.value)
            tail = tokens(owner.split(".")[-1]) if owner else ()
            if last in LOG_METHODS and tail and tail[-1] in ("log", "logger", "logging", "getlogger"):
                return "log"
            if last in HTTP_METHODS and owner.split(".")[0] in HTTP_MODULES:
                return "network"
        if name in ("urllib.request.urlopen", "urlopen"):
            return "network"
        return None

    def sink(self, kind, node, vals, via="") -> None:
        ts = {t for v in vals for t in self.text(v).taints}
        for t in ts:
            if t.param >= 0 and self.summary is not None:
                self.summary.sinks.setdefault(t.param, set()).add((kind, self.m.rel, node.lineno))
        real = sorted({(t.label, t.kind) for t in ts if t.kind})
        if not real:
            return
        law = sorted({k.law for _, k in real})
        key = (self.m.rel, node.lineno, kind)
        end = getattr(node, "end_lineno", node.lineno) or node.lineno
        src = self.m.lines[node.lineno - 1:end]
        allowed = ""
        for ln in src:
            m = ALLOW.search(ln)
            if m and m.group(1).strip():
                allowed = m.group(1).strip()
        old = self.p.findings.get(key)
        labels = {x for x, _ in real} | set(old.fields if old else ())
        cats = {k.category for _, k in real} | set(old.categories if old else ())
        laws = set(law) | set(old.law if old else ())
        sev = "HIGH" if laws & {"SPI", "CRED"} else "MEDIUM"
        self.p.findings[key] = Finding(self.m.rel, node.lineno, end, kind, sorted(labels),
                                       sorted(cats), sorted(laws), sev, src[0].strip(),
                                       via or (old.via if old else ""), allowed)


def _files(root: str) -> Tuple[List[str], str]:
    root = os.path.abspath(root)
    if os.path.isfile(root):
        return [root], os.path.dirname(root)
    paths = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.endswith(".egg-info"))
        paths += [os.path.join(d, f) for f in sorted(files)]
    return paths, root


def _read(path: str) -> str:
    with open(path, encoding="utf-8-sig") as fh:
        return fh.read()


def scan(root: str, interprocedural: bool = True) -> Tuple[List[Finding], List[str], int]:
    """Return (findings, files that could not be read, number of lines read)."""
    from . import web
    paths, base = _files(root)
    mods, found, skipped, lines, parsers = [], [], [], 0, {}
    for p in paths:
        ext = os.path.splitext(p)[1].lower()
        if ext != ".py" and ext not in web.LANGUAGES:
            continue
        rel = os.path.relpath(p, base)
        try:
            src = _read(p)
            if ext == ".py":
                mods.append(Module(p, rel, src))
                continue
            if web.looks_generated(src, os.path.basename(p)):
                continue
            if ext not in parsers:
                parsers[ext] = web.available(ext)
            parser, name = parsers[ext]
            if parser is None:
                skipped.append(f"{rel} ({name} needs: pip install \"leakwhy[web]\")")
                continue
            one = web.FileScan(parser, name, rel, src)
            found += one.run()
            lines += len(one.lines)
        except (SyntaxError, UnicodeDecodeError, ValueError, OSError, RecursionError):
            skipped.append(rel)
    found += Project(mods, interprocedural).run()
    found.sort(key=lambda f: (f.file, f.line))
    return found, skipped, lines + sum(len(m.lines) for m in mods)
