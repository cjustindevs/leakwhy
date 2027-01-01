"""Scanner for the other languages used on websites, built on tree-sitter.

One analysis serves every language. What differs (names of syntax nodes, sinks) is in
the tables below. It follows data inside a file and through helpers in the same file.
Like the Python scanner, it reads code and never runs it.
"""
from __future__ import annotations

import importlib
import re
from collections import namedtuple
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

from .scanner import ALLOW, CLEANERS, FETCH_PREFIX, Finding
from .taxonomy import Kind, classify, is_person, tokens

# extension: (language, package, function that returns the grammar)
LANGUAGES = {
    ".js": ("JavaScript", "tree_sitter_javascript", "language"),
    ".jsx": ("JavaScript", "tree_sitter_javascript", "language"),
    ".mjs": ("JavaScript", "tree_sitter_javascript", "language"),
    ".cjs": ("JavaScript", "tree_sitter_javascript", "language"),
    ".ts": ("TypeScript", "tree_sitter_typescript", "language_typescript"),
    ".tsx": ("TypeScript", "tree_sitter_typescript", "language_tsx"),
    ".vue": ("Vue", "tree_sitter_typescript", "language_typescript"),
    ".svelte": ("Svelte", "tree_sitter_typescript", "language_typescript"),
    ".html": ("HTML", "tree_sitter_javascript", "language"),
    ".php": ("PHP", "tree_sitter_php", "language_php"),
    ".java": ("Java", "tree_sitter_java", "language"),
    ".cs": ("C#", "tree_sitter_c_sharp", "language"),
    ".rb": ("Ruby", "tree_sitter_ruby", "language"),
    ".go": ("Go", "tree_sitter_go", "language"),
}
SCRIPT_HOSTS = {"Vue", "Svelte", "HTML"}
JS = {"JavaScript", "TypeScript"} | SCRIPT_HOSTS

LOG_OWNERS = {"log", "logger", "logging", "winston", "pino", "slog", "zap", "sugar"}
LOG_METHODS = {"trace", "debug", "info", "information", "notice", "warn", "warning", "error",
               "err", "critical", "alert", "emergency", "fatal", "severe", "fine", "log", "verbose",
               "d", "e", "i", "v", "w"}
HTTP_OWNERS = {"axios", "http", "client", "guzzle", "httparty", "faraday", "rest", "template",
               "https", "ky", "superagent", "$"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "request", "ajax", "send", "postform",
                "post_form", "postasync", "putasync", "getasync", "sendasync", "postasjsonasync",
                "putasjsonasync", "postforobject", "postforentity", "sendbeacon"}
CONSOLE_CALLS = {
    "PHP": {"error_log", "var_dump", "print_r", "var_export", "dd", "dump", "syslog", "trigger_error"},
    "Ruby": {"puts", "p", "pp", "print", "warn"},
}
CLEAN_CALLS = {"strlen", "count", "sizeof", "isset", "empty", "is_null", "intval", "boolean",
               "password_hash", "str_repeat", "len", "make_hash", "typeof", "isempty", "isnullorempty",
               "isnullorwhitespace", "length", "size", "includes", "contains", "equals", "startswith",
               "endswith", "test", "indexof", "some", "every", "filter_var", "password_verify"}
CLEAN_MEMBERS = {"length", "size", "count", "nil?", "empty?", "present?", "blank?", "any?"}
GETTERS = {"get", "input", "post", "query", "getparameter", "formvalue", "postformvalue", "getstring",
           "getattribute", "param", "fetch", "string", "getitem", "value"}
# Values that hold everything a visitor sent.
WHOLE = {"req.body", "request.body", "$_post", "$_request", "ctx.request.body", "r.form", "r.postform"}
WHOLE_CALLS = {"all", "validated", "getparametermap"}
RECORD = Kind("record", "PI")
COMPARE = {"==", "===", "!=", "!==", "<", ">", "<=", ">=", "<=>", "instanceof", "in", "=~", "=="}
PASS = {"stringify", "json_encode", "implode", "join", "sprintf", "string", "tostring", "tojson", "inspect",
        "to_s", "to_json", "trim", "strtolower", "strtoupper", "tolowercase", "touppercase", "format",
        "concat", "valueof", "sprint", "sprintln", "errorf", "serialize", "marshal", "push", "strval", "map",
        "list", "asList", "of", "array_merge", "assign", "ucfirst", "ucwords", "substr", "slice", "replace",
        "encodeuricomponent", "serializeobject", "trimspace", "tolower", "toupper", "strip", "downcase", "upcase"}

Taint = namedtuple("Taint", "label kind param")
Clean: FrozenSet = frozenset()


class Val:
    __slots__ = ("t", "clean", "fields")

    def __init__(self, t=frozenset(), clean=False, fields=None):
        self.t, self.clean, self.fields = frozenset(t), clean, fields


NONE = Val()
CLEAN = Val(clean=True)

IDENT = {"identifier", "variable_name", "shorthand_property_identifier", "name", "instance_variable",
         "shorthand_property_identifier_pattern", "global_variable", "this", "self"}
MEMBER = {"member_expression", "member_access_expression", "nullsafe_member_access_expression",
          "field_access", "selector_expression", "scoped_property_access_expression",
          "conditional_access_expression"}
INDEX = {"subscript_expression", "element_access_expression", "array_access", "index_expression",
         "element_reference"}
CALL = {"call_expression", "function_call_expression", "member_call_expression",
        "nullsafe_member_call_expression", "scoped_call_expression", "method_invocation",
        "invocation_expression", "call"}
NEW = {"new_expression", "object_creation_expression"}
ASSIGN = {"assignment_expression", "assignment", "assignment_statement", "short_var_declaration",
          "variable_declarator", "var_spec", "const_spec"}
AUGMENT = {"augmented_assignment_expression", "operator_assignment"}
FUNCTION = {"function_declaration", "function_definition", "method_declaration", "method_definition",
            "method", "singleton_method", "constructor_declaration", "local_function_statement",
            "generator_function_declaration"}
LAMBDA = {"arrow_function", "function_expression", "function", "anonymous_function",
          "anonymous_function_creation_expression", "lambda_expression", "func_literal", "lambda",
          "block", "do_block", "generator_function"}
BRANCH = {"if_statement", "switch_statement", "switch_expression", "if", "unless", "case", "match_expression",
          "expression_switch_statement", "ternary_expression", "conditional_expression",
          "if_modifier", "unless_modifier", "conditional"}
LOOP = {"for_statement", "for_in_statement", "foreach_statement", "enhanced_for_statement", "while_statement",
        "for", "while", "do_statement", "while_modifier"}
RAISE = {"throw_statement", "throw_expression"}
STRINGS = {"string", "string_literal", "interpreted_string_literal", "raw_string_literal", "encapsed_string",
           "string_fragment", "string_content", "simple_symbol", "hash_key_symbol", "character_literal",
           "verbatim_string_literal", "string_literal_content", "interpreted_string_literal_content",
           "string_start", "string_end", "escape_sequence"}
LITERAL = {"number", "integer", "float", "true", "false", "null", "undefined", "nil", "boolean",
           "integer_literal", "decimal_integer_literal", "real_literal", "int_literal", "float_literal",
           "boolean_literal", "null_literal", "regex", "php_tag", "text", "symbol_array", "string_array"}
SKIP = {"comment", "line_comment", "block_comment", "import_statement", "import_declaration", "type_annotation",
        "interface_declaration", "type_alias_declaration", "using_directive", "namespace_use_declaration",
        "type_arguments", "type_identifier", "predefined_type", "attribute_list", "marker_annotation",
        "annotation", "enum_declaration", "type_parameters", "modifiers"}


def available(ext: str):
    """Return (parser, language name), or (None, name) when the parser is not installed."""
    name, pkg, fn = LANGUAGES[ext]
    try:
        import tree_sitter
        grammar = getattr(importlib.import_module(pkg), fn)()
        return tree_sitter.Parser(tree_sitter.Language(grammar)), name
    except ImportError:
        return None, name


def only_scripts(src: str) -> str:
    """Keep what is inside <script> tags, and blank out the rest so line numbers stay the same."""
    out, at = [], 0
    for m in re.finditer(r"(<script\b[^>]*>)(.*?)(</script\s*>)", src, re.S | re.I):
        out.append(re.sub(r"[^\n]", " ", src[at:m.start(2)]))
        kind = re.search(r"type\s*=\s*[\"']([^\"']+)", m.group(1), re.I)
        code = not kind or "javascript" in kind.group(1).lower() or kind.group(1).lower() == "module"
        out.append(m.group(2) if code else re.sub(r"[^\n]", " ", m.group(2)))
        at = m.end(2)
    out.append(re.sub(r"[^\n]", " ", src[at:]))
    return "".join(out)


def looks_generated(src: str, name: str) -> bool:
    lines = src.count("\n") + 1
    return ".min." in name or ".bundle." in name or len(src) > 1_500_000 or len(src) / lines > 400


class FileScan:
    def __init__(self, parser, lang: str, rel: str, src: str):
        self.lang, self.rel = lang, rel
        self.lines = src.splitlines()
        self.code = (only_scripts(src) if lang in SCRIPT_HOSTS else src).encode("utf-8", "replace")
        self.root = parser.parse(self.code).root_node
        self.found: Dict[Tuple[int, str], Finding] = {}
        self.funcs: Dict[str, dict] = {}
        self.current: Optional[dict] = None
        self.depth = 0

    def run(self) -> List[Finding]:
        before = None
        for _ in range(4):
            self.found.clear()
            self.ev(self.root, {})
            state = {k: (f["ret"], frozenset(f["sinks"])) for k, f in self.funcs.items()}
            if state == before:
                break
            before = state
        return sorted(self.found.values(), key=lambda f: f.line)

    # ---- small helpers ---------------------------------------------------
    def text(self, n) -> str:
        return self.code[n.start_byte:n.end_byte].decode("utf-8", "replace") if n is not None else ""

    def literal(self, n) -> Optional[str]:
        """The text of a plain string or symbol used as a key."""
        while n is not None and n.type in ("argument", "bracketed_argument_list", "argument_list") and n.named_child_count == 1:
            n = n.named_children[0]
        if n is None or n.type not in STRINGS:
            return None
        if any(c.type not in STRINGS for c in n.named_children):
            return None
        return self.text(n).strip("\"'`:@")

    def path(self, n) -> str:
        """`$student->email` and `student.email` both become `student.email`."""
        if n is None:
            return ""
        t = re.sub(r"\s+", "", self.text(n))
        t = t.replace("?->", ".").replace("->", ".").replace("::", ".").replace("?.", ".").replace("!.", ".")
        return t if len(t) < 120 else ""

    def parts(self, n):
        """(receiver, member) of a member access in any language."""
        kids = n.named_children
        obj = (n.child_by_field_name("object") or n.child_by_field_name("expression")
               or n.child_by_field_name("operand") or n.child_by_field_name("scope")
               or n.child_by_field_name("receiver") or n.child_by_field_name("condition"))
        mem = (n.child_by_field_name("property") or n.child_by_field_name("name")
               or n.child_by_field_name("field") or n.child_by_field_name("method"))
        if mem is None and n.type == "conditional_access_expression" and len(kids) == 2:
            mem = kids[1]
        return obj, mem

    def callee(self, n):
        """(receiver node, method name, argument nodes)"""
        args = n.child_by_field_name("arguments")
        arglist = list(args.named_children) if args is not None else []
        fn = n.child_by_field_name("function")
        if fn is not None and fn.type in MEMBER:
            obj, mem = self.parts(fn)
            return obj, self.text(mem).lstrip(".").split("<")[0], arglist
        if fn is not None:
            return None, self.text(fn).lstrip("\\"), arglist
        obj, mem = self.parts(n)
        return obj, self.text(mem), arglist

    def name_kind(self, name: str, owner: str = "") -> Optional[Kind]:
        toks = tokens(name)
        if len(toks) > 1 and toks[0] in ("set", "on", "handle", "update", "validate", "send", "verify", "check",
                                         "use", "render", "toggle", "save", "add", "create", "delete", "remove",
                                         "reset", "change", "forgot", "show", "hide", "fetch", "generate"):
            return None
        return classify(name, owner)

    @staticmethod
    def join(vals) -> Val:
        out: Set[Taint] = set()
        for v in vals:
            out |= v.t
        return Val(out)

    def named(self, name: str, owner: str, v: Val) -> Val:
        if v.clean or any(t.kind for t in v.t):
            return v
        k = self.name_kind(name, owner)
        return Val(v.t | {Taint(name, k, -1)}, False, v.fields) if k else v

    # ---- binding ---------------------------------------------------------
    def bind(self, target, v: Val, env, loose=False) -> None:
        if target is None:
            return
        t = target.type
        if t in ("object_pattern", "array_pattern", "list_literal", "left_assignment_list", "expression_list",
                 "destructured_left_assignment", "tuple_pattern", "pair_pattern", "object_assignment_pattern",
                 "assignment_pattern", "rest_pattern", "parenthesized_variable_designation", "array_creation_expression"):
            single = t == "expression_list" and target.named_child_count == 1
            if t == "pair_pattern":
                key = self.text(target.child_by_field_name("key"))
                val = target.child_by_field_name("value")
                inner = self.named(key, "", Val(x for x in v.t if x.param >= 0))
                if val is not None and val.type in IDENT:
                    env[self.path(val)] = inner
                else:
                    self.bind(val, inner, env, True)
                return
            for c in target.named_children:
                if single:
                    self.bind(c, v, env, loose)
                else:
                    # A name taken out of a larger value holds what its name says.
                    self.bind(c, Val(x for x in v.t if x.param >= 0), env, True)
            return
        key = self.path(target)
        if not key:
            return
        if t in INDEX:
            obj = target.named_children[0] if target.named_children else None
            k = self.literal(target.named_children[-1]) if target.named_child_count > 1 else None
            base = self.path(obj)
            old = env.get(base, NONE)
            item = self.named(k or "", base, v) if k else v
            fields = dict(old.fields or {})
            if k:
                fields[k] = item
            if base:
                env[base] = Val(old.t | item.t, False, fields)
            return
        last = key.split(".")[-1].lstrip("$@")
        if last in ("err", "error", "ex", "exception"):
            env[key] = CLEAN  # what went wrong, not the value that was passed
            return
        owner = key.split(".")[-2].lstrip("$@") if "." in key else ""
        env[key] = self.named(last, owner, v if not loose else Val(v.t))

    def params(self, n, env, summary=None) -> None:
        node = n.child_by_field_name("parameters") or n.child_by_field_name("parameter")
        if node is None:
            return
        plist = node.named_children if node.type not in IDENT else [node]
        i = 0
        for p in plist:
            if p.type in SKIP:
                continue
            names = p.children_by_field_name("name") or []
            inner = names or [p.child_by_field_name("pattern") or p.child_by_field_name("left") or p]
            for x in inner:
                if x.type in ("object_pattern", "array_pattern"):
                    self.bind(x, NONE, env, True)
                elif x.type in IDENT or x.type in ("simple_parameter", "parameter"):
                    nm = self.path(x)
                    k = self.name_kind(nm.lstrip("$"))
                    env[nm] = Val({Taint(nm.lstrip("$"), k, -1)} if k else ({Taint(nm, None, i)} if summary else ()))
                i += 1

    def function(self, n, name: str, env) -> None:
        f = {"ret": frozenset(), "sinks": {}}
        saved, self.current = self.current, f
        inner = {k: v for k, v in env.items()}
        self.params(n, inner, True)
        body = n.child_by_field_name("body")
        if body is not None:
            r = self.ev(body, inner)
            if body.type not in ("statement_block", "compound_statement", "block"):
                f["ret"] |= r.t
        else:
            for c in n.named_children:
                if c.type not in ("identifier", "formal_parameters", "parameter_list"):
                    self.ev(c, inner)
        self.current = saved
        if name:
            self.funcs[name] = f

    # ---- evaluation ------------------------------------------------------
    def ev(self, n, env) -> Val:
        if n is None or not n.is_named:
            return NONE
        self.depth += 1
        try:
            return self._ev(n, env) if self.depth < 220 else NONE
        finally:
            self.depth -= 1

    def _ev(self, n, env) -> Val:
        t = n.type
        if t in SKIP:
            return NONE
        if t in LITERAL:
            return CLEAN
        if t in IDENT:
            return self.identifier(n, env)
        if t in STRINGS or t in ("template_string", "interpolated_string_expression", "heredoc", "heredoc_body"):
            vals = [self.ev(c, env) for c in n.named_children if c.type not in STRINGS]
            if not vals:
                return CLEAN
            return self.join(vals)
        if t in MEMBER or (t == "call" and self.lang == "Ruby" and n.child_by_field_name("receiver") is not None
                           and n.child_by_field_name("arguments") is None and n.child_by_field_name("block") is None
                           and not self.sink_of(*self.callee(n)[:2])):
            return self.member(n, env)
        if t in INDEX:
            return self.index(n, env)
        if t in CALL:
            return self.call(n, env)
        if t in NEW:
            args = n.child_by_field_name("arguments")
            return self.join(self.ev(a, env) for a in (args.named_children if args is not None else ()))
        if t in FUNCTION:
            self.function(n, self.text(n.child_by_field_name("name")), env)
            return NONE
        if t in LAMBDA and (t != "block" or self.lang == "Ruby"):
            inner = dict(env)
            self.params(n, inner)
            body = n.child_by_field_name("body")
            if body is not None:
                return self.ev(body, inner)
            for c in n.named_children:
                self.ev(c, inner)
            return NONE
        if t in ASSIGN:
            return self.assign(n, env)
        if t in AUGMENT:
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            v = self.join([self.ev(left, env), self.ev(right, env)])
            if self.path(left):
                env[self.path(left)] = v
            return v
        if t in RAISE:
            vals = [self.ev(c, env) for c in n.named_children]
            self.sink("exception", n, vals)
            return NONE
        if t in BRANCH:
            return self.branch(n, env)
        if t in LOOP:
            return self.loop(n, env)
        if t in ("binary_expression", "binary"):
            op = n.child_by_field_name("operator")
            vals = [self.ev(c, env) for c in n.named_children]
            return CLEAN if op is not None and self.text(op) in COMPARE else self.join(vals)
        if t in ("unary_expression", "unary", "unary_op_expression", "prefix_unary_expression"):
            vals = [self.ev(c, env) for c in n.named_children]
            return CLEAN if self.text(n)[:1] == "!" or self.text(n).startswith(("typeof", "not ")) else self.join(vals)
        if t in ("pair", "array_element_initializer", "keyed_element"):
            return self.pair(n, env)[1]
        if t in ("object", "hash", "array_creation_expression", "composite_literal", "literal_value"):
            return self.record(n, env)
        if t in ("return_statement", "return"):
            v = self.join(self.ev(c, env) for c in n.named_children)
            if self.current is not None:
                self.current["ret"] |= v.t
            return NONE
        vals = [self.ev(c, env) for c in n.named_children]
        if len(vals) == 1:
            return vals[0]
        if t in ("arguments", "argument_list", "argument", "expression_list", "parenthesized_expression", "array",
                 "template_substitution", "interpolation", "await_expression", "spread_element", "as_expression",
                 "chained_string", "initializer_expression", "anonymous_object_creation_expression"):
            return self.join(vals)
        return NONE

    def identifier(self, n, env) -> Val:
        raw = self.path(n)
        if raw in env:
            return env[raw]
        name = raw.lstrip("$@")
        if raw.lower() in WHOLE:
            return Val({Taint(name.lower(), RECORD, -1)})
        if name[:1].isupper() and not raw.startswith("$"):
            return NONE  # a class
        k = self.name_kind(name)
        return Val({Taint(name, k, -1)}) if k else NONE

    def member(self, n, env) -> Val:
        key = self.path(n)
        if key in env:
            return env[key]
        obj, mem = self.parts(n)
        name = self.text(mem).lstrip(".$@")
        base = self.ev(obj, env)
        if name.lower() in CLEAN_MEMBERS:
            return CLEAN
        if base.fields and name in base.fields:
            return base.fields[name]
        if key.lower() in WHOLE:
            return Val({Taint(key, RECORD, -1)})
        owner = self.path(obj).split(".")[-1].lstrip("$@")
        if obj is not None and obj.type in ("identifier", "type_identifier", "constant") and owner[:1].isupper() \
                and self.path(obj) not in env and self.lang != "Go":
            return NONE  # a constant of a class, as in ErrorKeys.Email
        k = self.name_kind(name, owner)
        if k:
            return Val({Taint(key.lstrip("$@"), k, -1)})
        # A part of a personal value is still personal; a part of a record is judged by its own name.
        keep = {x for x in base.t if (x.kind and x.kind != RECORD and not is_person(owner) and x.label != owner)}
        return Val(keep | {x for x in base.t if x.param >= 0})

    def index(self, n, env) -> Val:
        kids = n.named_children
        if not kids:
            return NONE
        base = self.ev(kids[0], env)
        key = self.literal(kids[-1]) if len(kids) > 1 else None
        if key is None:
            for k in kids[1:]:
                self.ev(k, env)
            return Val(base.t)
        if base.fields and key in base.fields:
            return base.fields[key]
        owner = self.path(kids[0]).split(".")[-1].lstrip("$@")
        k = self.name_kind(key, owner)
        if k:
            return Val({Taint(f"{owner}[{key!r}]" if owner else key, k, -1)})
        return Val(x for x in base.t if x.param >= 0)

    def pair(self, n, env):
        kids = n.named_children
        key = self.literal(kids[0]) if kids else None
        if key is None and kids and kids[0].type in ("property_identifier", "literal_element", "hash_key_symbol"):
            inner = kids[0].named_children[0] if kids[0].named_children else kids[0]
            key = self.literal(inner) or self.text(kids[0]).strip("\"'`:")
        v = self.ev(kids[-1], env) if kids else NONE
        if key and len(kids) > 1:
            v = self.named(key, "", v)
        return key, v

    def record(self, n, env) -> Val:
        fields, out = {}, set()
        for c in n.named_children:
            if c.type in ("pair", "array_element_initializer", "keyed_element"):
                k, v = self.pair(c, env)
                if k:
                    fields[k] = v
            elif c.type == "shorthand_property_identifier":
                v = self.ev(c, env)
                fields[self.text(c)] = v
            else:
                v = self.ev(c, env)
                fields.update(v.fields or {})
            out |= v.t
        return Val(out, False, fields)

    def assign(self, n, env) -> Val:
        left = n.child_by_field_name("left") or n.child_by_field_name("name")
        right = n.child_by_field_name("right") or n.child_by_field_name("value")
        if right is None and n.type == "variable_declarator" and n.named_child_count > 1:
            right = n.named_children[-1]
        if right is not None and right.type in LAMBDA and left is not None:
            self.function(right, self.text(left).split(".")[-1], env)
            return NONE
        if right is None:
            return NONE
        v = self.ev(right, env)
        if n.type == "assignment_expression" and re.match(r"\s*\.=|\s*\+=", self.code[left.end_byte:right.start_byte].decode("utf-8", "replace")):
            v = self.join([self.ev(left, env), v])
        if left is not None and left.type == "expression_list" and right.type == "expression_list" \
                and left.named_child_count == right.named_child_count:
            for a, b in zip(left.named_children, right.named_children):
                self.bind(a, self.ev(b, env), env)
            return v
        self.bind(left, v, env)
        return v

    def branch(self, n, env) -> Val:
        outs, vals = [], []
        has_else = n.child_by_field_name("alternative") is not None
        test = n.child_by_field_name("condition")
        if test is not None:
            self.ev(test, env)
        for c in n.named_children:
            if test is not None and c.start_byte == test.start_byte and c.end_byte == test.end_byte:
                continue
            e = dict(env)
            vals.append(self.ev(c, e))
            outs.append(e)
        if not has_else:
            outs.append(dict(env))
        self.merge(env, outs)
        return Val(self.join(vals).t, bool(vals) and all(v.clean for v in vals))

    @staticmethod
    def merge(env, outs) -> None:
        for k in {k for e in outs for k in e}:
            vs = [e[k] for e in outs if k in e]
            if all(v is vs[0] for v in vs):
                env[k] = vs[0]
            else:
                env[k] = Val(frozenset().union(*(v.t for v in vs)), all(v.clean for v in vs),
                             vs[0].fields if all(v.fields == vs[0].fields for v in vs) else None)

    def loop(self, n, env) -> Val:
        inner = dict(env)
        left = n.child_by_field_name("left") or n.child_by_field_name("name") or n.child_by_field_name("pattern")
        right = n.child_by_field_name("right") or n.child_by_field_name("value")
        kids = [c for c in n.named_children if c.type not in SKIP]
        if kids and kids[0].type == "range_clause":
            left, right = kids[0].child_by_field_name("left"), kids[0].child_by_field_name("right")
        if n.type == "foreach_statement" and self.lang == "PHP" and len(kids) >= 2:
            right, left = kids[0], kids[1]
            if left.type == "pair":
                left = left.named_children[-1]
        body = n.child_by_field_name("body")
        for _ in range(2):
            if left is not None and right is not None:
                it = self.ev(right, inner)
                item = Val(x for x in it.t if x.kind != RECORD)
                targets = [left]
                if left.type == "expression_list":
                    targets = left.named_children[-1:]
                for x in targets:
                    self.bind(x, item, inner)
            if body is not None:
                self.ev(body, inner)
            else:
                for c in kids:
                    self.ev(c, inner)
        self.merge(env, [env.copy(), inner])
        return NONE

    # ---- calls and sinks -------------------------------------------------
    def sink_of(self, obj, name: str) -> Optional[str]:
        low, lang = name.lower(), self.lang
        owner = self.path(obj)
        last = owner.split(".")[-1]
        otoks = tokens(re.sub(r"\(.*", "", last)) or ((last,) if last else ())
        tail = otoks[-1] if otoks else ""
        if lang in JS:
            if owner in ("console", "window.console") and low in LOG_METHODS | {"table", "dir"}:
                return "console"
            if last in ("localStorage", "sessionStorage") and name == "setItem":
                return "storage"
            if not owner and name in ("fetch", "axios", "ky"):
                return "network"
        if not owner and low in CONSOLE_CALLS.get(lang, ()):
            return "console"
        if lang == "Java" and owner in ("System.out", "System.err") and low in ("print", "println", "printf", "format"):
            return "console"
        if lang == "C#" and last in ("Console", "Debug", "Trace") and low in ("write", "writeline"):
            return "console"
        if lang == "Go":
            if owner == "fmt" and low in ("print", "println", "printf"):
                return "console"
            if owner in ("log", "slog") and re.match(r"(print|fatal|panic|info|warn|error|debug)", low):
                return "log"
            if (owner, name) in (("fmt", "Errorf"), ("errors", "New")):
                return "exception"
        if lang == "Ruby" and not owner and low in ("raise", "fail"):
            return "exception"
        if tail in LOG_OWNERS and (low in LOG_METHODS or (lang == "C#" and low.startswith("log"))
                                   or (lang == "Go" and low.rstrip("fw") in LOG_METHODS)):
            return "log"
        if owner and low in HTTP_METHODS and (tail in HTTP_OWNERS or last in HTTP_OWNERS or last == "navigator"):
            return "network"
        if lang == "PHP" and low == "curl_setopt":
            return "network"
        return None

    def call(self, n, env) -> Val:
        obj, name, args = self.callee(n)
        low = name.lower()
        kind = self.sink_of(obj, name)
        receiver = self.ev(obj, env) if obj is not None else NONE
        vals = []
        for a in args:
            v = self.ev(a, env)
            inner = a.named_children[0] if a.type == "argument" and a.named_child_count == 1 else a
            if kind in ("console", "log", "storage") and inner.type in IDENT and not any(t.kind for t in v.t) \
                    and not v.clean and v.fields is None and self.lang in JS | {"PHP", "Ruby"}:
                nm = self.path(inner).lstrip("$@")
                toks = tokens(nm)
                if toks and is_person(nm) and toks[-1][-1:] != "s" and not nm[:1].isupper():
                    v = Val(v.t | {Taint(nm, RECORD, -1)})
            vals.append(v)
        block = n.child_by_field_name("block")
        if block is not None:
            self.ev(block, env)
        if kind:
            if low == "print_r" and len(args) > 1 and "true" in self.text(args[1]).lower():
                return vals[0]
            self.sink(kind, n, vals)
            return NONE
        owner = self.path(obj).split(".")[-1].lstrip("$@") if obj is not None else ""
        toks = set(tokens(name))
        if toks & CLEANERS or low in CLEAN_CALLS or owner.lower() in ("hash", "bcrypt", "crypto"):
            return CLEAN
        f = self.funcs.get(name)
        if f is not None and (obj is None or self.path(obj) in ("this", "$this", "self", "@self")):
            for i, v in enumerate(vals):
                for where in f["sinks"].get(i, ()):
                    self.sink(where[0], n, [v], via=f"{name}() at {self.rel}:{where[1]}")
            out = {t for t in f["ret"] if t.kind}
            for t in f["ret"]:
                if t.param >= 0 and t.param < len(vals):
                    out |= vals[t.param].t
            return Val(out)
        key = self.literal(args[0]) if args else None
        if key is not None and low in GETTERS:
            k = self.name_kind(key, owner)
            if k:
                return Val({Taint(f"{owner}[{key!r}]" if owner else key, k, -1)})
            return NONE
        if low in WHOLE_CALLS and tokens(owner)[:1] == ("request",):
            return Val({Taint("request", RECORD, -1)})
        if low in ("push", "append", "add", "put", "unshift") and obj is not None:
            base = self.path(obj)
            if base:
                old = env.get(base, NONE)
                v = self.join(vals)
                if low == "put" and key:
                    v = self.named(key, "", vals[-1])
                env[base] = Val(old.t | v.t)
            return NONE
        if low == "append" and self.lang == "Go":
            return self.join(vals)
        if low in PASS:
            return self.join(vals + [receiver])
        ft = tokens(name)
        if len(ft) > 1 and ft[0] in FETCH_PREFIX:
            k = classify("_".join(ft[1:]), owner)
            if k and not args:
                return Val({Taint(f"{owner}.{name}()" if owner else f"{name}()", k, -1)})
        return Val((t for t in receiver.t if t.kind != RECORD), receiver.clean and not receiver.t)

    def sink(self, kind, n, vals, via="") -> None:
        ts = {t for v in vals for t in v.t}
        line, end = n.start_point[0] + 1, n.end_point[0] + 1
        if self.current is not None:
            for t in ts:
                if t.param >= 0:
                    self.current["sinks"].setdefault(t.param, set()).add((kind, line))
        real = {(t.label, t.kind) for t in ts if t.kind}
        if not real:
            return
        src = self.lines[line - 1:end]
        allowed = ""
        for ln in src:
            m = ALLOW.search(ln)
            if m and m.group(1).strip(" */"):
                allowed = m.group(1).strip(" */")
        old = self.found.get((line, kind))
        fields = sorted({a for a, _ in real} | set(old.fields if old else ()))
        cats = sorted({k.category for _, k in real} | set(old.categories if old else ()))
        law = sorted({k.law for _, k in real} | set(old.law if old else ()))
        self.found[(line, kind)] = Finding(
            self.rel, line, end, kind, fields, cats, law, "HIGH" if {"SPI", "CRED"} & set(law) else "MEDIUM",
            src[0].strip() if src else "", via or (old.via if old else ""), allowed)
