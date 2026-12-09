#!/usr/bin/env python3
"""
ルールの発火可能性（satisfiability）の検知。いわゆる dead rule —— 条件が構造的に
矛盾していて、どんなテンプレートでも絶対に発火しない violation ブロック —— を探す。

各 violation ブロック（同一ファイル内ヘルパーは選択肢に展開する）から、モデル化できる
形の条件だけを抜き出して Z3 に渡し、全ての選択肢が UNSAT のときだけ DEAD とする。
SAT は「モデル化できた部分に矛盾がない」であって完全な証明ではない（過大近似）:
テーブル参照（_pf_s3lib_rank 等）は自由変数として扱い、モデル化できない行
（regex、sprintf、文字列関数など）は無視して ignored_lines に数える。制約を 1 つも
抜き出せなかったブロックは SAT と偽らず UNKNOWN に倒す。

抜き出す条件の形:
  resolve(V, "Properties....") == / != リテラル、_pf_oval(obj, "Key")、object.get の
  "__pf_absent" による存在/不在、集合所属（in {...}）、_pf_tonum 経由の線形数値比較、
  変数同士の等値。not helper(...) はヘルパーが存在チェックの選言だけの場合に限り
  「全キーの不在」として扱う。enum 照合（StorageClass / AccessControl）と
  resolve() パスの先頭セグメントの存在チェックには AWS::S3::Bucket のプロバイダ
  スキーマのスナップショット（scripts/satisfiability-enums.json、出典は同ファイルの
  source 欄）を使う。Status のように同名で値の違うプロパティは名前照合しない。

  satisfiability-scan              既定の対象（rules/s3 の pf-s3-lifecycle-*）を走査。
                                   報告のみで exit は常に 0（Z3 が無い環境でも 0）
  satisfiability-scan --samples    同梱サンプル（scripts/satisfiability-samples/）も対象に足す
  satisfiability-scan --scan <dir> --glob <pat> [--scan ... --glob ...]
                                   対象を差し替える（--scan と --glob は組で繰り返す）
  satisfiability-scan --self-test  正解検証: ライフサイクル系 14 件は DEAD 0 件
                                   （SAT 13 / UNKNOWN 1）で、合成 dead サンプル 4 件は
                                   全件 DEAD、生存対照は SAT でなければならない。
                                   こちらは検証なので失敗したら exit 1

Z3 が要る: python3 -m pip install z3-solver（PyPI、検証時は 5.5.0）。
出力: bench/out/satisfiability.jsonl（1 ルール 1 行、--out で変更可）。
"""

from __future__ import annotations

import argparse
import fnmatch
import glob as globmod
import json
import re
import sys
from pathlib import Path

try:
    import z3
except ImportError:  # pragma: no cover - handled in main()
    z3 = None  # type: ignore[assignment]

HERE = Path(__file__).resolve().parent
ABSENT = "__pf_absent"

# ---------------------------------------------------------------- enums ----
def load_enums() -> tuple[dict[str, list[str]], set[str], str]:
    """Return ({property_name: [enum values]}, {top-level properties}, source)."""
    snap = HERE / "satisfiability-enums.json"
    data = json.loads(snap.read_text())
    return data["enums_by_property"], set(data["bucket_properties"]), data["source"]


# ------------------------------------------------------------- rego parse ----
def strip_comments(text: str) -> str:
    out_lines = []
    for line in text.splitlines():
        buf, in_str, i = [], False, 0
        while i < len(line):
            c = line[i]
            if in_str:
                buf.append(c)
                if c == "\\" and i + 1 < len(line):
                    buf.append(line[i + 1]); i += 2; continue
                if c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True; buf.append(c)
                elif c == "#":
                    break
                else:
                    buf.append(c)
            i += 1
        out_lines.append("".join(buf))
    return "\n".join(out_lines)


def parse_literal(tok: str):
    tok = tok.strip()
    if tok.startswith('"') and tok.endswith('"'):
        return ("str", json.loads(tok))
    if tok == "true":
        return ("bool", True)
    if tok == "false":
        return ("bool", False)
    if tok == "null":
        return ("null", None)
    if re.fullmatch(r"-?\d+", tok):
        return ("int", int(tok))
    return None


def split_top(s: str, sep: str = ",") -> list[str]:
    parts, depth, in_str, buf = [], 0, False, []
    i = 0
    while i < len(s):
        c = s[i]
        if in_str:
            buf.append(c)
            if c == "\\" and i + 1 < len(s):
                buf.append(s[i + 1]); i += 2; continue
            if c == '"':
                in_str = False
        else:
            if c == '"':
                in_str = True; buf.append(c)
            elif c in "([{":
                depth += 1; buf.append(c)
            elif c in ")]}":
                depth -= 1; buf.append(c)
            elif c == sep and depth == 0:
                parts.append("".join(buf)); buf = []
            else:
                buf.append(c)
        i += 1
    if buf:
        parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


class Block:
    def __init__(self, name: str, params: list[str], body: list[str]):
        self.name = name          # 'violation' or helper name
        self.params = params      # formal params (helpers)
        self.body = body          # list of statement lines


def parse_rego(text: str):
    """Return (blocks, set_constants). Line-based, brace-counted."""
    text = strip_comments(text)
    lines = text.splitlines()
    blocks: list[Block] = []
    set_consts: dict[str, list[str]] = {}
    i = 0
    while i < len(lines):
        line = lines[i]
        # set constant:  NAME := { "a", "b", ... }   (possibly multi-line)
        m = re.match(r"^(_pf_\w+)\s*:=\s*\{(.*)$", line)
        if m and "if {" not in line:
            name, rest = m.group(1), m.group(2)
            while "}" not in rest and i + 1 < len(lines):
                i += 1; rest += "\n" + lines[i]
            inner = rest[: rest.rindex("}")]
            vals = [parse_literal(t)[1] for t in split_top(inner) if parse_literal(t)]
            set_consts[name] = vals
            i += 1; continue
        # block header: ends with `if {`, may span lines (violation headers)
        if re.search(r"\bif\s*\{\s*$", line) and not line.startswith((" ", "\t")):
            header = line
            # find name/params from header start
            hm = re.match(r"^(violation)\b", header) or re.match(r"^(_pf_\w+)\s*\(([^)]*)\)", header) \
                 or re.match(r"^(_pf_\w+)\b", header)
            name = hm.group(1) if hm else "?"
            params = []
            if hm and hm.lastindex and hm.lastindex >= 2 and hm.group(2):
                params = [p.strip() for p in hm.group(2).split(",")]
            body = []
            i += 1
            while i < len(lines) and lines[i].strip() != "}":
                if lines[i].strip():
                    body.append(lines[i].strip())
                i += 1
            blocks.append(Block(name, params, body))
            i += 1; continue
        # multi-line violation header (starts at col 0 with 'violation')
        if line.startswith("violation"):
            header_lines = [line]
            while not re.search(r"\bif\s*\{\s*$", header_lines[-1]) and i + 1 < len(lines):
                i += 1; header_lines.append(lines[i])
            body = []
            i += 1
            while i < len(lines) and lines[i].strip() != "}":
                if lines[i].strip():
                    body.append(lines[i].strip())
                i += 1
            blocks.append(Block("violation", [], body))
            i += 1; continue
        i += 1
    return blocks, set_consts


# ------------------------------------------------------- substitution --------
def subst_outside_strings(line: str, mapping: dict[str, str]) -> str:
    parts = re.split(r'("(?:[^"\\]|\\.)*")', line)
    for idx, part in enumerate(parts):
        if idx % 2 == 0:  # outside string literal
            for k, v in mapping.items():
                part = re.sub(rf"\b{re.escape(k)}\b", v.replace("\\", "\\\\"), part)
            parts[idx] = part
    return "".join(parts)


# --------------------------------------------------------- alternatives ------
MAX_ALT = 32

def expand_alternatives(body: list[str], helpers: dict[str, list[Block]],
                        set_consts: dict[str, list[str]]):
    """Expand `some x in [...]`, helper calls and (limited) negated helpers
    into a list of alternative bodies. Returns (alternatives, notes)."""
    notes: list[str] = []
    alts: list[list[str]] = [list(body)]

    def some_in(line: str):
        m = re.match(r"^some\s+(\w+)\s+in\s+(.+)$", line)
        if not m:
            return None
        var, coll = m.group(1), m.group(2).strip()
        if coll in set_consts:
            return var, [[f'"{v}"'] for v in set_consts[coll]], True
        if coll.startswith("[[") and coll.endswith("]]"):
            pairs = []
            for item in split_top(coll[1:-1]):
                pairs.append(split_top(item[1:-1]))
            return var, pairs, False
        if coll.startswith("[") and coll.endswith("]"):
            return var, [[t] for t in split_top(coll[1:-1])], True
        if coll.startswith("{") and coll.endswith("}"):
            return var, [[t] for t in split_top(coll[1:-1])], True
        return None

    changed = True
    rounds = 0
    while changed and rounds < 12:
        changed = False; rounds += 1
        new_alts: list[list[str]] = []
        for alt in alts:
            expanded = False
            for idx, line in enumerate(alt):
                si = some_in(line)
                if si:
                    var, elems, _single = si
                    for elem in elems:
                        mapping = {var: elem[0]}
                        if len(elem) > 1:
                            mapping[f"{var}[0]"] = elem[0]
                            mapping[f"{var}[1]"] = elem[1]
                        new_body = []
                        for j, l in enumerate(alt):
                            if j == idx:
                                continue
                            nl = l
                            for k, v in mapping.items():
                                nl = nl.replace(f"{var}[0]", elem[0]).replace(f"{var}[1]", elem[1]) \
                                       if "[" in k else subst_outside_strings(nl, {var: v})
                            new_body.append(nl)
                        new_alts.append(new_body)
                    expanded = True; changed = True
                    break
                # positive helper call: whole line `_pf_name(args)`
                hm = re.match(r"^(_pf_\w+)\((.*)\)$", line)
                if hm and hm.group(1) in helpers:
                    fname, argstr = hm.group(1), hm.group(2)
                    args = split_top(argstr)
                    for defn in helpers[fname]:
                        mapping = dict(zip(defn.params, args))
                        new_body = alt[:idx] + \
                            [subst_outside_strings(l, mapping) for l in defn.body] + alt[idx + 1:]
                        new_alts.append(new_body)
                    expanded = True; changed = True
                    break
                # negated helper call: `not _pf_name(args)`
                nm = re.match(r"^not\s+(_pf_\w+)\((.*)\)$", line)
                if nm and nm.group(1) in helpers:
                    fname, argstr = nm.group(1), nm.group(2)
                    args = split_top(argstr)
                    sub_alts = []
                    for defn in helpers[fname]:
                        mapping = dict(zip(defn.params, args))
                        sub_alts.append([subst_outside_strings(l, mapping) for l in defn.body])
                    # expand `some k in ...` inside helper first
                    sub_expanded, _ = expand_alternatives_flat(sub_alts, set_consts)
                    atoms = []
                    ok = True
                    for sa in sub_expanded:
                        pres = presence_atoms(sa)
                        if pres is None or len(pres) != 1:
                            ok = False; break
                        atoms.append(pres[0])
                    if ok:
                        neg_lines = [f'object.get({o}, "{k}", "{ABSENT}") == "{ABSENT}"'
                                     for (o, k) in atoms]
                        new_alts.append(alt[:idx] + neg_lines + alt[idx + 1:])
                        notes.append(f"negated helper {fname}: modelled as absence of all its presence atoms")
                    else:
                        notes.append(f"negated helper {fname}: NOT modelled (helper is not a pure presence disjunction)")
                        new_alts.append(alt[:idx] + alt[idx + 1:])
                    expanded = True; changed = True
                    break
            if not expanded:
                new_alts.append(alt)
            if len(new_alts) > MAX_ALT:
                notes.append(f"alternatives truncated at {MAX_ALT}")
                alts = new_alts[:MAX_ALT]
                return alts, notes
        alts = new_alts
    return alts, notes


def expand_alternatives_flat(alts, set_consts):
    """Only `some x in ...` expansion (used for negated helpers)."""
    out = []
    for alt in alts:
        cur = [alt]
        for _ in range(6):
            nxt, did = [], False
            for a in cur:
                done = False
                for idx, line in enumerate(a):
                    m = re.match(r"^some\s+(\w+)\s+in\s+(.+)$", line)
                    if m:
                        var, coll = m.group(1), m.group(2).strip()
                        elems = None
                        if coll in set_consts:
                            elems = [f'"{v}"' for v in set_consts[coll]]
                        elif coll.startswith("[") and coll.endswith("]"):
                            elems = split_top(coll[1:-1])
                        if elems:
                            for e in elems:
                                nxt.append(a[:idx] +
                                           [subst_outside_strings(l, {var: e}) for l in a[idx + 1:]])
                            done = True; did = True; break
                if not done:
                    nxt.append(a)
            cur = nxt
            if not did:
                break
        out.extend(cur)
    return out, []


def presence_atoms(body: list[str]):
    atoms = []
    for line in body:
        m = re.match(rf'^object\.get\((.+),\s*"([^"]+)",\s*"{ABSENT}"\)\s*!=\s*"{ABSENT}"$', line)
        if m:
            atoms.append((m.group(1).strip(), m.group(2)))
        elif re.match(r"^some\s+\w+\s+in\s+", line):
            continue
        else:
            return None
    return atoms


# ---------------------------------------------------- constraint extraction --
RESOLVE_RE = r'resolve\(\s*([\w.]+)\s*,\s*"([^"]+)"\s*\)'
OVAL_RE = r'_pf_oval\(\s*(.+?)\s*,\s*"([^"]+)"\s*\)'
GET_RE = r'object\.get\(\s*(.+?)\s*,\s*"([^"]+)"\s*(?:,\s*(.+?))?\s*\)'
TONUM_RE = r'(?:_pf_tonum|to_number)\(\s*([\w.\[\]]+)\s*\)'


class Alternative:
    """Modelled constraints of one alternative body."""

    def __init__(self):
        self.bindings: dict[str, tuple] = {}   # ident -> descriptor
        self.constraints: list[tuple] = []     # raw constraint tuples
        self.ignored: list[str] = []
        self.notes: list[str] = []

    # descriptor: ('value', objkey) | ('num', objkey) | ('free', name) | ('coll', name)
    def value_key(self, obj: str, key: str) -> str:
        return f"{obj.strip()}|{key}"

    def resolve_operand(self, expr: str):
        """Return ('value'|'num'|'free'|'lit', payload) for an operand expr."""
        expr = expr.strip()
        lit = parse_literal(expr)
        if lit:
            return ("lit", lit)
        m = re.fullmatch(RESOLVE_RE, expr)
        if m:
            return ("value", self.value_key(m.group(1), m.group(2)))
        m = re.fullmatch(OVAL_RE, expr)
        if m:
            return ("value", self.value_key(m.group(1), m.group(2)))
        m = re.fullmatch(GET_RE, expr)
        if m:
            return ("value", self.value_key(m.group(1), m.group(2)))
        m = re.fullmatch(TONUM_RE, expr)
        if m:
            inner = self.resolve_operand(m.group(1))
            if inner[0] == "value":
                return ("num", inner[1])
            return ("free", f"num:{m.group(1)}")
        m = re.fullmatch(r'count\(\s*([\w.]+)\s*\)', expr)
        if m:
            return ("num", f"count:{m.group(1)}")
        m = re.fullmatch(r'([\w]+)\[([\w.\[\]]+)\]', expr)  # table lookup
        if m:
            return ("free", f"table:{expr}")
        if re.fullmatch(r"[\w.\[\]]+", expr):
            if expr in self.bindings:
                return self.bindings[expr]
            return ("free", expr)
        return None

    def add_binding(self, ident: str, rhs: str):
        rhs = rhs.strip()
        m = re.fullmatch(GET_RE, rhs)
        if m:
            self.bindings[ident] = ("value", self.value_key(m.group(1), m.group(2)))
            dflt = (m.group(3) or "").strip()
            if dflt not in (f'"{ABSENT}"', "null", "[]", "{}"):
                self.notes.append(f"object.get default {dflt} for {ident}: default value not modelled")
            return True
        r = self.resolve_operand(rhs)
        if r and r[0] in ("value", "num"):
            self.bindings[ident] = r
            return True
        if re.fullmatch(r"[\w.\[\]]+", rhs):
            if rhs in self.bindings:
                self.bindings[ident] = self.bindings[rhs]
            else:
                self.bindings[ident] = ("free", rhs)
            return True
        if re.search(r"flatten_list\(", rhs):
            self.bindings[ident] = ("coll", ident)
            return True
        return False

    def parse_line(self, line: str):
        # binding:  ident := rhs
        m = re.match(r"^([\w]+)\s*:=\s*(.+)$", line)
        if m:
            if not self.add_binding(m.group(1), m.group(2)):
                self.ignored.append(line)
            return
        # membership:  operand in { ... } / [ ... ]
        m = re.match(r"^(.+?)\s+in\s+(\{.*\}|\[.*\])$", line)
        if m:
            op = self.resolve_operand(m.group(1))
            vals = [parse_literal(t) for t in split_top(m.group(2)[1:-1])]
            vals = [v for v in vals if v]
            if op and vals:
                self.constraints.append(("in", op, vals))
            else:
                self.ignored.append(line)
            return
        # comparison:  A op B   (op at top level)
        m = re.match(r"^(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$", line)
        if m:
            lhs, op, rhs = m.group(1), m.group(2), m.group(3)
            # presence idioms first
            gm = re.fullmatch(GET_RE, lhs.strip())
            if gm and parse_literal(rhs) == ("str", ABSENT):
                key = self.value_key(gm.group(1), gm.group(2))
                self.constraints.append(("present", key, op == "!="))
                return
            lo, ro = self.resolve_operand(lhs), self.resolve_operand(rhs)
            if lo and ro:
                self.constraints.append(("cmp", lo, op, ro, line))
            else:
                self.ignored.append(line)
            return
        # anything else: type guards, calls, etc.
        self.ignored.append(line)


# ------------------------------------------------------------ z3 encoding ----
class Z3Model:
    def __init__(self, enums: dict[str, list[str]], top_props: set[str]):
        self.solver = z3.Solver()
        self.str_vars: dict[str, z3.ArithRef] = {}
        self.bool_vars: dict[str, z3.BoolRef] = {}
        self.int_vars: dict[str, z3.ArithRef] = {}
        self.present_vars: dict[str, z3.BoolRef] = {}
        self.enums = enums
        self.top_props = top_props
        self.reasons: list[str] = []
        self.enum_constrained: set[str] = set()

    def svar(self, key):
        if key not in self.str_vars:
            self.str_vars[key] = z3.String(f"s:{key}")
        return self.str_vars[key]

    def bvar(self, key):
        if key not in self.bool_vars:
            self.bool_vars[key] = z3.Bool(f"b:{key}")
        return self.bool_vars[key]

    def ivar(self, key):
        if key not in self.int_vars:
            self.int_vars[key] = z3.Int(f"n:{key}")
        return self.int_vars[key]

    def pvar(self, key):
        if key not in self.present_vars:
            self.present_vars[key] = z3.Bool(f"p:{key}")
        return self.present_vars[key]

    @staticmethod
    def prop_name(key: str) -> str:
        raw = key.split("|", 1)[1] if "|" in key else key
        return raw.rsplit(".", 1)[-1]

    def check_property_exists(self, key: str):
        if "|" not in key:
            return
        raw = key.split("|", 1)[1]
        if raw.startswith("Properties."):
            first = raw[len("Properties."):].split(".")[0]
            if first not in self.top_props:
                self.solver.add(z3.BoolVal(False))
                self.reasons.append(f"property path Properties.{first}... does not exist in AWS::S3::Bucket schema")

    def apply_enum(self, key: str):
        name = self.prop_name(key)
        if name in self.enums and key not in self.enum_constrained:
            self.enum_constrained.add(key)
            vals = self.enums[name]
            self.solver.add(z3.Or([self.svar(key) == z3.StringVal(v) for v in vals]))
            self.reasons.append(f"enum applied for {name}: {vals}")

    def operand_expr(self, operand):
        kind, payload = operand
        if kind == "lit":
            t, v = payload
            if t == "str":
                return ("str", z3.StringVal(v))
            if t == "bool":
                return ("bool", z3.BoolVal(v))
            if t == "int":
                return ("int", z3.IntVal(v))
            return ("null", None)
        if kind == "value":
            return ("str", self.svar(payload))
        if kind == "num":
            return ("int", self.ivar(payload))
        if kind == "free":
            return ("free", payload)
        return ("null", None)

    def add(self, alt: Alternative):
        for c in alt.constraints:
            if c[0] == "present":
                _, key, is_present = c
                self.solver.add(self.pvar(key) == z3.BoolVal(is_present))
                continue
            if c[0] == "in":
                _, op, vals = c
                kind, expr = self.operand_expr(op)
                if kind == "str":
                    if op[0] == "value":
                        self.check_property_exists(op[1])
                        self.apply_enum(op[1])
                        self.solver.add(self.pvar(op[1]) == z3.BoolVal(True))
                    self.solver.add(z3.Or([expr == z3.StringVal(v[1]) for v in vals if v[0] == "str"]))
                else:
                    self.reasons.append(f"membership on non-string operand ignored: {op}")
                continue
            if c[0] == "cmp":
                _, lo, op, ro, line = c
                self._add_cmp(lo, op, ro, line)

    def _add_cmp(self, lo, op, ro, line):
        # presence via != null / == null on a value operand
        for side, other in ((lo, ro), (ro, lo)):
            if side[0] == "value" and other == ("lit", ("null", None)):
                self.solver.add(self.pvar(side[1]) == z3.BoolVal(op == "!="))
                return
        lk, le = self.operand_expr(lo)
        rk, re_ = self.operand_expr(ro)
        # numeric comparison with arithmetic on either side is handled by
        # parse_line only for atomic operands; free operands become int vars
        if lk == "free":
            lk, le = "int", self.ivar(f"free:{lo[1]}")
        if rk == "free":
            rk, re_ = "int", self.ivar(f"free:{ro[1]}")
        if lk == "str" and lo[0] == "value":
            self.check_property_exists(lo[1])
        if rk == "str" and ro[0] == "value":
            self.check_property_exists(ro[1])
        if lk == "str" and rk == "str":
            if lo[0] == "value":
                self.apply_enum(lo[1]); self.solver.add(self.pvar(lo[1]) == z3.BoolVal(True))
            if ro[0] == "value":
                self.apply_enum(ro[1]); self.solver.add(self.pvar(ro[1]) == z3.BoolVal(True))
            if op == "==":
                self.solver.add(le == re_)
            elif op == "!=":
                self.solver.add(le != re_)
            else:
                self.reasons.append(f"string ordering comparison not modelled: {line}")
            return
        if lk == "bool" or rk == "bool":
            # bool-valued key: use bool var keyed by the value operand
            key = lo[1] if lo[0] == "value" else (ro[1] if ro[0] == "value" else None)
            if key is None:
                return
            bv = self.bvar(key)
            lit = le if lk == "bool" else re_
            if op == "==":
                self.solver.add(bv == lit)
            elif op == "!=":
                self.solver.add(bv != lit)
            self.solver.add(self.pvar(key) == z3.BoolVal(True))
            return
        if lk == "int" and rk == "int":
            ops = {"==": le == re_, "!=": le != re_, "<": le < re_,
                   "<=": le <= re_, ">": le > re_, ">=": le >= re_}
            self.solver.add(ops[op])
            return
        self.reasons.append(f"comparison not modelled: {line}")


# arithmetic lines: parse `A < B + 30` style where operands are idents bound
# to numeric descriptors. Handled by a second pass in extract(): lines whose
# comparison sides are not atomic are retried with the linear parser.
TOKEN_RE = re.compile(r"\d+|[A-Za-z_][\w.\[\]]*|[+\-()]")

def linear_expr(expr: str, alt: Alternative, model: Z3Model):
    tokens = TOKEN_RE.findall(expr)
    if "".join(tokens).replace(" ", "") != expr.replace(" ", ""):
        return None
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def parse_expr():
        nonlocal pos
        v = parse_term()
        if v is None:
            return None
        while peek() in ("+", "-"):
            op = tokens[pos]; pos += 1
            w = parse_term()
            if w is None:
                return None
            v = v + w if op == "+" else v - w
        return v

    def parse_term():
        nonlocal pos
        t = peek()
        if t is None:
            return None
        if t == "-":
            pos += 1
            v = parse_term()
            return -v if v is not None else None
        if t == "(":
            pos += 1
            v = parse_expr()
            if peek() == ")":
                pos += 1
            return v
        pos += 1
        if re.fullmatch(r"\d+", t):
            return z3.IntVal(int(t))
        op = alt.resolve_operand(t)
        if op is None:
            return model.ivar(f"free:{t}")
        if op[0] == "num":
            return model.ivar(op[1])
        if op[0] == "value":
            return model.ivar(f"numof:{op[1]}")
        return model.ivar(f"free:{op[1]}")

    v = parse_expr()
    if pos != len(tokens):
        return None
    return v


def extract_alternative(body: list[str], enums, top_props):
    alt = Alternative()
    deferred = []
    for line in body:
        before = len(alt.ignored)
        alt.parse_line(line)
        if len(alt.ignored) > before:
            deferred.append(line)
    model = Z3Model(enums, top_props)
    model.add(alt)
    # retry deferred lines as linear-arithmetic comparisons
    still_ignored = []
    for line in deferred:
        m = re.match(r"^(.+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$", line)
        done = False
        if m:
            le = linear_expr(m.group(1), alt, model)
            re_ = linear_expr(m.group(3), alt, model)
            if le is not None and re_ is not None:
                ops = {"==": le == re_, "!=": le != re_, "<": le < re_,
                       "<=": le <= re_, ">": le > re_, ">=": le >= re_}
                model.solver.add(ops[m.group(2)])
                done = True
        if not done:
            still_ignored.append(line)
    return alt, model, still_ignored


# ------------------------------------------------------------------ main -----
def check_rule(rule_dir: Path, enums, top_props):
    rego = (rule_dir / "rule.rego").read_text()
    blocks, set_consts = parse_rego(rego)
    helpers: dict[str, list[Block]] = {}
    violations: list[Block] = []
    for b in blocks:
        if b.name == "violation":
            violations.append(b)
        else:
            helpers.setdefault(b.name, []).append(b)
    block_results = []
    for vi, vb in enumerate(violations):
        alts, notes = expand_alternatives(vb.body, helpers, set_consts)
        alt_results = []
        for body in alts:
            alt, model, ignored = extract_alternative(body, enums, top_props)
            res = model.solver.check()
            verdict = "SAT" if res == z3.sat else ("UNSAT" if res == z3.unsat else "UNKNOWN")
            if verdict == "SAT" and not alt.constraints:
                # Nothing was modelled: an empty constraint set is trivially
                # SAT but proves nothing. Report UNKNOWN, never SAT.
                verdict = "UNKNOWN"
            alt_results.append({
                "verdict": verdict,
                "n_constraints": len(alt.constraints),
                "ignored_lines": ignored,
                "notes": notes + model.reasons,
                "model": str(model.solver.model()) if verdict == "SAT" and alt.constraints else None,
            })
        if alt_results and all(a["verdict"] == "UNSAT" for a in alt_results):
            bverdict = "DEAD"
        elif any(a["verdict"] == "SAT" for a in alt_results):
            bverdict = "SAT"
        else:
            bverdict = "UNKNOWN"
        block_results.append({"block": vi, "verdict": bverdict, "alternatives": alt_results})
    if block_results and all(b["verdict"] == "DEAD" for b in block_results):
        verdict = "DEAD"
    elif any(b["verdict"] == "SAT" for b in block_results):
        verdict = "SAT"
    else:
        verdict = "UNKNOWN"
    return {"rule": rule_dir.name, "verdict": verdict, "blocks": block_results}


# ------------------------------------------------------------------ main -----
ROOT = HERE.parent

# 既定の正解検証セット: fail テンプレートで発火が確認できているライフサイクル系。
DEFAULT_SCANS = [(ROOT / "rules" / "s3", "pf-s3-lifecycle-*")]
SAMPLE_SCANS = [(HERE / "satisfiability-samples", "pf-synthetic-*")]

# --self-test の期待値。SAT は過大近似の上の判定なので、ライフサイクル系は
# 「DEAD でないこと」に加えて内訳（SAT 13 / UNKNOWN 1）まで固定する。
# UNKNOWN の 1 件は pf-s3-lifecycle-date-midnight-utc: 条件の本体が文字列
# サフィックス検査（endswith）で、抜き出し対象が 1 つも無いため。
EXPECTED_LIFECYCLE = {"SAT": 13, "UNKNOWN": 1, "DEAD": 0}
EXPECTED_UNKNOWN = {"pf-s3-lifecycle-date-midnight-utc"}


def run_scans(scans):
    enums, top_props, source = load_enums()
    results = []
    for parent, pattern in scans:
        for d in sorted(globmod.glob(str(Path(parent) / pattern))):
            d = Path(d)
            if (d / "rule.rego").exists():
                r = check_rule(d, enums, top_props)
                r["dir"] = str(d)
                results.append(r)
    return results, source


def self_test() -> int:
    if z3 is None:
        print("satisfiability-scan --self-test: z3-solver is not installed "
              "(python3 -m pip install z3-solver)", file=sys.stderr)
        return 1
    results, _source = run_scans(DEFAULT_SCANS + SAMPLE_SCANS)
    by_name = {r["rule"]: r["verdict"] for r in results}
    failures: list[str] = []

    lifecycle = {k: v for k, v in by_name.items() if k.startswith("pf-s3-lifecycle-")}
    if len(lifecycle) != 14:
        failures.append(f"expected 14 lifecycle rules, got {len(lifecycle)}")
    counts = {v: sum(1 for x in lifecycle.values() if x == v) for v in ("SAT", "UNKNOWN", "DEAD")}
    if counts != EXPECTED_LIFECYCLE:
        failures.append(f"lifecycle verdicts {counts}, expected {EXPECTED_LIFECYCLE}")
    unknown = {k for k, v in lifecycle.items() if v == "UNKNOWN"}
    if unknown != EXPECTED_UNKNOWN:
        failures.append(f"lifecycle UNKNOWN set {sorted(unknown)}, expected {sorted(EXPECTED_UNKNOWN)}")
    for name, verdict in sorted(by_name.items()):
        if name.startswith("pf-synthetic-dead-") and verdict != "DEAD":
            failures.append(f"MISS: {name} expected DEAD, got {verdict}")
    if by_name.get("pf-synthetic-live-control") != "SAT":
        failures.append(f"pf-synthetic-live-control expected SAT, got {by_name.get('pf-synthetic-live-control')}")

    if failures:
        print("satisfiability-scan --self-test FAILED:")
        for f in failures:
            print(" -", f)
        return 1
    print(f"satisfiability-scan --self-test OK: lifecycle {counts} "
          f"(UNKNOWN = {sorted(EXPECTED_UNKNOWN)}), synthetic dead 4/4 DEAD, live control SAT")
    return 0


def main():
    ap = argparse.ArgumentParser(description="dead-rule (satisfiability) scan for cdk-preflight rules")
    ap.add_argument("--scan", action="append", default=[],
                    help="parent dir to scan (repeatable, paired with --glob)")
    ap.add_argument("--glob", action="append", default=[],
                    help="glob for rule dirs under the corresponding --scan")
    ap.add_argument("--samples", action="store_true",
                    help="also scan the bundled synthetic samples")
    ap.add_argument("--out", default=str(ROOT / "bench" / "out" / "satisfiability.jsonl"))
    ap.add_argument("--self-test", action="store_true",
                    help="run the ground-truth assertions and exit with their result")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if z3 is None:
        # redundancy-scan がエンジンを解決できないときに倣い、報告系は落とさない。
        print("satisfiability-scan: z3-solver is not installed; skipping "
              "(python3 -m pip install z3-solver)", file=sys.stderr)
        return 0
    if len(args.scan) != len(args.glob):
        ap.error("--scan and --glob must be given in pairs")
    scans = list(zip(args.scan, args.glob)) if args.scan else list(DEFAULT_SCANS)
    if args.samples:
        scans += SAMPLE_SCANS
    results, source = run_scans(scans)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w") as fh:
        for r in results:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    for r in results:
        n_ign = sum(len(a["ignored_lines"]) for b in r["blocks"] for a in b["alternatives"])
        print(f"{r['verdict']:8s} {r['rule']}  (blocks={len(r['blocks'])}, ignored_lines={n_ign})")
    dead = [r["rule"] for r in results if r["verdict"] == "DEAD"]
    print(f"\ntotal={len(results)} dead={len(dead)} {dead}")
    print(f"enum source: {source}")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
