"""A lightweight Sigma -> SIEM query converter (for the supported rule subset).

Demonstrates the "write once, run anywhere" idea: one Sigma rule becomes a
Splunk SPL, Elasticsearch (Lucene), or Microsoft Sentinel (KQL) query.

This is a teaching converter for the field/condition subset used in this repo -
for production use the official `sigma convert` (pySigma) which supports the
full spec and many more backends.
"""

from __future__ import annotations

import re

# display name -> internal target key
TARGETS = {
    "Splunk SPL": "splunk",
    "Elastic (Lucene)": "elastic",
    "Sentinel KQL": "kql",
}

_AND = {"splunk": " AND ", "elastic": " AND ", "kql": " and "}
_OR = {"splunk": " OR ", "elastic": " OR ", "kql": " or "}


def _wild(value: str, modifier: str) -> str:
    v = str(value)
    if modifier == "contains":
        return f"*{v}*"
    if modifier == "startswith":
        return f"{v}*"
    if modifier == "endswith":
        return f"*{v}"
    return v


def _field_expr(field: str, modifier: str, value, target: str) -> str:
    values = value if isinstance(value, list) else [value]
    parts = []
    for v in values:
        if target == "splunk":
            parts.append(f'{field}="{_wild(v, modifier)}"')
        elif target == "elastic":
            parts.append(f"{field}:{_wild(v, modifier)}")
        else:  # kql
            if modifier in ("contains", "startswith", "endswith"):
                parts.append(f'{field} {modifier} "{v}"')
            else:
                parts.append(f'{field} == "{v}"')
    expr = _OR[target].join(parts)
    return f"({expr})" if len(parts) > 1 else expr


def _block_expr(block: dict, target: str) -> str:
    conds = []
    for key, value in block.items():
        field, _, mods = key.partition("|")
        mod_parts = mods.split("|") if mods else []
        op = next((m for m in mod_parts if m in ("contains", "startswith", "endswith")), "")
        if "all" in mod_parts and isinstance(value, list):
            sub = [_field_expr(field, op, v, target) for v in value]
            conds.append("(" + _AND[target].join(sub) + ")")
        else:
            conds.append(_field_expr(field, op, value, target))
    return _AND[target].join(conds)


def _expand(cond: str, names: list[str]) -> str:
    def repl(m):
        qty, sel = m.group(1), m.group(2)
        if sel == "them":
            chosen = list(names)
        elif sel.endswith("*"):
            chosen = [n for n in names if n.startswith(sel[:-1])]
        else:
            chosen = [n for n in names if n == sel]
        if not chosen:
            return "False"
        joiner = " and " if qty == "all" else " or "
        return "(" + joiner.join(chosen) + ")"

    return re.sub(r"\b(all|\d+)\s+of\s+(them|[A-Za-z0-9_]+\*?)", repl, cond)


_PREFIX = {
    "splunk": 'source="*Sysmon*" EventCode=1 ',
    "elastic": "event.code:1 AND ",
    "kql": "Sysmon\n| where ",
}


def convert(detection: dict, target: str = "splunk") -> str:
    """Convert a Sigma detection block to the given target's query language."""
    blocks = {k: v for k, v in detection.items() if k != "condition"}
    exprs = {n: _block_expr(b, target) for n, b in blocks.items()}
    cond = _expand(str(detection.get("condition", "")).strip(), list(blocks))

    out = []
    for tok in re.findall(r"\(|\)|[\w*]+", cond):
        low = tok.lower()
        if low in ("and", "or", "not"):
            out.append({"splunk": low.upper(), "elastic": low.upper(), "kql": low}[target])
        elif tok in ("(", ")"):
            out.append(tok)
        elif tok in exprs:
            out.append("(" + exprs[tok] + ")")
        else:
            out.append(tok)
    return _PREFIX.get(target, "") + " ".join(out)
