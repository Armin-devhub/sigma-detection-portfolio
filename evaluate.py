"""Run the Sigma rules in rules/ against the Sysmon logs in test-data/.

This is a lightweight Sigma evaluator (not a full SIEM): it parses Sysmon
process-creation events from the exported text logs, then matches each rule's
detection logic against them - so you can see your rules actually fire on real
data instead of just validating YAML.

Supported Sigma subset: named selection blocks of `field[|modifier]: value|list`
with modifiers contains / startswith / endswith / all, and boolean conditions
(and / or / not / parens, plus "N of ..." / "all of ...").
"""

from __future__ import annotations

import glob
import os
import re
import sys

import yaml

# --- Sysmon event parsing ----------------------------------------------------

# Fields Sysmon writes. EventID 1 = process creation; EventID 10 = process
# access (one process opening another - e.g. reading lsass.exe memory).
SYSMON_FIELDS = [
    # EventID 1 (process creation)
    "RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "FileVersion",
    "Description", "Product", "Company", "OriginalFileName", "CommandLine",
    "CurrentDirectory", "User", "LogonGuid", "LogonId", "TerminalSessionId",
    "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId",
    "ParentImage", "ParentCommandLine", "ParentUser",
    # EventID 10 (process access)
    "SourceProcessGUID", "SourceProcessId", "SourceThreadId", "SourceImage",
    "TargetProcessGUID", "TargetProcessId", "TargetImage", "GrantedAccess",
    "CallTrace", "SourceUser", "TargetUser",
]
_ALT = "|".join(re.escape(f) for f in sorted(SYSMON_FIELDS, key=len, reverse=True))
_FIELD_RE = re.compile(rf"({_ALT}):\s+(.*?)(?=\s+(?:{_ALT}):\s+|$)")


def parse_event(line: str) -> dict:
    return {m.group(1): m.group(2).strip() for m in _FIELD_RE.finditer(line)}


def describe_event(e: dict) -> str:
    """Short human description, for either event type."""
    if "Image" in e:
        cmd = e.get("CommandLine", "")
        return e["Image"] + ("  " + cmd[:90] if cmd else "")
    if "TargetImage" in e:
        return (f"{e.get('SourceImage','?')} -> {e.get('TargetImage','?')} "
                f"(access {e.get('GrantedAccess','')})")
    return str(e)[:90]


def load_events(path: str) -> list[dict]:
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.lstrip("﻿").rstrip("\n")
            if line.strip():
                ev = parse_event(line)
                # keep process-creation (Image) and process-access (TargetImage)
                if "Image" in ev or "TargetImage" in ev:
                    events.append(ev)
    return events


# --- Sigma matching ----------------------------------------------------------

def _match_value(event_val: str, expected, modifier: str) -> bool:
    ev = event_val.lower()
    candidates = expected if isinstance(expected, list) else [expected]
    results = []
    for c in candidates:
        c = str(c).lower()
        if modifier == "contains":
            results.append(c in ev)
        elif modifier == "startswith":
            results.append(ev.startswith(c))
        elif modifier == "endswith":
            results.append(ev.endswith(c))
        else:
            results.append(ev == c)
    return all(results) if isinstance(expected, list) and modifier == "all" else any(results)


def _match_block(event: dict, block: dict) -> bool:
    # case-insensitive field lookup
    lower = {k.lower(): v for k, v in event.items()}
    for key, expected in block.items():
        field, _, mods = key.partition("|")
        mod_parts = mods.split("|") if mods else []
        is_all = "all" in mod_parts
        op = next((m for m in mod_parts if m in ("contains", "startswith", "endswith")), "")
        val = lower.get(field.lower())
        if val is None:
            return False
        expected_for_all = expected if (is_all and isinstance(expected, list)) else expected
        mod = "all" if (is_all and isinstance(expected, list)) else op
        if mod == "all":
            # every candidate must match under op (default contains for |all|contains)
            ev = val.lower()
            sub = op or "contains"
            ok = all(_match_value(val, [c], sub) for c in expected)
            if not ok:
                return False
        else:
            if not _match_value(val, expected, op):
                return False
    return True


_SAFE = re.compile(r"^[\w\s()]+$")


def _expand_condition(cond: str, names: list[str]) -> str:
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


def rule_matches(event: dict, detection: dict) -> bool:
    blocks = {k: v for k, v in detection.items() if k != "condition"}
    truth = {name: _match_block(event, blk) for name, blk in blocks.items()}
    cond = _expand_condition(str(detection.get("condition", "")).strip(), list(blocks))
    if not _SAFE.match(cond):
        return False
    try:
        return bool(eval(cond, {"__builtins__": {}}, truth))  # noqa: S307 (trusted rules)
    except Exception:
        return False


# --- runner ------------------------------------------------------------------

def collect_events(base: str | None = None) -> tuple[list[dict], list[str]]:
    """Load all process events from test-data/. Returns (events, log_files)."""
    base = base or os.path.dirname(os.path.abspath(__file__))
    log_files = sorted(glob.glob(os.path.join(base, "test-data", "**", "*.log"), recursive=True))
    events: list[dict] = []
    for lf in log_files:
        events.extend(load_events(lf))
    return events, log_files


def main() -> int:
    base = os.path.dirname(os.path.abspath(__file__))
    rule_files = sorted(glob.glob(os.path.join(base, "rules", "*.yml")))
    events, log_files = collect_events(base)
    print(f"Loaded {len(events)} process events from {len(log_files)} log file(s)\n")

    print(f"{'RULE':42} {'LEVEL':14} {'HITS':>5}")
    print("-" * 64)
    total_hits = 0
    examples: list[tuple[str, str]] = []
    for rf in rule_files:
        with open(rf, "r", encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
        det = rule.get("detection", {})
        hits = [e for e in events if rule_matches(e, det)]
        total_hits += len(hits)
        title = rule.get("title", os.path.basename(rf))[:40]
        print(f"{title:42} {rule.get('level','?'):14} {len(hits):>5}")
        for e in hits[:1]:
            examples.append((rule.get("title", ""), describe_event(e)))

    print("-" * 64)
    print(f"{'TOTAL':42} {'':14} {total_hits:>5}\n")

    if examples:
        print("Example matches:")
        for title, ex in examples:
            print(f"  [{title}]\n    {ex}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
