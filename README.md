# Sigma Detection Rule Portfolio

A small library of **Sigma detection rules** for common Windows attacker
behaviours, mapped to **MITRE ATT&CK** — plus a lightweight evaluator that
**runs the rules against real Sysmon logs** so you can see them fire, not just
validate YAML.

Built as part of a SOC analyst / detection-engineering portfolio.

```
┌───────────────┐   ┌──────────────┐   ┌────────────────────┐
│ Sysmon logs   │ → │ Sigma rules  │ → │ matches + severity │
│ (EventID 1)   │   │ (this repo)  │   │  (evaluate.py)     │
└───────────────┘   └──────────────┘   └────────────────────┘
```

## The rules

Each rule is a Sigma YAML file in [`rules/`](rules/), with a description,
references, MITRE tags, false-positive notes, and a severity level.

| Rule | MITRE | Level | Detects |
|------|-------|-------|---------|
| PowerShell Execution | T1059.001 | informational | Any PowerShell launch (baseline/building block) |
| Encoded PowerShell Command | T1027, T1059.001 | high | `-enc` / `-EncodedCommand` obfuscated scripts |
| Certutil Download (LOLBin) | T1105 | high | `certutil` abused to download payloads |
| System Discovery / Recon | T1033, T1082, T1016 | low | `whoami` / `systeminfo` / `ipconfig` / `net` recon |
| Execution From Suspicious Path | T1036 | medium | Processes run from Temp / Downloads / AppData |
| Office Application Spawning a Shell | T1566.001, T1059 | high | Word/Excel/Outlook launching cmd/PowerShell (macro chain) |

## Testing — rules that actually fire

`evaluate.py` is a **lightweight Sigma evaluator** (not a full SIEM). It parses
Sysmon process-creation events from the text logs in `test-data/` and matches
each rule's detection logic against them, reporting hits and severity.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python evaluate.py
```

Example output:

```
Loaded 392 process events from 2 log file(s)

RULE                                       LEVEL           HITS
----------------------------------------------------------------
Certutil Download (LOLBin)                 high               1
Execution From Suspicious Path             medium            18
Office Application Spawning a Shell        high               2
Encoded PowerShell Command                 high               7
PowerShell Execution                       informational     19
System Discovery / Recon Commands          low                1
```

The repo ships a **synthetic sample log** (`test-data/sample/`) containing safe,
crafted attacker-style events so the rules demonstrably fire for anyone who
clones it. Real host telemetry is git-ignored.

Supported Sigma subset: named selection blocks of `field[|modifier]: value|list`
(modifiers `contains` / `startswith` / `endswith` / `all`) and boolean
conditions (`and` / `or` / `not`, `N of ...`, `all of ...`). This covers the
rules here; it is a learning tool, not a replacement for a SIEM backend.

## Validating / converting rules (optional)

The rules are standard Sigma, so the official tooling works too:

```powershell
pip install sigma-cli
sigma check rules/                 # validate syntax
sigma convert -t splunk rules/     # convert to Splunk SPL
```

## Project structure

```
sigma-detection-portfolio/
├── rules/                       # the Sigma detection rules (YAML)
├── test-data/
│   ├── sample/                  # synthetic safe demo events (committed)
│   └── sysmon/                  # real host logs (git-ignored)
├── evaluate.py                  # lightweight Sigma evaluator
├── requirements.txt
└── README.md
```

## Notes

- Severity is deliberate: broad rules (PowerShell, recon) are `informational` /
  `low` building blocks; high-fidelity behaviours (encoded commands, Office →
  shell, LOLBin downloads) are `high`. In a SIEM you'd combine the low-level
  ones with correlation rather than alerting on each.
- False-positive notes in each rule reflect that detections need tuning against
  a baseline — the same lesson learned building the companion
  [IOC Enrichment Tool](https://github.com/Armin-devhub/ioc-enrichment-tool).
