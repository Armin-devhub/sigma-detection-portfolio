# Sigma Detection Rule Portfolio

A library of **Sigma detection rules** for common Windows attacker behaviours,
mapped to **MITRE ATT&CK** — with a **desktop app** to read, write, edit, run,
and convert them, plus an evaluator that **runs the rules against real Sysmon
logs** so you can see them fire, not just validate YAML.

Built as part of a SOC analyst / detection-engineering portfolio.

![Sigma Rule Manager](docs/screenshot.png)

```
┌───────────────┐   ┌──────────────┐   ┌────────────────────┐
│ Sysmon logs   │ → │ Sigma rules  │ → │ matches + severity │
│ (EventID 1+10)│   │ (this repo)  │   │ (GUI or evaluate)  │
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
| HackTool - Mimikatz Execution | T1003 | high | Mimikatz command-line arguments (`sekurlsa::`, etc.) |
| LSASS Memory Access | T1003.001 | high | **Behavioural** — any process reading `lsass.exe` memory |

The last two cover **credential dumping (T1003)** two ways: by *signature*
(Mimikatz's command line) and by *behaviour* (reading LSASS memory, EventID 10).
The behavioural one is harder to evade — it fires even if the attacker renames
their tool, because they still have to touch LSASS.

## Desktop app — Sigma Rule Manager

A CustomTkinter GUI (`sigma_manager.py`) to manage the rules without touching a
terminal:

```powershell
python -m sigma_manager
```

- **Read** — pick a rule to see a readable summary (title, level, MITRE, false
  positives) plus its YAML
- **Create / Edit / Delete** — write a new rule from a template, edit the YAML,
  or remove a rule
- **Run** — run the selected rule (or all rules) against your logs and see which
  events matched, color-coded by severity
- **Pick logs** — point it at any log file or folder (defaults to `test-data/`)
- **Convert** — turn a rule into a real **Splunk SPL**, **Elastic**, or
  **Sentinel KQL** query, demonstrating Sigma's "write once, run anywhere"

## Testing — rules that actually fire (CLI)

`evaluate.py` is a **lightweight Sigma evaluator** (not a full SIEM). It parses
Sysmon process-creation (EventID 1) and process-access (EventID 10) events from
the logs in `test-data/` and matches each rule's detection logic against them.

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

## Converting rules to SIEM queries

`sigma_convert.py` is a built-in (simplified) converter used by the GUI's
**Convert** button — one Sigma rule → Splunk SPL / Elastic / Sentinel KQL. For
the full spec, the official tooling works too (the rules are standard Sigma):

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
├── sigma_manager.py             # desktop GUI (read/create/edit/delete/run/convert)
├── sigma_convert.py             # Sigma -> Splunk/Elastic/Sentinel converter
├── evaluate.py                  # lightweight Sigma evaluator (CLI)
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
