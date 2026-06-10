"""Sigma Rule Manager - a desktop GUI to read, create, edit, delete and run
Sigma detection rules against Sysmon logs.

Left: the rule list. Right: a readable summary + an editable YAML pane.
Bottom: results from running rules against the logs in test-data/.
The matching engine is reused from evaluate.py so the GUI and CLI agree.
"""

from __future__ import annotations

import datetime
import glob
import os
import re
import uuid
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk
import yaml

from evaluate import describe_event, load_events, rule_matches
from sigma_convert import TARGETS, convert

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BASE = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = os.path.join(BASE, "rules")

_LEVEL_COLOR = {
    "critical": "#ff5c5c", "high": "#ff7a5c", "medium": "#ffcf5c",
    "low": "#8fd14f", "informational": "#5cc8ff",
}

TEMPLATE = """title: New Rule
id: {id}
status: experimental
description: >
  Describe what this rule detects and why it matters.
references:
  - https://attack.mitre.org/techniques/T1059/
author: Armi Fahim
date: {date}
tags:
  - attack.execution
  - attack.t1059
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\example.exe'
  condition: selection
falsepositives:
  - Describe benign cases that could trigger this
level: medium
"""


def slugify(title: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")
    return s or "rule"


class SigmaManager(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Sigma Rule Manager")
        self.geometry("1180x780")
        self.minsize(900, 620)

        self.current_file: str | None = None  # None = unsaved new rule
        self.rule_index: dict[str, str] = {}  # tree item id -> file path
        self.log_source = os.path.join(BASE, "test-data")  # file or folder

        self._build_layout()
        self._refresh_rule_list()
        self._update_log_label()

    # -- layout ---------------------------------------------------------------

    def _build_layout(self) -> None:
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Toolbar
        bar = ctk.CTkFrame(self)
        bar.grid(row=0, column=0, columnspan=2, sticky="ew", padx=12, pady=(12, 6))
        bar.grid_columnconfigure(6, weight=1)
        ctk.CTkButton(bar, text="+ New", width=80, command=self._new_rule).grid(row=0, column=0, padx=(10, 4), pady=8)
        ctk.CTkButton(bar, text="Save", width=80, command=self._save_rule).grid(row=0, column=1, padx=4)
        ctk.CTkButton(bar, text="Delete", width=80, fg_color="#7a2b2b", hover_color="#9a3a3a",
                      command=self._delete_rule).grid(row=0, column=2, padx=4)
        ctk.CTkButton(bar, text="Run Selected", width=120, command=self._run_selected).grid(row=0, column=3, padx=(16, 4))
        ctk.CTkButton(bar, text="Run All", width=90, command=self._run_all).grid(row=0, column=4, padx=4)
        self.status_lbl = ctk.CTkLabel(bar, text="Ready.", anchor="e", text_color="#9aa0a6")
        self.status_lbl.grid(row=0, column=6, sticky="e", padx=12)

        # Second toolbar row: log source picker + Sigma-to-SIEM converter
        ctk.CTkLabel(bar, text="Logs:").grid(row=1, column=0, padx=(10, 2), pady=(0, 8))
        self.log_lbl = ctk.CTkLabel(bar, text="", text_color="#5cc8ff")
        self.log_lbl.grid(row=1, column=1, padx=2, pady=(0, 8), sticky="w")
        ctk.CTkButton(bar, text="File", width=56, command=self._pick_log_file).grid(row=1, column=2, padx=2, pady=(0, 8))
        ctk.CTkButton(bar, text="Folder", width=64, command=self._pick_log_folder).grid(row=1, column=3, padx=2, pady=(0, 8))
        ctk.CTkButton(bar, text="reset", width=56, fg_color="#3a3a3a", hover_color="#4a4a4a",
                      command=self._reset_logs).grid(row=1, column=4, padx=2, pady=(0, 8))
        conv = ctk.CTkFrame(bar, fg_color="transparent")
        conv.grid(row=1, column=6, sticky="e", padx=8, pady=(0, 8))
        ctk.CTkLabel(conv, text="Convert to:").grid(row=0, column=0, padx=(0, 4))
        self.target_var = ctk.StringVar(value=list(TARGETS)[0])
        ctk.CTkOptionMenu(conv, values=list(TARGETS), variable=self.target_var, width=150).grid(row=0, column=1, padx=4)
        ctk.CTkButton(conv, text="Convert", width=90, command=self._convert).grid(row=0, column=2, padx=(4, 0))

        # Left: rule list
        left = ctk.CTkFrame(self)
        left.grid(row=1, column=0, sticky="nsew", padx=(12, 6), pady=6)
        left.grid_rowconfigure(1, weight=1)
        left.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(left, text="Rules", font=ctk.CTkFont(size=14, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=10, pady=(8, 2))
        self._style_tree()
        self.tree = ttk.Treeview(left, columns=("title", "level"), show="headings",
                                 style="Sig.Treeview", height=20)
        self.tree.heading("title", text="Title")
        self.tree.heading("level", text="Level")
        self.tree.column("title", width=230)
        self.tree.column("level", width=90, anchor="center")
        for lvl, color in _LEVEL_COLOR.items():
            self.tree.tag_configure(lvl, foreground=color)
        self.tree.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        # Right: details + editor
        right = ctk.CTkFrame(self)
        right.grid(row=1, column=1, sticky="nsew", padx=(6, 12), pady=6)
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(3, weight=1)
        right.grid_rowconfigure(5, weight=1)

        ctk.CTkLabel(right, text="Details", font=ctk.CTkFont(size=13, weight="bold")).grid(
            row=0, column=0, sticky="w", padx=12, pady=(8, 0))
        self.details = ctk.CTkTextbox(right, height=150, wrap="word")
        self.details.grid(row=1, column=0, sticky="ew", padx=12, pady=(2, 8))
        self.details.configure(state="disabled")

        ctk.CTkLabel(right, text="Rule (YAML) - edit here", font=ctk.CTkFont(size=13, weight="bold")).grid(
            row=2, column=0, sticky="w", padx=12, pady=(0, 0))
        self.editor = ctk.CTkTextbox(right, wrap="none", font=ctk.CTkFont(family="Consolas", size=12))
        self.editor.grid(row=3, column=0, sticky="nsew", padx=12, pady=(2, 8))

        ctk.CTkLabel(right, text="Results", font=ctk.CTkFont(size=13, weight="bold")).grid(
            row=4, column=0, sticky="w", padx=12, pady=(0, 0))
        self.results = ctk.CTkTextbox(right, wrap="none", font=ctk.CTkFont(family="Consolas", size=12))
        self.results.grid(row=5, column=0, sticky="nsew", padx=12, pady=(2, 12))

    def _style_tree(self) -> None:
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Sig.Treeview", background="#1f1f1f", fieldbackground="#1f1f1f",
                        foreground="#e0e0e0", rowheight=26, borderwidth=0)
        style.configure("Sig.Treeview.Heading", background="#2b2b2b", foreground="#cfd2d6", relief="flat")
        style.map("Sig.Treeview", background=[("selected", "#2f5d8a")])

    # -- rule list ------------------------------------------------------------

    def _refresh_rule_list(self, select_path: str | None = None) -> None:
        self.tree.delete(*self.tree.get_children())
        self.rule_index.clear()
        for path in sorted(glob.glob(os.path.join(RULES_DIR, "*.yml"))):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    rule = yaml.safe_load(fh) or {}
            except Exception:
                rule = {"title": os.path.basename(path), "level": "?"}
            level = str(rule.get("level", "?"))
            item = self.tree.insert("", "end", values=(rule.get("title", os.path.basename(path)), level),
                                    tags=(level,))
            self.rule_index[item] = path
        self._set_status(f"{len(self.rule_index)} rule(s) loaded.")
        if select_path:
            for item, p in self.rule_index.items():
                if os.path.abspath(p) == os.path.abspath(select_path):
                    self.tree.selection_set(item)
                    self.tree.see(item)
                    break

    def _on_select(self, _evt=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        path = self.rule_index.get(sel[0])
        if not path:
            return
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        self.current_file = path
        self._set_editor(text)
        self._update_details(text)

    # -- details --------------------------------------------------------------

    def _update_details(self, yaml_text: str) -> None:
        try:
            rule = yaml.safe_load(yaml_text) or {}
        except Exception as exc:
            self._set_details(f"(YAML not valid yet: {exc})")
            return
        tags = ", ".join(t.replace("attack.", "") for t in rule.get("tags", []))
        refs = "\n  ".join(rule.get("references", []) or [])
        fps = "\n  ".join(rule.get("falsepositives", []) or [])
        desc = " ".join(str(rule.get("description", "")).split())
        lines = [
            f"Title : {rule.get('title','')}",
            f"Level : {rule.get('level','')}",
            f"MITRE : {tags}",
            "",
            f"Description:\n  {desc}",
        ]
        if refs:
            lines.append(f"References:\n  {refs}")
        if fps:
            lines.append(f"False positives:\n  {fps}")
        self._set_details("\n".join(lines))

    # -- actions --------------------------------------------------------------

    def _new_rule(self) -> None:
        self.current_file = None
        self.tree.selection_remove(self.tree.selection())
        text = TEMPLATE.format(id=str(uuid.uuid4()), date=datetime.date.today().strftime("%Y/%m/%d"))
        self._set_editor(text)
        self._update_details(text)
        self._set_status("New rule - edit, then Save.")

    def _save_rule(self) -> None:
        text = self.editor.get("1.0", "end-1c")
        try:
            rule = yaml.safe_load(text)
            assert isinstance(rule, dict) and rule.get("title"), "rule needs at least a title"
        except Exception as exc:
            self._set_status(f"Not saved - invalid rule: {exc}", error=True)
            return
        path = self.current_file
        if path is None:
            path = os.path.join(RULES_DIR, slugify(rule["title"]) + ".yml")
            if os.path.exists(path):
                path = os.path.join(RULES_DIR, slugify(rule["title"]) + "_" + uuid.uuid4().hex[:6] + ".yml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
        self.current_file = path
        self._update_details(text)
        self._refresh_rule_list(select_path=path)
        self._set_status(f"Saved {os.path.basename(path)}")

    def _delete_rule(self) -> None:
        if not self.current_file or not os.path.exists(self.current_file):
            self._set_status("Nothing to delete (save first or pick a rule).", error=True)
            return
        name = os.path.basename(self.current_file)
        if not messagebox.askyesno("Delete rule", f"Delete {name}? This removes the file."):
            return
        os.remove(self.current_file)
        self.current_file = None
        self._set_editor("")
        self._set_details("")
        self._refresh_rule_list()
        self._set_status(f"Deleted {name}")

    def _run_selected(self) -> None:
        text = self.editor.get("1.0", "end-1c").strip()
        if not text:
            self._set_status("Pick a rule from the list first, then Run Selected.", error=True)
            return
        try:
            rule = yaml.safe_load(text)
            assert isinstance(rule, dict) and "detection" in rule
        except Exception as exc:
            self._set_status(f"Can't run - invalid rule: {exc}", error=True)
            return
        events, log_files = self._load_events()
        hits = [e for e in events if rule_matches(e, rule["detection"])]
        out = [f"Rule: {rule.get('title','(untitled)')}   [level: {rule.get('level','?')}]",
               f"Matched {len(hits)} / {len(events)} events "
               f"(from {len(log_files)} log file(s))", ""]
        for e in hits[:100]:
            out.append(f"  {e.get('UtcTime','')}  {describe_event(e)}")
        if len(hits) > 100:
            out.append(f"  ... and {len(hits)-100} more")
        self._set_results("\n".join(out))
        self._set_status(f"Ran rule - {len(hits)} match(es).")

    def _run_all(self) -> None:
        events, log_files = self._load_events()
        out = [f"Loaded {len(events)} events from {len(log_files)} log file(s)", "",
               f"{'RULE':40} {'LEVEL':14} {'HITS':>5}", "-" * 62]
        total = 0
        for path in sorted(glob.glob(os.path.join(RULES_DIR, "*.yml"))):
            with open(path, "r", encoding="utf-8") as fh:
                rule = yaml.safe_load(fh) or {}
            det = rule.get("detection", {})
            hits = sum(1 for e in events if rule_matches(e, det))
            total += hits
            out.append(f"{str(rule.get('title',''))[:38]:40} {str(rule.get('level','?')):14} {hits:>5}")
        out += ["-" * 62, f"{'TOTAL':40} {'':14} {total:>5}"]
        self._set_results("\n".join(out))
        self._set_status("Ran all rules.")

    # -- log source + convert -------------------------------------------------

    def _load_events(self) -> tuple[list[dict], list[str]]:
        src = self.log_source
        if os.path.isdir(src):
            files = sorted(glob.glob(os.path.join(src, "**", "*.log"), recursive=True))
        elif os.path.isfile(src):
            files = [src]
        else:
            files = []
        events: list[dict] = []
        for f in files:
            events.extend(load_events(f))
        return events, files

    def _update_log_label(self) -> None:
        src = self.log_source
        if os.path.abspath(src) == os.path.abspath(os.path.join(BASE, "test-data")):
            self.log_lbl.configure(text="test-data (all)")
        elif os.path.isdir(src):
            self.log_lbl.configure(text=os.path.basename(src) + "\\ (folder)")
        else:
            self.log_lbl.configure(text=os.path.basename(src))

    def _pick_log_file(self) -> None:
        path = filedialog.askopenfilename(title="Pick a log file",
                                          filetypes=[("Logs", "*.log *.txt"), ("All", "*.*")])
        if path:
            self.log_source = path
            self._update_log_label()
            self._set_status(f"Logs: {os.path.basename(path)}")

    def _pick_log_folder(self) -> None:
        path = filedialog.askdirectory(title="Pick a folder of logs")
        if path:
            self.log_source = path
            self._update_log_label()
            self._set_status(f"Logs: {os.path.basename(path)}\\")

    def _reset_logs(self) -> None:
        self.log_source = os.path.join(BASE, "test-data")
        self._update_log_label()
        self._set_status("Logs reset to test-data.")

    def _convert(self) -> None:
        text = self.editor.get("1.0", "end-1c").strip()
        if not text:
            self._set_status("Pick a rule from the list first, then Convert.", error=True)
            return
        try:
            rule = yaml.safe_load(text)
            assert isinstance(rule, dict) and "detection" in rule
        except Exception as exc:
            self._set_status(f"Can't convert - invalid rule: {exc}", error=True)
            return
        label = self.target_var.get()
        query = convert(rule["detection"], TARGETS[label])
        out = [
            f"# {rule.get('title','(untitled)')}  ->  {label}",
            "# (simplified converter for this repo's rule subset;",
            "#  use `sigma convert` / pySigma for the full spec)",
            "",
            query,
        ]
        self._set_results("\n".join(out))
        self._set_status(f"Converted to {label}.")

    # -- helpers --------------------------------------------------------------

    def _set_editor(self, text: str) -> None:
        self.editor.delete("1.0", "end")
        self.editor.insert("1.0", text)

    def _set_details(self, text: str) -> None:
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", text)
        self.details.configure(state="disabled")

    def _set_results(self, text: str) -> None:
        self.results.delete("1.0", "end")
        self.results.insert("1.0", text)

    def _set_status(self, text: str, error: bool = False) -> None:
        self.status_lbl.configure(text=text, text_color="#ff5c5c" if error else "#9aa0a6")


def main() -> None:
    SigmaManager().mainloop()


if __name__ == "__main__":
    main()
