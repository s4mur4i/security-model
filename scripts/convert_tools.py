#!/usr/bin/env python3
"""Security tool docs -> instruction/output JSONL (task -> command/explanation).

Usage: python -I convert_tools.py <tools_dir> <out.jsonl>
Sources under tools_dir:
  nuclei-templates/**/*.yaml  -> "detect <name>" -> matcher summary + CVE/severity
  metasploit/modules/**/*.rb  -> "what does msf module X do" -> name + description
  nmap/nmap-man.txt           -> kept whole as a reference completion (one example)

These are the highest-signal examples for an agent that runs tools, so they get
their own converter. YAML/Ruby are parsed leniently; unparseable files skipped.
"""
import glob
import os
import re
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jsonl_lib import ExampleWriter  # noqa: E402

MSF_NAME = re.compile(r"'Name'\s*=>\s*'([^']+)'")
MSF_DESC = re.compile(r"'Description'\s*=>\s*%q\{(.+?)\}", re.DOTALL)


def convert_nuclei(tools_dir, w):
    for path in glob.glob(os.path.join(tools_dir, "nuclei-templates", "**", "*.yaml"),
                          recursive=True):
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                doc = yaml.safe_load(fh)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        info = doc.get("info") or {}
        name = info.get("name")
        desc = (info.get("description") or "").strip()
        if not name or not desc:
            continue
        cls = info.get("classification") or {}
        sev = info.get("severity", "")
        cve = cls.get("cve-id")
        remediation = (info.get("remediation") or "").strip()

        parts = [desc]
        meta = []
        if sev:
            meta.append(f"Severity: {sev}")
        if cve:
            meta.append(f"CVE: {cve}")
        if cls.get("cvss-score"):
            meta.append(f"CVSS: {cls['cvss-score']}")
        if meta:
            parts.append(" | ".join(meta))
        if remediation:
            parts.append(f"Remediation: {remediation}")
        parts.append(f"Nuclei template id: {doc.get('id','')}")
        w.add(f"How can I detect '{name}' with nuclei, and what is the risk?",
              "\n\n".join(parts))


def convert_metasploit(tools_dir, w):
    for path in glob.glob(os.path.join(tools_dir, "metasploit", "modules", "**", "*.rb"),
                          recursive=True):
        try:
            src = open(path, errors="ignore").read()
        except Exception:
            continue
        nm = MSF_NAME.search(src)
        dm = MSF_DESC.search(src)
        if not nm or not dm:
            continue
        name = nm.group(1).strip()
        desc = " ".join(dm.group(1).split()).strip()
        # module path relative to modules/ gives the msfconsole 'use' target
        rel = path.replace("\\", "/").split("metasploit/modules/", 1)[-1][:-3]
        w.add(f"What does the Metasploit module '{name}' do?",
              f"{desc}\n\nModule path: {rel}")


def convert_nmap(tools_dir, w):
    man = os.path.join(tools_dir, "nmap", "nmap-man.txt")
    if os.path.exists(man):
        text = open(man, errors="ignore").read().strip()
        if text:
            w.add("Summarize the nmap reference manual: scan types, key options, and NSE usage.",
                  text[:16000])


def main():
    tools_dir, out = sys.argv[1], sys.argv[2]
    w = ExampleWriter(out, "tools")
    if w.skip():
        return
    convert_nuclei(tools_dir, w)
    convert_metasploit(tools_dir, w)
    convert_nmap(tools_dir, w)
    w.close()


if __name__ == "__main__":
    main()
