#!/usr/bin/env python3
"""MITRE ATT&CK STIX -> instruction/output JSONL.

Usage: python -I convert_mitre.py <raw_dir> <out.jsonl>
  raw_dir holds enterprise-attack.json (STIX bundle).

Builds one example per technique (attack-pattern), joining its tactics and the
mitigations (course-of-action) linked to it via STIX 'mitigates' relationships.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from jsonl_lib import ExampleWriter  # noqa: E402


def mitre_id(obj):
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def main():
    raw, out = sys.argv[1], sys.argv[2]
    w = ExampleWriter(out, "mitre")
    if w.skip():
        return
    bundle = json.load(open(os.path.join(raw, "enterprise-attack.json")))
    objs = bundle["objects"]
    by_id = {o["id"]: o for o in objs}

    # technique id -> list of mitigation objects (via 'mitigates' relationships)
    mitigations = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "mitigates":
            tgt = o.get("target_ref", "")
            src = by_id.get(o.get("source_ref", ""))
            if tgt.startswith("attack-pattern--") and src:
                mitigations.setdefault(tgt, []).append(src)

    for o in objs:
        if o.get("type") != "attack-pattern":
            continue
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        name = o.get("name", "")
        tid = mitre_id(o)
        desc = o.get("description", "")
        if not name or not desc:
            continue
        tactics = [p.get("phase_name", "").replace("-", " ")
                   for p in o.get("kill_chain_phases", [])]
        platforms = o.get("x_mitre_platforms", [])
        mits = mitigations.get(o["id"], [])

        parts = [f"{name} ({tid})" if tid else name, "", desc.strip()]
        if tactics:
            parts += ["", f"Tactics: {', '.join(tactics)}"]
        if platforms:
            parts += [f"Platforms: {', '.join(platforms)}"]
        if mits:
            parts += ["", "Mitigations:"]
            for m in mits:
                mdesc = (m.get("description") or "").strip().split("\n")[0]
                parts.append(f"- {m.get('name','')}: {mdesc}")
        output = "\n".join(parts).strip()

        instr = f"Explain the MITRE ATT&CK technique {name}"
        if tid:
            instr += f" ({tid})"
        instr += " and how to detect or mitigate it."
        w.add(instr, output)

    w.close()


if __name__ == "__main__":
    main()
