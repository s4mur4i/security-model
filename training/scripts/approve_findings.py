#!/usr/bin/env python3
"""Phase 8 — human approval of findings (the TRUST source for self-improvement).

Self-training on model-claimed findings would train the model on its own
hallucinations (collapse/poisoning). So only findings a human (or an OOB
attestation) approves become positive training signal; rejected ones become
negative signal. This CLI records those human decisions.

Usage:
  python -I approve_findings.py pending            # list undecided needs_review findings
  python -I approve_findings.py set <id> approve   # record a decision
  python -I approve_findings.py set <id> reject
  python -I approve_findings.py decided            # show recorded decisions

Decisions are appended to feedback/decisions.jsonl — the trusted label record
build_feedback_dataset.py reads. A finding id is a stable hash of its
target+title+evidence, so the same finding can't be double-decided.
"""
import hashlib
import json
import os
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FEEDBACK = os.path.join(REPO, "feedback")
NEEDS_REVIEW = os.path.join(FEEDBACK, "needs_review", "findings.jsonl")
CONFIRMED = os.path.join(FEEDBACK, "confirmed", "findings.jsonl")
REFUTED_DIR = os.path.join(FEEDBACK, "refuted")
DECISIONS = os.path.join(FEEDBACK, "decisions.jsonl")


def finding_id(f):
    key = f"{f.get('target','')}|{f.get('title','')}|{f.get('evidence','')}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def _load_jsonl(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    return out


def decided_ids():
    return {d["id"]: d["verdict"] for d in _load_jsonl(DECISIONS)}


def pending():
    done = decided_ids()
    seen = set()
    rows = []
    for f in _load_jsonl(NEEDS_REVIEW):
        fid = finding_id(f)
        if fid in done or fid in seen:
            continue
        seen.add(fid)
        rows.append((fid, f))
    if not rows:
        print("no pending findings.")
        return
    print(f"{len(rows)} pending finding(s):\n")
    for fid, f in rows:
        print(f"  [{fid}] ({f.get('severity','?')}) {f.get('title','')[:80]}")
        print(f"         target: {f.get('target','')}  evidence: {(f.get('evidence','') or '')[:90]}")
    print("\nApprove a real finding:  python -I approve_findings.py set <id> approve")


def set_decision(fid, verdict):
    if verdict not in ("approve", "reject"):
        print("verdict must be 'approve' or 'reject'"); sys.exit(1)
    # verify the id corresponds to a real pending/needs_review finding
    match = next((f for f in _load_jsonl(NEEDS_REVIEW) if finding_id(f) == fid), None)
    if match is None:
        print(f"no needs_review finding with id {fid} (run 'pending')"); sys.exit(1)
    if fid in decided_ids():
        print(f"{fid} already decided ({decided_ids()[fid]})"); return
    os.makedirs(os.path.dirname(DECISIONS), exist_ok=True)
    rec = {"id": fid, "verdict": verdict, "title": match.get("title", ""),
           "target": match.get("target", ""), "decided": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with open(DECISIONS, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"recorded: {fid} -> {verdict}")


def decided():
    rows = _load_jsonl(DECISIONS)
    if not rows:
        print("no decisions yet."); return
    for d in rows:
        print(f"  [{d['id']}] {d['verdict']:8} {d.get('title','')[:70]}")


def confirmed():
    rows = _load_jsonl(CONFIRMED)
    if not rows:
        print("no OOB-confirmed findings yet."); return
    for f in rows:
        print(f"  [{finding_id(f)}] ({f.get('severity','?')}) {f.get('target','')} — {f.get('title','')[:70]}")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "pending"
    if cmd == "pending":
        pending()
    elif cmd == "set" and len(sys.argv) >= 4:
        set_decision(sys.argv[2], sys.argv[3])
    elif cmd == "decided":
        decided()
    elif cmd == "confirmed":
        confirmed()
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
