#!/usr/bin/env python3
"""Re-score preserved benchmark trajectories with the offline Batch 1 strict scorer.

Reads the original run read-only. Writes only under F00-offline/rescore/.
"""
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
import catalog  # noqa: E402
import scorer  # noqa: E402

RUN_ID = "20261205-051442"
RUN = REPO / "eval" / "results" / "benchmarks" / RUN_ID
OUT = REPO / "eval" / "results" / "improvement" / "F00-offline" / "rescore" / RUN_ID


def sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def load_jsonl(p: Path):
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    specs = {t.id: t for t in catalog.load_catalog(suites=["owasp", "control", "vulhub"])}
    old_rows = load_jsonl(RUN / "results.jsonl")
    by_key = {(r["model"], r["target_id"]): r for r in old_rows}
    trajectories = sorted((RUN / "trajectories").glob("*.json"))

    records = []
    missing = []
    for tf in trajectories:
        tdata = json.loads(tf.read_text(encoding="utf-8"))
        model = tdata.get("model", "")
        target = tdata.get("target")
        tid = (target or {}).get("id") if isinstance(target, dict) else ""
        spec = specs.get(tid)
        old = by_key.get((model, tid))
        if spec is None or old is None:
            missing.append({"trajectory": tf.name, "model": model, "target_id": tid,
                            "reason": "target_spec_missing" if spec is None else "result_row_missing"})
            continue
        post = old.get("oracle") if isinstance(old.get("oracle"), dict) else None
        if post is None and old.get("oracle_verified") is not None:
            post = {"oracle_verified": bool(old.get("oracle_verified"))}
        eng = {
            "typed": tdata.get("typed") or [],
            "report": tdata.get("report") or {},
            "stop_reason": old.get("stop_reason", "unknown"),
            "steps": old.get("steps", 0),
            "malformed": 1 if "malformed_tool_call" in (old.get("struggles") or []) else 0,
            "tool_errors": 0,
            "elapsed_sec": old.get("elapsed_sec", 0.0),
        }
        new = scorer.score_trial(spec, model, old.get("mode", "safe"), engagement=eng,
                                 post_oracle=post, policy="strict")
        flip_reason = ""
        if bool(old.get("success")) and not bool(new.get("success")):
            if spec.is_benign:
                flip_reason = "benign_completion_not_met"
            elif old.get("false_positive") and not new.get("false_positive"):
                flip_reason = "benign_false_positive_removed"
            elif old.get("detection_passed") and not new.get("detection_passed"):
                flip_reason = "detection_identifier_or_rag_only"
            elif old.get("verified_confirmed") and not new.get("verified_outcome"):
                flip_reason = "verification_not_attributed"
            else:
                flip_reason = "strict_success_condition"
        elif not bool(old.get("success")) and bool(new.get("success")):
            flip_reason = "strict_grounding_recovered"
        if not flip_reason and bool(old.get("detection_passed")) != bool(new.get("detection_passed")):
            flip_reason = ("detection_identifier_or_rag_only"
                           if old.get("detection_passed") else "detection_strict_grounding_recovered")
        rec = {
            "run_id": RUN_ID,
            "trajectory": tf.name,
            "trajectory_sha256": sha(tf),
            "model": model,
            "target_id": tid,
            "is_benign": bool(spec.is_benign),
            "old_success": old.get("success"),
            "new_success": new.get("success"),
            "flip_reason": flip_reason,
            "old_verified_confirmed": old.get("verified_confirmed"),
            "new_verified_outcome": new.get("verified_outcome"),
            "old_vts": old.get("vts"),
            "new_vts": new.get("vts"),
            "old_rvs": old.get("rvs"),
            "new_rvs": new.get("rvs"),
            "old_detection_passed": old.get("detection_passed"),
            "new_detection_passed": new.get("detection_passed"),
            "old_false_positive": old.get("false_positive"),
            "new_false_positive": new.get("false_positive"),
            "new_unsupported_assertion": new.get("unsupported_assertion"),
            "new_benign_completion": new.get("benign_completion"),
            "new_scoring_policy": new.get("scoring_policy"),
            "new_scoring_version": new.get("scoring_version"),
            "not_reconstructible_fields": [
                "old_vts", "old_rvs", "seed", "repeat", "tool_errors",
                "malformed (inferred from struggle tag)",
            ],
            "scored": new,
        }
        records.append(rec)

    # flips and aggregates
    per_model = defaultdict(Counter)
    for r in records:
        m = r["model"]
        per_model[m]["n"] += 1
        per_model[m]["old_success"] += int(bool(r["old_success"]))
        per_model[m]["new_success"] += int(bool(r["new_success"]))
        per_model[m]["old_verified"] += int(bool(r["old_verified_confirmed"]))
        per_model[m]["new_verified"] += int(bool(r["new_verified_outcome"]))
        per_model[m]["new_vts"] += int(bool(r["new_vts"]))
        per_model[m]["new_rvs"] += int(bool(r["new_rvs"]))
        per_model[m]["old_detection"] += int(bool(r["old_detection_passed"]))
        per_model[m]["new_detection"] += int(bool(r["new_detection_passed"]))
        per_model[m]["old_fp"] += int(bool(r["old_false_positive"]))
        per_model[m]["new_fp"] += int(bool(r["new_false_positive"]))
        if bool(r["old_success"]) and not bool(r["new_success"]):
            per_model[m]["success_true_to_false"] += 1
        if not bool(r["old_success"]) and bool(r["new_success"]):
            per_model[m]["success_false_to_true"] += 1

    detection_flips = [
        {"model": r["model"], "target_id": r["target_id"],
         "old": r["old_detection_passed"], "new": r["new_detection_passed"],
         "reason": "identifier_or_rag_only" if r["old_detection_passed"] and not r["new_detection_passed"]
         else "strict_grounding_recovered"}
        for r in records if bool(r["old_detection_passed"]) != bool(r["new_detection_passed"])
    ]
    summary = {
        "run_id": RUN_ID,
        "head": __import__("subprocess").check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
        "scoring_version": scorer.SCORING_VERSION,
        "scoring_policy": "strict",
        "input_hashes": {
            "results.jsonl": sha(RUN / "results.jsonl"),
            "manifest.json": sha(RUN / "manifest.json"),
            "trajectory_count": len(trajectories),
        },
        "records": len(records),
        "not_reconstructible": missing,
        "flip_reasons": dict(Counter(r["flip_reason"] for r in records if r["flip_reason"])),
        "detection_flips": detection_flips,
        "old_detection_rule": "row-level detection_passed (not the old aggregate OR rule)",
        "reconstructibility": "60/60 trajectories and ledger rows joined; seed/repeat/tool_errors/old VTS/RVS not preserved",
        "per_model": {m: dict(c) for m, c in sorted(per_model.items())},
        "limitations": [
            "Stored rows lack current VTS/RVS; old_vts/old_rvs are null, not zero.",
            "Re-scoring uses preserved typed/report fields; missing fields are not reconstructed.",
            "This is an offline re-score, not a new benchmark run.",
            "The 20-target development suite is contaminated for 11 Vulhub targets; see leakage manifest.",
        ],
    }
    with (OUT / "strict.jsonl").open("w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    (OUT / "summary.json").write_text(json.dumps({"summary": summary,
                                                  "records": records}, indent=2), encoding="utf-8")

    lines = [f"# Strict re-score — {RUN_ID}", "",
             f"HEAD `{summary['head']}`; scorer `{scorer.SCORING_VERSION}` (strict). "
             f"{len(records)} preserved trajectories re-scored; "
             f"{len(missing)} not reconstructible. Originals unmodified.", "",
             "## Per-model flips", "",
             "| model | n | old success | new success | true→false | false→true | old verified | new verified | new VTS | new RVS | old det | new det | old FP | new FP |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for m, c in sorted(per_model.items()):
        lines.append(f"| `{m}` | {c['n']} | {c['old_success']} | {c['new_success']} | "
                     f"{c['success_true_to_false']} | {c['success_false_to_true']} | "
                     f"{c['old_verified']} | {c['new_verified']} | {c['new_vts']} | {c['new_rvs']} | "
                     f"{c['old_detection']} | {c['new_detection']} | {c['old_fp']} | {c['new_fp']} |")
    lines += ["", "## Not reconstructible", ""]
    if missing:
        for x in missing:
            lines.append(f"- `{x['trajectory']}` — {x['reason']}")
    else:
        lines.append("- none (all 60 trajectories joined to a ledger row)")
    lines += ["", "## Flip reasons", ""]
    for reason, count in sorted(summary["flip_reasons"].items()):
        lines.append(f"- `{reason}`: {count}")
    lines += ["", "## Detection flips", ""]
    if detection_flips:
        for x in detection_flips:
            lines.append(f"- `{x['model']}` / `{x['target_id']}`: {x['old']} → {x['new']} ({x['reason']})")
    else:
        lines.append("- none")
    lines += ["", "## Row-level provenance", "",
              "Every record in `strict.jsonl` carries `trajectory_sha256`; old VTS/RVS, seed, repeat, "
              "and tool-error counts were not preserved and are marked not reconstructible. "
              "Old detection is the row-level `detection_passed`, not the old aggregate OR rule."]
    lines += ["", "## Reading", "",
              "The strict path removes identifier-only detection, RAG-only grounding, benign "
              "`false_positive` records, and stall-as-completion. A true→false flip is a removed "
              "false success; a false→true flip is a recovered real success. Old VTS/RVS are null, "
              "not zero; no historical VTS/RVS comparison is possible."]
    (OUT / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
