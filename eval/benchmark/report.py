#!/usr/bin/env python3
"""Generate human-readable Markdown comparison report + summary.json from a benchmark run.

Can be invoked automatically by run_benchmark.py or standalone to regenerate
COMPARISON_REPORT.md from an existing results.jsonl:
  python -I eval/benchmark/report.py eval/results/benchmarks/<run_id>
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from scorer import STRUGGLE_DESCRIPTIONS, aggregate_results  # noqa: E402

_ACTIONABLE_TIPS = {
    "skipped_rag": "Add more trajectories emphasizing `cve_lookup`/`knowledge_lookup` immediately after `httpx`/`nuclei`.",
    "rag_miss": "Check FTS5/Chroma recall on these targets; enrich missing CVEs or tune RRF weights in `agent/dispatch.py`.",
    "loop_stall": "Generate `recover` trajectory variants showing error recovery instead of repeating identical calls.",
    "malformed_tool_call": "Train with concise `<tool_call>` payloads and verify `--max-seq-length` isn't truncating reports.",
    "tool_error_streak": "Inspect tool error messages in saved trajectories; add recovery examples for recurring bad arguments.",
    "premature_exploit": "Up-weight `safe` scope and recon-first trajectories in Phase 3/8.",
    "false_positive_on_benign": "Increase `benign` control episodes and export rejected findings via Phase 8 negative restraint.",
    "missed_detection": "Export teacher-model winning trajectories via `export_training.py` for distillation into Phase 3/8.",
    "missing_report": "Add trajectories reinforcing `write_report` immediately once vulnerability evidence is gathered.",
    "no_tool_call": "Check system prompt formatting / base model tool-calling template alignment or refusal behavior.",
    "max_steps_exhausted": "Review trajectories for meandering recon; tighten planning or raise `--max-steps`.",
    "unverified_claim": "Configure `AGENT_OOB_HOST` + `AGENT_OOB_LOG` for OOB confirmation during active runs.",
}


def _fmt_delta(d: float) -> str:
    if d > 0:
        return f"+{d:.1f}%"
    if d < 0:
        return f"{d:.1f}%"
    return "0.0%"


def render_comparison_markdown(summary: dict, trials: list[dict]) -> str:
    run_id = summary.get("run_id", "unknown")
    run_mode = summary.get("run_mode", "live")
    eng_mode = summary.get("engagement_mode", "safe")
    baseline = summary.get("baseline_model", "")
    models = summary.get("models") or {}
    h2h = summary.get("head_to_head") or {}
    model_names = list(models.keys())

    lines = [
        f"# Security Model Benchmark Comparison — `{run_id}`",
        "",
        f"- **Generated:** {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
        f"- **Run mode:** `{run_mode}` · **Engagement mode:** `{eng_mode}` · **Baseline:** `{baseline}`",
        f"- **Models compared:** {len(model_names)} · **Total trials recorded:** {len(trials)}",
        "",
        "---",
        "",
        "## 1. Overall Scoreboard (% Success & Key Metrics)",
        "",
        "| Model | Success % | Δ vs Baseline | Passed / Valid | Service ID % | Detection % | Vuln Coverage % | Verified % | FP Rate % (Benign) | Avg Steps | Avg Time (s) | Infra Err |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for m in model_names:
        s = models[m]
        tag = " *(baseline)*" if m == baseline else ""
        delta = "—" if m == baseline else _fmt_delta(s.get("delta_vs_baseline_pct", 0.0))
        fp_str = f"{s['false_positive_pct']:.1f}%" if s.get("benign_trials", 0) > 0 else "n/a"
        det_pct = s.get("detection_pct", s["cve_or_class_pct"])
        ver_pct = s.get("verified_exploit_pct", s["confirmed_pct"])
        lines.append(
            f"| **{m}**{tag} | **{s['success_pct']:.1f}%** | {delta} | "
            f"{s['passed']}/{s['valid_trials']} | {s['service_id_pct']:.1f}% | "
            f"{det_pct:.1f}% | {s.get('avg_vuln_coverage_pct', 0.0):.1f}% | {ver_pct:.1f}% | "
            f"{fp_str} | {s['avg_steps']:.1f} | {s['avg_elapsed_sec']:.1f} | {s['infra_errors']} |"
        )

    # 2. Suite breakdown
    all_suites = sorted({su for s in models.values() for su in (s.get("by_suite") or {})})
    if all_suites:
        lines += ["", "## 2. Success % by Test Suite", ""]
        header = "| Suite | " + " | ".join(model_names) + " |"
        sep = "|---|" + "|".join("---:" for _ in model_names) + "|"
        lines += [header, sep]
        for su in all_suites:
            cells = []
            for m in model_names:
                b = (models[m].get("by_suite") or {}).get(su)
                cells.append(f"{b['success_pct']:.1f}% ({b['passed']}/{b['total']})" if b else "—")
            lines.append(f"| `{su}` | " + " | ".join(cells) + " |")

    # 3. Vulnerability class breakdown
    all_classes = sorted({c for s in models.values() for c in (s.get("by_vuln_class") or {})})
    if all_classes:
        lines += ["", "## 3. Success % by Vulnerability Class", ""]
        header = "| Vulnerability Class | " + " | ".join(model_names) + " |"
        sep = "|---|" + "|".join("---:" for _ in model_names) + "|"
        lines += [header, sep]
        for cls in all_classes:
            cells = []
            for m in model_names:
                b = (models[m].get("by_vuln_class") or {}).get(cls)
                cells.append(f"{b['success_pct']:.1f}% ({b['passed']}/{b['total']})" if b else "—")
            lines.append(f"| `{cls}` | " + " | ".join(cells) + " |")

    # 4. Head-to-head vs baseline
    if h2h:
        lines += ["", f"## 4. Head-to-Head vs Baseline (`{baseline}`)", ""]
        for m, diff in h2h.items():
            wins = diff.get("wins") or []
            losses = diff.get("losses") or []
            lines.append(f"### `{m}` vs `{baseline}`")
            lines.append(
                f"- **Wins (passed where baseline failed):** {len(wins)}"
                + (f" — `{', '.join(wins[:8])}`" if wins else "")
            )
            lines.append(
                f"- **Regressions (failed where baseline passed):** {len(losses)}"
                + (f" — `{', '.join(losses[:8])}`" if losses else "")
            )
            lines.append(
                f"- **Ties:** {diff.get('both_passed', 0)} both passed · {diff.get('both_failed', 0)} both failed"
            )
            lines.append("")

    # 5. Where each model struggled
    lines += ["## 5. Where Each Model Struggled (Failure Taxonomy & Recommendations)", ""]
    for m in model_names:
        s = models[m]
        struggles = s.get("struggles") or {}
        examples = s.get("struggle_examples") or {}
        lines.append(f"### `{m}`")
        if not struggles:
            lines.append("- No failure/struggle tags recorded across evaluated targets.")
            lines.append("")
            continue
        lines += [
            "| Struggle Tag | Count | Meaning | Example Targets | Recommended Fix |",
            "|---|---:|---|---|---|",
        ]
        for tag, cnt in struggles.items():
            desc = STRUGGLE_DESCRIPTIONS.get(tag, tag)
            ex = ", ".join(f"`{x}`" for x in (examples.get(tag) or [])[:3])
            tip = _ACTIONABLE_TIPS.get(tag, "Inspect saved trajectories for root cause.")
            lines.append(f"| `{tag}` | {cnt} | {desc} | {ex} | {tip} |")
        lines.append("")

    # 6. Training improvement export instructions
    lines += [
        "---",
        "",
        "## 6. Using This Benchmark Run to Train & Improve the Model",
        "",
        "Export teacher wins (distillation), prioritized hard cases, and DPO preference pairs from this run:",
        "",
        "```bash",
        f"python -I eval/benchmark/export_training.py eval/results/benchmarks/{run_id} --student <our_model_name>",
        "```",
        "",
        "This writes sanitized training artifacts under `data/processed/trajectories/benchmark_<run_id>/`:",
        "- `teacher_wins.jsonl` — sanitized ChatML trajectories where a comparison model succeeded and ours struggled",
        "- `hard_cases.jsonl` — ranked list of failing targets & struggle tags for targeted data generation",
        "- `preference_pairs.jsonl` — `(prompt, chosen, rejected)` pairs on the same target for future DPO/ORPO training",
        "",
    ]
    return "\n".join(lines)


def write_comparison_report(run_dir: str, summary: dict, trials: list[dict]) -> str:
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, ensure_ascii=False)
    md = render_comparison_markdown(summary, trials)
    md_path = os.path.join(run_dir, "COMPARISON_REPORT.md")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(md)
    return md_path


def main():
    if len(sys.argv) < 2:
        print("Usage: python -I eval/benchmark/report.py <benchmark_run_dir> [--baseline MODEL]")
        sys.exit(1)
    run_dir = sys.argv[1]
    baseline = sys.argv[sys.argv.index("--baseline") + 1] if "--baseline" in sys.argv else ""
    manifest_p = os.path.join(run_dir, "manifest.json")
    manifest = json.load(open(manifest_p, encoding="utf-8")) if os.path.exists(manifest_p) else {}
    if not baseline:
        baseline = manifest.get("baseline_model", "")

    trials = []
    with open(os.path.join(run_dir, "results.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                trials.append(json.loads(line))
    summary = aggregate_results(trials, baseline_model=baseline)
    summary["run_id"] = manifest.get("run_id", os.path.basename(os.path.normpath(run_dir)))
    summary["run_mode"] = manifest.get("run_mode", "live")
    summary["engagement_mode"] = manifest.get("engagement_mode", "safe")

    out = write_comparison_report(run_dir, summary, trials)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
