#!/usr/bin/env python3
"""Export benchmark results into sanitized training datasets to improve the model.

Usage:
  python -I eval/benchmark/export_training.py eval/results/benchmarks/<run_id> \
      [--student ours-pentest-lora] [--include-student-wins] [--out-dir PATH]

Produces three files under data/processed/trajectories/benchmark_<run_id>/:
  1. teacher_wins.jsonl     — sanitized MLX/PEFT ChatML trajectories (`{"text": ...}`)
                              from comparison models that succeeded where the student
                              failed (plus student wins if --include-student-wins).
                              Sanitized via build_feedback_dataset.render_typed() so
                              target-controlled tool outputs cannot inject ChatML tokens.
  2. hard_cases.jsonl       — prioritized queue of targets where the student struggled,
                              annotated with struggle tags and whether any other model
                              solved the target.
  3. preference_pairs.jsonl — DPO/ORPO preference pairs (`prompt`, `chosen`, `rejected`)
                              on targets where a teacher passed and the student failed.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
TRAIN_SCRIPTS = os.path.join(REPO_ROOT, "training", "scripts")
for p in (HERE, TRAIN_SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

from build_feedback_dataset import render_typed, render_typed_messages  # noqa: E402

_STALL_STOP_REASONS = frozenset({
    "same_tool_stall", "repeated_identical_call", "tool_error_streak", "malformed_tool_call",
})


def _sanitize_teacher_typed(typed: list[dict] | None) -> list[dict] | None:
    """Clean a winning teacher trajectory before distillation:
    1) Drop any `(assistant invalid/unknown-tool call, following error tool_response)`
       pair so the student never learns teacher typos (e.g. calling `page_inspect`
       directly instead of `run_tool(tool='page_inspect')`).
    2) Drop any repeated-call stall nudge pair.
    3) If the trajectory ended right after a successful `write_report` (e.g. hit
       `max_steps`), append a concise final summary so the ChatML episode closes cleanly."""
    if not typed:
        return None
    from trajectory_schema import TOOL_NAMES
    cleaned: list[dict] = []
    i = 0
    n = len(typed)
    last_report_title = ""
    while i < n:
        r = typed[i]
        if r.get("role") == "assistant" and "tool" in r:
            tname = r.get("tool")
            nxt = typed[i + 1] if (i + 1 < n and typed[i + 1].get("role") == "tool") else None
            nxt_txt = (nxt.get("content") or "") if nxt else ""
            # Skip unknown-tool typo pairs and soft stall-nudge pairs
            if (tname not in TOOL_NAMES) or nxt_txt.startswith("[stall:"):
                i += 2 if nxt is not None else 1
                continue
            if tname == "write_report" and not nxt_txt.startswith("["):
                last_report_title = str((r.get("arguments") or {}).get("title") or "")
            cleaned.append(r)
            if nxt is not None:
                cleaned.append(nxt)
                i += 2
            else:
                i += 1
        else:
            cleaned.append(r)
            i += 1
    if not cleaned:
        return None
    # Ensure trajectory ends with an assistant final answer
    if cleaned[-1].get("role") == "tool":
        summary = (
            f"Engagement complete. Recorded verified finding: {last_report_title}."
            if last_report_title
            else "Engagement complete. All identified findings have been recorded."
        )
        cleaned.append({"role": "assistant", "text": summary})
    return cleaned


def _is_clean_teacher_win(rec: dict, typed: list[dict] | None) -> bool:
    """Reject noisy/stalled teacher runs (e.g. write_report spam loops or
    aborted stall runs) so they never poison SFT/DPO data, while preserving
    genuine wins that recovered from an early typo."""
    if not typed:
        return False
    if (rec.get("stop_reason") or "") in _STALL_STOP_REASONS:
        return False
    struggles = set(rec.get("struggles") or [])
    if struggles & {"malformed_tool_call", "malformed_tool_calls", "false_positive_on_benign"}:
        return False
    # Reject runs that called write_report more than twice consecutively
    wr_streak = 0
    for r in typed:
        if r.get("role") == "assistant" and r.get("tool") == "write_report":
            wr_streak += 1
            if wr_streak > 2:
                return False
        elif r.get("role") == "assistant":
            wr_streak = 0
    return True


def _load_traj(run_dir: str, rel_path: str) -> list[dict] | None:
    if not rel_path:
        return None
    full = os.path.join(run_dir, rel_path)
    if not os.path.exists(full):
        return None
    try:
        with open(full, encoding="utf-8") as fh:
            return json.load(fh).get("typed")
    except Exception:
        return None


def _action_signature(r: dict) -> tuple:
    """Canonical action key ignoring boilerplate thought rewording so DPO pairs
    only capture real strategic divergences (different tool, arguments, or final answer)."""
    if "tool" in r:
        return ("tool", str(r.get("tool") or ""), json.dumps(r.get("arguments") or {}, sort_keys=True))
    return ("text", " ".join(str(r.get("text") or "").split()).lower()[:200])


def _first_divergence_turn_pair(win_typed: list[dict], stu_typed: list[dict]) -> tuple[str, str, str] | None:
    """Extract a TURN-LEVEL preference pair (shared_prefix_prompt, chosen_assistant_turn,
    rejected_assistant_turn) at the first assistant step where teacher and student
    diverged in ACTUAL ACTION (tool name / arguments / final answer), ignoring mere
    thought-wording differences."""
    if not win_typed or not stu_typed:
        return None
    w_asst = [i for i, r in enumerate(win_typed) if r.get("role") == "assistant"]
    s_asst = [i for i, r in enumerate(stu_typed) if r.get("role") == "assistant"]
    if not w_asst or not s_asst:
        return None

    def _fmt_turn(r: dict) -> str:
        t = render_typed([r])
        if not t:
            return ""
        marker = "<|im_start|>assistant\n"
        idx = t.rfind(marker)
        return t[idx + len(marker):] if idx != -1 else ""

    for wi, si in zip(w_asst, s_asst):
        if _action_signature(win_typed[wi]) == _action_signature(stu_typed[si]):
            continue
        wt = _fmt_turn(win_typed[wi])
        st = _fmt_turn(stu_typed[si])
        if wt and st and wt != st:
            prefix = render_typed(win_typed[:wi])
            if not prefix:
                return None
            return prefix + "\n<|im_start|>assistant\n", wt, st
    return None


def export_benchmark_training(
    run_dir: str,
    student: str = "",
    out_dir: str = "",
    include_student_wins: bool = False,
) -> dict:
    manifest_p = os.path.join(run_dir, "manifest.json")
    manifest = json.load(open(manifest_p, encoding="utf-8")) if os.path.exists(manifest_p) else {}
    run_id = manifest.get("run_id", os.path.basename(os.path.normpath(run_dir)))

    trials = []
    with open(os.path.join(run_dir, "results.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                trials.append(json.loads(line))

    if not student:
        # Auto-pick model marked is_ours, else last non-baseline model, else first model
        models = manifest.get("models") or []
        student = next((m["name"] for m in models if m.get("is_ours")), "")
        if not student:
            names = list(dict.fromkeys(t["model"] for t in trials))
            base = manifest.get("baseline_model", "")
            non_base = [n for n in names if n != base]
            student = non_base[0] if non_base else (names[0] if names else "")

    by_target = {}
    for t in trials:
        if t.get("success") is None:
            continue
        by_target.setdefault(t["target_id"], {})[t["model"]] = t

    if not out_dir:
        out_dir = os.path.join(REPO_ROOT, "data", "processed", "trajectories", f"benchmark_{run_id}")
    os.makedirs(out_dir, exist_ok=True)

    teacher_wins = []
    hard_cases = []
    pref_pairs = []

    for tid, per_model in sorted(by_target.items()):
        stu = per_model.get(student)
        stu_ok = bool(stu and stu.get("success"))

        # Pick best winning trajectory from non-student models (prefer verified, fewest steps)
        winners = [
            (m, r) for m, r in per_model.items()
            if m != student and r.get("success") is True
        ]
        winners.sort(key=lambda mr: (not mr[1].get("verified_confirmed"), mr[1].get("steps", 999)))

        if stu and not stu_ok:
            hard_cases.append({
                "target_id": tid,
                "suite": stu.get("suite", ""),
                "product": stu.get("product", ""),
                "vuln_classes": stu.get("vuln_classes") or [],
                "expected_cves": stu.get("expected_cves") or [],
                "student_model": student,
                "struggles": stu.get("struggles") or [],
                "stop_reason": stu.get("stop_reason", ""),
                "solved_by_other_models": [m for m, _ in winners],
            })

            if winners:
                clean_win = None
                for win_model, win_rec in winners:
                    wt_raw = _load_traj(run_dir, win_rec.get("trajectory_file", ""))
                    wt = _sanitize_teacher_typed(wt_raw)
                    if _is_clean_teacher_win(win_rec, wt):
                        clean_win = (win_model, win_rec, wt)
                        break
                if clean_win is None:
                    continue
                win_model, win_rec, win_typed = clean_win
                win_text = render_typed(win_typed)
                win_msgs = render_typed_messages(win_typed)
                if win_text and win_msgs:
                    teacher_wins.append({
                        "text": win_text,
                        "messages": win_msgs,
                        "meta": {
                            "source": "benchmark-teacher-win",
                            "run_id": run_id,
                            "target_id": tid,
                            "teacher_model": win_model,
                            "student_model": student,
                        },
                    })
                    stu_typed = _load_traj(run_dir, stu.get("trajectory_file", ""))
                    pair = _first_divergence_turn_pair(win_typed, stu_typed) if (win_typed and stu_typed) else None
                    if pair is not None:
                        prompt, chosen, rejected = pair
                        pref_pairs.append({
                            "prompt": prompt,
                            "chosen": chosen,
                            "rejected": rejected,
                            "target_id": tid,
                            "chosen_model": win_model,
                            "rejected_model": student,
                        })
        elif stu and stu_ok and include_student_wins:
            stu_typed = _load_traj(run_dir, stu.get("trajectory_file", ""))
            if not _is_clean_teacher_win(stu, stu_typed):
                continue
            stu_text = render_typed(stu_typed) if stu_typed else None
            stu_msgs = render_typed_messages(stu_typed) if stu_typed else None
            if stu_text and stu_msgs:
                teacher_wins.append({
                    "text": stu_text,
                    "messages": stu_msgs,
                    "meta": {
                        "source": "benchmark-student-win",
                        "run_id": run_id,
                        "target_id": tid,
                        "teacher_model": student,
                        "student_model": student,
                    },
                })

    def _write_jsonl(name, rows):
        p = os.path.join(out_dir, name)
        with open(p, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        return p

    p_wins = _write_jsonl("teacher_wins.jsonl", teacher_wins)
    p_hard = _write_jsonl("hard_cases.jsonl", hard_cases)
    p_pref = _write_jsonl("preference_pairs.jsonl", pref_pairs)

    return {
        "student": student,
        "out_dir": out_dir,
        "teacher_wins": len(teacher_wins),
        "hard_cases": len(hard_cases),
        "preference_pairs": len(pref_pairs),
        "files": {
            "teacher_wins": p_wins,
            "hard_cases": p_hard,
            "preference_pairs": p_pref,
        },
    }


def main():
    ap = argparse.ArgumentParser(description="Export benchmark runs into sanitized training data")
    ap.add_argument("run_dir", help="Path to eval/results/benchmarks/<run_id>")
    ap.add_argument("--student", default="", help="Student model name (default: auto-detect is_ours)")
    ap.add_argument("--out-dir", default="", help="Output directory (default: data/processed/trajectories/benchmark_<run_id>)")
    ap.add_argument("--include-student-wins", action="store_true",
                    help="Also include successful student trajectories in teacher_wins.jsonl")
    args = ap.parse_args()

    stats = export_benchmark_training(
        args.run_dir,
        student=args.student,
        out_dir=args.out_dir,
        include_student_wins=args.include_student_wins,
    )
    print(f"Exported benchmark training artifacts for student='{stats['student']}' -> {stats['out_dir']}")
    print(f"  teacher_wins.jsonl     : {stats['teacher_wins']} sanitized trajectories")
    print(f"  hard_cases.jsonl       : {stats['hard_cases']} failing targets")
    print(f"  preference_pairs.jsonl : {stats['preference_pairs']} DPO/ORPO pairs")


if __name__ == "__main__":
    main()
