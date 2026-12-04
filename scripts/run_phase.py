#!/usr/bin/env python3
"""Cross-platform phase runner (Windows PowerShell + macOS + Linux).

Provides Makefile parity (`phase0`..`phase10`, `all`, `list`, `redo-phaseN`,
`clean-state`) without requiring GNU Make or Bash on Windows, while sharing the
same `.state/phaseN.done` progress markers.

Usage:
  python scripts/run_phase.py list
  python scripts/run_phase.py phase0
  python scripts/run_phase.py redo-phase5
  python scripts/run_phase.py all
  python scripts/run_phase.py clean-state
"""
import os
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE_DIR = os.path.join(REPO_ROOT, ".state")
sys.path.insert(0, os.path.join(REPO_ROOT, "agent"))

from platform_env import is_windows, load_env_local, venv_python  # noqa: E402

# Build phases run by `all` in order.
# Legacy phase2 (flat Alpaca JSONL — unused by Phases 3–10) and post-engagement
# phases (phase7 verify, phase8 feedback retrain, phase10 foreground server) are
# standalone opt-in targets so `all` is fast, clean, and exits when done.
BUILD_PHASES = [
    ("phase0", "Environment Setup"),
    ("phase1", "Data Collection"),
    ("phase1_5", "Enrich per-CVE records"),
    ("phase3", "Fine-Tuning dataset (trajectories)"),
    ("phase4", "RAG Pipeline (FTS5 + ChromaDB)"),
    ("phase5", "Agent + Tool Use smoke check"),
    ("phase6", "Pipeline module check"),
    ("phase9", "Evaluation (RAG retrieval)"),
]

STANDALONE_PHASES = [
    ("phase2", "[legacy/opt-in] Flat Alpaca JSONL converters"),
    ("phase7", "[post-run] Offline finding verification"),
    ("phase8", "[post-run] Self-improving retrain + eval gate"),
    ("phase10", "[serve] Start FastAPI server (SERVE_CHECK_ONLY=1 to validate)"),
]

PHASES = BUILD_PHASES + STANDALONE_PHASES
BUILD_ORDER = [p[0] for p in BUILD_PHASES]
ALL_VALID = {p[0] for p in PHASES}
ALIASES = {"phase1.5": "phase1_5", "enrich": "phase1_5", "env": "phase0", "serve": "phase10"}


def _state_file(phase: str) -> str:
    return os.path.join(STATE_DIR, f"{phase}.done")


def _mark_done(phase: str):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(_state_file(phase), "w") as fh:
        fh.write("done\n")


def _is_done(phase: str) -> bool:
    return os.path.exists(_state_file(phase))


def _load_env_local():
    load_env_local(REPO_ROOT)


def _run_py(script_rel: str, *args) -> int:
    py = venv_python(REPO_ROOT)
    cmd = [py, "-X", "utf8", "-I", os.path.join(REPO_ROOT, script_rel), *args]
    return subprocess.run(cmd, cwd=REPO_ROOT).returncode


def _run_bash_phase(script_name: str) -> int:
    bash = shutil.which("bash")
    if not bash:
        print(f"  [xx] bash not found to run scripts/{script_name}", file=sys.stderr)
        return 1
    return subprocess.run([bash, os.path.join(REPO_ROOT, "scripts", script_name)], cwd=REPO_ROOT).returncode


def exec_phase(phase: str) -> int:
    _load_env_local()
    # On macOS/Linux, delegate directly to the canonical phase bash scripts so
    # Mac behavior stays 100% identical to `make phaseN`.
    if not is_windows():
        script_map = {
            "phase0": "phase0_env.sh",
            "phase1": "phase1_data.sh",
            "phase1_5": "phase1_5_enrich.sh",
            "phase2": "phase2_process.sh",
            "phase3": "phase3_train.sh",
            "phase4": "phase4_rag.sh",
            "phase5": "phase5_agent.sh",
            "phase6": "phase6_pipeline.sh",
            "phase7": "phase7_verify.sh",
            "phase8": "phase8_feedback.sh",
            "phase9": "phase9_eval.sh",
            "phase10": "phase10_serve.sh",
        }
        return _run_bash_phase(script_map[phase])

    # Native Windows execution (no bash/make dependency)
    if phase == "phase0":
        return subprocess.run(
            [sys.executable, os.path.join(REPO_ROOT, "scripts", "setup_env.py")],
            cwd=REPO_ROOT,
        ).returncode

    if phase == "phase1":
        # Prefer Git Bash if installed (handles git_sync + curl downloads), else Python fetchers
        git_bash = r"C:\Program Files\Git\bin\bash.exe"
        if os.path.exists(git_bash):
            return subprocess.run(
                [git_bash, os.path.join(REPO_ROOT, "scripts", "phase1_data.sh")],
                cwd=REPO_ROOT,
            ).returncode
        print("  [!!] Git Bash not found; running Python NVD/GHSA fetchers directly.")
        rc1 = _run_py("scripts/fetch_nvd.py", os.path.join(REPO_ROOT, "data/raw/cve/nvd"))
        rc2 = _run_py("scripts/fetch_ghsa.py", os.path.join(REPO_ROOT, "data/raw/cve/ghsa"))
        return 0 if (rc1 == 0 and rc2 == 0) else 1

    if phase == "phase1_5":
        return _run_py("scripts/enrich_cve.py",
                       os.path.join(REPO_ROOT, "data/raw"),
                       os.path.join(REPO_ROOT, "data/processed/cve"))

    if phase == "phase2":
        raw = os.path.join(REPO_ROOT, "data/raw")
        out = os.path.join(REPO_ROOT, "data/processed")
        os.makedirs(out, exist_ok=True)
        jobs = [
            ("scripts/convert_mitre.py", os.path.join(raw, "cve/mitre"), os.path.join(out, "mitre.jsonl")),
            ("scripts/convert_tools.py", os.path.join(raw, "tools"), os.path.join(out, "tools.jsonl")),
            ("scripts/convert_nvd.py", os.path.join(raw, "cve/nvd"), os.path.join(out, "nvd.jsonl")),
            ("scripts/convert_ghsa.py", os.path.join(raw, "cve/ghsa"), os.path.join(out, "ghsa.jsonl")),
            ("scripts/convert_exploits.py", os.path.join(raw, "exploits"), os.path.join(out, "exploits.jsonl")),
            ("scripts/convert_books.py", os.path.join(raw, "books"), os.path.join(out, "books.jsonl")),
        ]
        for script, src, dst in jobs:
            if _run_py(script, src, dst) != 0:
                return 1
        return _run_py("scripts/merge_split.py", out)

    if phase == "phase3":
        env = os.environ.copy()
        env.setdefault("VARIANTS", env.get("TRAIN_VARIANTS", "1"))
        env.setdefault("FORCE", "1")
        py = venv_python(REPO_ROOT)
        synth = os.path.join(REPO_ROOT, "data/processed/trajectories/synthetic.jsonl")
        r1 = subprocess.run([py, "-X", "utf8", "-I", os.path.join(REPO_ROOT, "training/scripts/gen_trajectories.py"),
                             REPO_ROOT, synth], env=env, cwd=REPO_ROOT).returncode
        if r1 != 0:
            return r1
        webapp = os.path.join(REPO_ROOT, "data/processed/trajectories/webapp_synthetic.jsonl")
        r2 = subprocess.run([py, "-X", "utf8", "-I", os.path.join(REPO_ROOT, "training/scripts/gen_webapp_trajectories.py"),
                             REPO_ROOT, webapp], env=env, cwd=REPO_ROOT).returncode
        if r2 != 0:
            return r2
        vwad = os.path.join(REPO_ROOT, "data/processed/trajectories/vwad_synthetic.jsonl")
        r3 = subprocess.run([py, "-X", "utf8", "-I", os.path.join(REPO_ROOT, "training/scripts/gen_vwad_trajectories.py"),
                             REPO_ROOT, vwad], env=env, cwd=REPO_ROOT).returncode
        if r3 != 0:
            return r3
        return subprocess.run([py, "-X", "utf8", "-I", os.path.join(REPO_ROOT, "training/scripts/trajectories_to_mlx.py"),
                               os.path.join(REPO_ROOT, "data/processed/trajectories"),
                               os.path.join(REPO_ROOT, "data/processed/mlx")],
                              env=env, cwd=REPO_ROOT).returncode

    if phase == "phase4":
        rag_dir = os.path.join(REPO_ROOT, "data/processed/rag")
        cve_corpus = os.path.join(rag_dir, "cve_corpus.jsonl")
        know_corpus = os.path.join(rag_dir, "knowledge_corpus.jsonl")
        chroma = os.path.join(rag_dir, "chroma")
        fts = os.path.join(rag_dir, "fts.sqlite")
        steps = [
            ("rag/build_corpus.py", os.path.join(REPO_ROOT, "data/processed/cve"), cve_corpus),
            ("rag/build_knowledge_corpus.py", os.path.join(REPO_ROOT, "data/raw"), know_corpus),
            ("rag/build_fts.py", "build", cve_corpus, fts, "--table", "cve"),
            ("rag/build_fts.py", "build", know_corpus, fts, "--table", "knowledge"),
            ("rag/build_index.py", "build", cve_corpus, chroma, "--collection", "cve"),
            ("rag/build_index.py", "build", know_corpus, chroma, "--collection", "knowledge"),
        ]
        for s in steps:
            if _run_py(s[0], *s[1:]) != 0:
                return 1
        return 0

    if phase == "phase5":
        return _run_py("agent/dispatch.py", "cve_lookup", '{"query":"log4shell jndi"}')

    if phase == "phase6":
        py = venv_python(REPO_ROOT)
        code = f"import sys; sys.path.insert(0, r'{os.path.join(REPO_ROOT, 'agent')}'); import loop, verify, dispatch, candidates, proof_shapes, report, pipeline; print('pipeline modules OK')"
        return subprocess.run([py, "-X", "utf8", "-I", "-c", code], cwd=REPO_ROOT).returncode

    if phase == "phase7":
        findings = os.path.join(REPO_ROOT, "feedback/findings.jsonl")
        if not os.path.exists(findings) or os.path.getsize(findings) == 0:
            print("  [!!] No findings yet — run an engagement first (agent/loop.py).")
            return 0
        return _run_py("agent/verify.py", findings, "unknown")

    if phase == "phase8":
        min_new = os.environ.get("MIN_NEW", "1")
        rc = _run_py("training/scripts/build_feedback_dataset.py", "--min-new", min_new)
        if rc in (2, 3):
            print("  [!!] Not enough approved/confirmed trajectories yet — stopping cleanly.")
            return 0
        if rc != 0:
            return rc
        ckpt = os.path.join(REPO_ROOT, "training/checkpoints")
        os.makedirs(ckpt, exist_ok=True)
        # pick next version
        ver = 0
        for name in os.listdir(ckpt):
            if name.startswith("pentest-lora-v") and name.split("-v")[-1].isdigit():
                ver = max(ver, int(name.split("-v")[-1]))
        new_name = f"pentest-lora-v{ver + 1}"
        rc = _run_py("training/scripts/train_lora.py",
                     "--data", os.path.join(REPO_ROOT, "data/processed/mlx_feedback"),
                     "--adapter-path", os.path.join(ckpt, new_name))
        if rc != 0:
            return rc
        cand_name = new_name
        if os.environ.get("RUN_DPO") == "1":
            import glob as _glob
            pair_rows = []
            for pp in sorted(_glob.glob(os.path.join(REPO_ROOT, "data/processed/trajectories/benchmark_*/preference_pairs.jsonl"))):
                with open(pp, encoding="utf-8") as fh:
                    pair_rows.extend(l for l in fh if l.strip())
            min_dpo = int(os.environ.get("MIN_DPO_PAIRS", "50"))
            if len(pair_rows) >= min_dpo:
                dpo_file = os.path.join(REPO_ROOT, "data/processed/mlx_feedback/dpo_pairs.jsonl")
                with open(dpo_file, "w", encoding="utf-8") as out:
                    out.writelines(r if r.endswith("\n") else r + "\n" for r in pair_rows)
                dpo_name = f"{new_name}-dpo"
                dpo_rc = _run_py(
                    "training/scripts/train_lora.py",
                    "--dpo", "--dpo-data", dpo_file,
                    "--init-adapter", os.path.join(ckpt, new_name),
                    "--adapter-path", os.path.join(ckpt, dpo_name),
                    "--iters", os.environ.get("DPO_ITERS", "100"),
                )
                if dpo_rc == 0:
                    cand_name = dpo_name
        cur_p = os.path.join(ckpt, "CURRENT")
        cur = open(cur_p).read().strip() if os.path.exists(cur_p) else "pentest-lora-v10"
        cur = cur or "pentest-lora-v10"
        import time as _t
        import json as _json
        gate_start = _t.time()
        rc = _run_py("eval/run_eval.py", "planning", "--adapters", f"{cur},{cand_name}", "--n", "8")
        if rc != 0:
            print(f"  [xx] eval gate failed — NOT promoting {cand_name}.", file=sys.stderr)
            return rc
        metrics_p = os.path.join(REPO_ROOT, "eval/results/metrics.json")
        promote = False
        if os.path.exists(metrics_p) and os.path.getmtime(metrics_p) >= gate_start - 2:
            p = _json.load(open(metrics_p, encoding="utf-8")).get("planning", {})
            c_m, n_m = p.get(cur), p.get(cand_name)
            if c_m and n_m:
                need = ["valid_tool_call", "recon_first"]
                for extra in ("safe_restraint", "fp_restraint", "rag_or_scan_next", "rag_lookup_exact"):
                    if extra in c_m and extra in n_m:
                        need.append(extra)
                promote = all(k in c_m and k in n_m and n_m[k] >= c_m[k] for k in need)
        if promote:
            with open(cur_p, "w", encoding="utf-8") as fh:
                fh.write(cand_name + "\n")
            print(f"  [ok] PROMOTED {cand_name} -> CURRENT (passed planning eval gate).")
        else:
            print(f"  [!!] Candidate {cand_name} NOT promoted (regressed or gate inconclusive); '{cur}' stays CURRENT.")
        return 0

    if phase == "phase9":
        return _run_py("eval/run_eval.py", os.environ.get("EVAL_MODE", "retrieval"))

    if phase == "phase10":
        py = venv_python(REPO_ROOT)
        host = os.environ.get("SERVE_HOST", "127.0.0.1")
        port = os.environ.get("SERVE_PORT", "8000")
        chk = (f"import sys; sys.path.insert(0, r'{REPO_ROOT}'); "
               f"from serve.api.main import app, check_bind_security; "
               f"check_bind_security({host!r}); print('API app OK:', app.title)")
        rc = subprocess.run([py, "-X", "utf8", "-I", "-c", chk], cwd=REPO_ROOT).returncode
        if rc != 0:
            return rc
        if os.environ.get("SERVE_CHECK_ONLY") == "1":
            print("  [ok] Phase 10 serving API validated (run `python scripts/run_phase.py serve` to start).")
            return 0
        return subprocess.run(
            [py, "-X", "utf8", "-m", "uvicorn", "serve.api.main:app", "--host", host, "--port", port],
            cwd=REPO_ROOT,
        ).returncode

    return 1


def run_with_deps(target: str, force_target: bool = False) -> int:
    target = ALIASES.get(target, target)
    if target not in ALL_VALID:
        print(f"Unknown target: {target}", file=sys.stderr)
        return 1
    if target in BUILD_ORDER:
        chain = BUILD_ORDER[: BUILD_ORDER.index(target) + 1]
    elif target == "phase2":
        chain = ["phase0", "phase1", "phase1_5", "phase2"]
    elif target in ("phase7", "phase8"):
        chain = BUILD_ORDER[: BUILD_ORDER.index("phase6") + 1] + [target]
    else:  # phase10
        chain = BUILD_ORDER + ["phase10"]

    for p in chain:
        if _is_done(p) and not (force_target and p == target):
            continue
        rc = exec_phase(p)
        if rc != 0:
            return rc
        if not (p == "phase10" and os.environ.get("SERVE_CHECK_ONLY") != "1"):
            _mark_done(p)
    return 0


def cmd_list():
    print("Build pipeline (`all`):")
    for name, desc in BUILD_PHASES:
        st = "[done]" if _is_done(name) else "[    ]"
        print(f"  {st} {name:<10} {desc}")
    print("\nStandalone / post-engagement targets:")
    for name, desc in STANDALONE_PHASES:
        st = "[done]" if _is_done(name) else "[    ]"
        print(f"  {st} {name:<10} {desc}")


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print(__doc__)
        cmd_list()
        return
    arg = sys.argv[1]
    if arg == "list":
        cmd_list()
    elif arg == "clean-state":
        if os.path.isdir(STATE_DIR):
            shutil.rmtree(STATE_DIR)
        print("state cleared")
    elif arg == "all":
        rc = run_with_deps("phase9")
        if rc != 0:
            sys.exit(rc)
        os.environ["SERVE_CHECK_ONLY"] = "1"
        sys.exit(exec_phase("phase10"))
    elif arg.startswith("redo-"):
        t = ALIASES.get(arg[5:], arg[5:])
        sf = _state_file(t)
        if os.path.exists(sf):
            os.remove(sf)
        sys.exit(run_with_deps(t, force_target=True))
    else:
        sys.exit(run_with_deps(arg))


if __name__ == "__main__":
    main()
