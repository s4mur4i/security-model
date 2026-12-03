#!/usr/bin/env python3
"""Verified Pentest Pipeline — Hybrid staged orchestrator.

Stages (enforced in code):
  1. recon          — cheap breadth (httpx, nmap, nuclei)
  2. enumerate      — code-extracted grounded candidates (with provenance) +
                      optional model enrichment (whitelisted fields only; model
                      cannot invent candidates)
  3. exploit_verify — per-candidate isolated verify (Tier-1 curated detector ->
                      Tier-2 proof-shape), bounded by wall-clock deadline
  4. report         — code-emitted structured report from verified records +
                      model executive summary strictly over verified facts

Security invariants:
  * `write_report` is omitted from all pipeline stage prompts & allowlists.
  * Every candidate originates from code extraction with non-empty provenance.
  * Emits structured live events via `on_event(kind, payload)` for the 70/30 TUI.
"""
import argparse
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
for p in (REPO_ROOT, HERE, os.path.join(REPO_ROOT, "training", "scripts")):
    if p not in sys.path:
        sys.path.insert(0, p)

import candidates as C  # noqa: E402
import dispatch as D  # noqa: E402
import loop as L  # noqa: E402
from agent import report as R  # noqa: E402
import verify as V  # noqa: E402
from platform_env import detect_inference_backend  # noqa: E402
from trajectory_schema import AGENT_TOOLS, SYSTEM_PROMPT  # noqa: E402
from trajectories_to_mlx import TOOLS_BLURB  # noqa: E402

STAGE_NAMES = ("recon", "enumerate", "exploit_verify", "summary", "report")
STAGE_ALLOWED_TOOLS = {
    "recon": {"run_tool"},
    "enumerate": {"cve_lookup", "knowledge_lookup"},
    "exploit_verify": {"cve_lookup", "knowledge_lookup", "run_exploit"},
    "summary": set(),
}
_ENRICH_WHITELIST_KEYS = frozenset({"kind", "proof_shape", "params"})


def _emit(on_event, event_type: str, /, **payload):
    if on_event is not None:
        try:
            on_event(event_type, payload)
        except Exception:
            pass


def render_stage_prompt(messages: list[dict], stage_instruction: str, allowed_tools: set[str]) -> str:
    """Render a ChatML prompt containing ONLY `allowed_tools` (omitting
    `write_report` and out-of-stage tools), reusing `loop._neutralize`."""
    scoped_tools = [t for t in AGENT_TOOLS if t["function"]["name"] in allowed_tools]
    sys_lines = ["<|im_start|>system", SYSTEM_PROMPT, "", stage_instruction]
    if scoped_tools:
        sys_lines += ["", TOOLS_BLURB, "<tools>"]
        for t in scoped_tools:
            sys_lines.append(json.dumps(t["function"], ensure_ascii=False))
        sys_lines.append("</tools><|im_end|>")
    else:
        sys_lines.append("<|im_end|>")

    parts = ["\n".join(sys_lines)]
    for m in messages:
        role = m["role"]
        if role == "user":
            parts.append(f"<|im_start|>user\n{L._neutralize(m['content'], L._CTRL_UNTRUSTED)}<|im_end|>")
        elif role == "assistant":
            parts.append(f"<|im_start|>assistant\n{L._neutralize(m['content'], L._CTRL_ASSISTANT)}<|im_end|>")
        elif role == "tool":
            parts.append(f"<|im_start|>tool\n<tool_response>{L._neutralize(m['content'], L._CTRL_UNTRUSTED)}</tool_response><|im_end|>")
    parts.append("<|im_start|>assistant\n")
    return "\n".join(parts)


def _call_tool_scoped(name: str, args: dict, ctx: D.AgentContext, allowed: set[str], disp) -> str:
    if name not in allowed:
        return f"[refused: tool '{name}' not permitted in this pipeline stage]"
    return disp(name, args, ctx)


def stage_recon(ctx: D.AgentContext, url: str, gen, disp, max_steps: int = 4, on_event=None) -> dict[str, str]:
    """Stage 1: Deterministic breadth recon (httpx, nmap, nuclei) + optional model follow-up."""
    _emit(on_event, "stage_start", stage="recon")
    recon: dict[str, str] = {}
    planned = [
        ("httpx", {"tool": "httpx", "target": url}),
        ("nmap", {"tool": "nmap", "target": ctx.target_host}),
        ("nuclei", {"tool": "nuclei", "target": url}),
    ]
    # Deep recon breadth: read-only surface mapping that turns a bare endpoint
    # into candidates (exposed files, API schemas, forms, hidden routes). Skip in
    # "fast" mode (AGENT_RECON_DEPTH=fast) for quick benchmark smoke runs.
    if os.environ.get("AGENT_RECON_DEPTH", "deep").strip().lower() != "fast":
        planned += [
            ("page_inspect", {"tool": "page_inspect", "target": url}),
            ("api_discover", {"tool": "api_discover", "target": url}),
            ("ffuf", {"tool": "ffuf", "target": url}),
        ]
    for tool_name, targs in planned:
        _emit(on_event, "tool_start", stage="recon", tool=f"run_tool:{tool_name}", arguments=targs)
        out = _call_tool_scoped("run_tool", targs, ctx, STAGE_ALLOWED_TOOLS["recon"], disp)
        recon[tool_name] = out
        _emit(on_event, "tool_done", stage="recon", tool=f"run_tool:{tool_name}", preview=out[:300])

    # Emit detected service lines for TUI sidebar
    for line in (recon.get("nmap") or "").splitlines():
        if "/tcp" in line and "open" in line:
            _emit(on_event, "service_detected", line=line.strip())

    # Allow model optional follow-up recon tool (e.g., whatweb/nikto) within stage budget
    if gen is not None and max_steps > len(planned):
        brief = (
            f"Stage 1 (Recon) complete for {url} ({ctx.target_host}). "
            f"Collected httpx/nmap/nuclei outputs below. Call ONE additional recon tool via run_tool "
            f"if warranted (e.g. whatweb or nikto), or reply 'recon complete' to proceed.\n\n"
            f"httpx:\n{recon.get('httpx','')[:800]}\n\nnmap:\n{recon.get('nmap','')[:800]}"
        )
        msgs = [{"role": "user", "content": brief}]
        prompt = render_stage_prompt(
            msgs,
            "Stage 1: Reconnaissance only. Do NOT exploit or write reports.",
            STAGE_ALLOWED_TOOLS["recon"],
        )
        out = gen(prompt)
        _emit(on_event, "reasoning", stage="recon", text=out)
        call = L.parse_tool_call(out)
        if call is not None:
            cname, cargs = call
            if cname in STAGE_ALLOWED_TOOLS["recon"] and cargs.get("tool") not in recon:
                tlabel = str(cargs.get("tool") or cname)
                _emit(on_event, "tool_start", stage="recon", tool=f"run_tool:{tlabel}", arguments=cargs)
                res = _call_tool_scoped(cname, cargs, ctx, STAGE_ALLOWED_TOOLS["recon"], disp)
                recon[tlabel] = res
                _emit(on_event, "tool_done", stage="recon", tool=f"run_tool:{tlabel}", preview=res[:300])

    _emit(on_event, "stage_done", stage="recon", tools=list(recon.keys()))
    return recon


def _apply_model_enrichment(cands: list[C.Candidate], raw_text: str) -> None:
    """Parse optional JSON enrichment from model output and apply ONLY whitelisted
    fields (`kind`, `proof_shape`, `params`) to EXISTING candidate ids.
    The model can NEVER create new candidates or alter provenance/verdict."""
    if not raw_text or not cands:
        return
    by_id = {c.id: c for c in cands}
    # Extract first JSON array or object
    m = re.search(r"(\[.*\]|\{.*\})", raw_text, re.DOTALL)
    if not m:
        return
    try:
        parsed = json.loads(m.group(1))
    except Exception:
        return
    items = parsed if isinstance(parsed, list) else [parsed]
    for item in items:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("id") or "")
        cand = by_id.get(cid)
        if cand is None:
            continue
        if "kind" in item and item["kind"] in C.ALL_KINDS:
            cand.kind = item["kind"]
        if "proof_shape" in item and isinstance(item["proof_shape"], str):
            cand.proof_shape = item["proof_shape"].strip() or None
        if "params" in item and isinstance(item["params"], dict):
            cand.enrichment.setdefault("params", {}).update(item["params"])


def stage_enumerate(
    ctx: D.AgentContext,
    recon: dict[str, str],
    retriever,
    gen,
    disp,
    on_event=None,
) -> list[C.Candidate]:
    """Stage 2: Grounded code extraction + optional model enrichment of existing candidates."""
    _emit(on_event, "stage_start", stage="enumerate")
    cands = C.extract_candidates(recon, ctx.target_host, retriever)
    _emit(
        on_event,
        "candidates_extracted",
        count=len(cands),
        candidates=[{"id": c.id, "kind": c.kind, "title": c.title, "severity": c.severity, "cve": c.cve} for c in cands],
    )

    if cands and gen is not None:
        compact = [
            {"id": c.id, "kind": c.kind, "title": c.title, "cve": c.cve, "port": c.port, "provenance": c.provenance[:120]}
            for c in cands[:20]
        ]
        brief = (
            "Stage 2 (Enumerate): Review these grounded candidates extracted from recon. "
            "Optionally reply with a JSON array of objects with keys {id, kind, proof_shape, params} "
            "to refine existing candidate ids (you cannot add new candidates), or reply 'done'.\n\n"
            + json.dumps(compact, ensure_ascii=False)
        )
        prompt = render_stage_prompt(
            [{"role": "user", "content": brief}],
            "Stage 2: Candidate enrichment only. Never invent new candidates or write reports.",
            STAGE_ALLOWED_TOOLS["enumerate"],
        )
        out = gen(prompt)
        _emit(on_event, "reasoning", stage="enumerate", text=out)
        _apply_model_enrichment(cands, out)

    _emit(on_event, "stage_done", stage="enumerate", count=len(cands))
    return cands


def stage_exploit_verify(
    ctx: D.AgentContext,
    cands: list[C.Candidate],
    gen,
    disp,
    deadline: float,
    fetch=None,
    oob=None,
    handshake_fn=None,
    on_event=None,
) -> list[C.Candidate]:
    """Stage 3+4: Per-candidate isolated verification (Tier-1 curated -> Tier-2 proof-shape).
    Candidates past `deadline` are marked SKIPPED so the report always completes."""
    _emit(on_event, "stage_start", stage="exploit_verify", total=len(cands))
    for idx, cand in enumerate(cands, 1):
        if time.time() >= deadline:
            cand.verdict = V.SKIPPED
            cand.verdict_reason = "wall-clock deadline exceeded"
            _emit(
                on_event,
                "candidate_verified",
                index=idx,
                total=len(cands),
                id=cand.id,
                title=cand.title,
                kind=cand.kind,
                verdict=cand.verdict,
                reason=cand.verdict_reason,
            )
            continue

        _emit(
            on_event,
            "candidate_testing",
            index=idx,
            total=len(cands),
            id=cand.id,
            title=cand.title,
            kind=cand.kind,
        )
        params = dict((cand.enrichment or {}).get("params") or {})
        if "url" not in params and (cand.enrichment or {}).get("url"):
            params["url"] = cand.enrichment["url"]

        # Optional isolated model reasoning turn per candidate in active mode
        if ctx.mode == "active" and gen is not None and not params.get("url"):
            brief = (
                f"Stage 3 (Verify candidate {cand.id}): kind={cand.kind}, title={cand.title}, "
                f"target={ctx.target_host}, port={cand.port}. "
                f"Suggest a JSON params object (e.g. {{\"url\":\"http://{ctx.target_host}/...\"}}) "
                f"for read-only/OOB verification, or reply 'default'."
            )
            prompt = render_stage_prompt(
                [{"role": "user", "content": brief}],
                "Stage 3: Parameterize verification for this single candidate. Stay strictly in scope.",
                STAGE_ALLOWED_TOOLS["exploit_verify"],
            )
            out = gen(prompt)
            _emit(on_event, "reasoning", stage="exploit_verify", candidate_id=cand.id, text=out)
            m = re.search(r"\{.*\}", out, re.DOTALL)
            if m:
                try:
                    pobj = json.loads(m.group(0))
                    if isinstance(pobj, dict):
                        params.update({k: v for k, v in pobj.items() if k != "cipher_seen"})
                except Exception:
                    pass

        V.verify_candidate(
            cand,
            ctx,
            params=params,
            dispatch_fn=disp,
            fetch=fetch,
            oob=oob,
            handshake_fn=handshake_fn,
        )
        _emit(
            on_event,
            "candidate_verified",
            index=idx,
            total=len(cands),
            id=cand.id,
            title=cand.title,
            kind=cand.kind,
            verdict=cand.verdict,
            reason=cand.verdict_reason,
            artifact=cand.proof_artifact,
        )

    _emit(on_event, "stage_done", stage="exploit_verify", total=len(cands))
    return cands


def _pivot_discover(ctx, verified, disp, ret, deadline, fetch=None, oob=None,
                    handshake_fn=None, on_event=None, max_origins=3):
    """Second-angle pass: a candidate that came back REFUTED or INCONCLUSIVE is
    not the end of its surface — re-open it with read-only discovery
    (page_inspect / api_discover / ffuf) so hidden endpoints, API schemas, and
    login forms behind it become new grounded candidates. Bounded by the wall-
    clock deadline and `max_origins`; never fabricates candidates (every new one
    still flows through candidates.extract_candidates with real provenance)."""
    if time.time() >= deadline:
        return []
    origins, seen = [], set()
    for c in verified:
        if c.verdict not in (V.REFUTED, V.INCONCLUSIVE):
            continue
        u = ((c.enrichment or {}).get("url") or "").strip()
        if not u:
            scheme = "https" if getattr(c, "port", None) in (443, 8443) else "http"
            u = f"{scheme}://{c.target}" + (f":{c.port}" if getattr(c, "port", None) else "")
        scoped = ctx.scope_url(u) if u else None
        if scoped and scoped not in seen:
            seen.add(scoped)
            origins.append(scoped)
        if len(origins) >= max_origins:
            break
    if not origins:
        return []

    _emit(on_event, "stage_start", stage="pivot", origins=origins)
    new_recon = {}
    for origin in origins:
        for tool, targs in (
            ("page_inspect", {"tool": "page_inspect", "target": origin}),
            ("api_discover", {"tool": "api_discover", "target": origin}),
            ("ffuf", {"tool": "ffuf", "target": origin}),
        ):
            if time.time() >= deadline:
                break
            _emit(on_event, "tool_start", stage="pivot", tool=f"run_tool:{tool}", arguments=targs)
            out = _call_tool_scoped("run_tool", targs, ctx, STAGE_ALLOWED_TOOLS["recon"], disp)
            new_recon.setdefault(tool, "")
            if out:
                new_recon[tool] += ("\n" if new_recon[tool] else "") + out
            _emit(on_event, "tool_done", stage="pivot", tool=f"run_tool:{tool}", preview=out[:300])

    if not any(new_recon.get(k) for k in ("page_inspect", "api_discover", "ffuf")):
        _emit(on_event, "stage_done", stage="pivot", count=0)
        return []

    existing = {c.id for c in verified}
    fresh = [c for c in C.extract_candidates(new_recon, ctx.target_host, ret) if c.id not in existing]
    _emit(
        on_event, "candidates_extracted", stage="pivot", count=len(fresh),
        candidates=[{"id": c.id, "kind": c.kind, "title": c.title, "severity": c.severity} for c in fresh],
    )
    if not fresh:
        _emit(on_event, "stage_done", stage="pivot", count=0)
        return []

    out = []
    for cand in fresh:
        if time.time() >= deadline:
            cand.verdict = V.SKIPPED
            cand.verdict_reason = "wall-clock deadline exceeded"
        else:
            V.verify_candidate(cand, ctx, dispatch_fn=disp, fetch=fetch, oob=oob, handshake_fn=handshake_fn)
        _emit(
            on_event, "candidate_verified", index=len(out) + 1, total=len(fresh), id=cand.id,
            title=cand.title, kind=cand.kind, verdict=cand.verdict, reason=cand.verdict_reason,
            artifact=cand.proof_artifact,
        )
        out.append(cand)
    _emit(on_event, "stage_done", stage="pivot", count=len(out))
    return out


def stage_summary(ctx: D.AgentContext, records: list[C.Candidate], gen, on_event=None) -> str:
    """Stage 5a: Model executive summary strictly over verified candidate records."""
    _emit(on_event, "stage_start", stage="summary")
    if not records:
        txt = f"No grounded vulnerability candidates were detected on {ctx.target_host}."
        _emit(on_event, "stage_done", stage="summary", summary=txt)
        return txt
    if gen is None:
        confirmed = sum(1 for c in records if c.verdict in (V.CONFIRMED_HARD, V.CONFIRMED_OBSERVED))
        txt = f"Evaluated {len(records)} grounded candidate(s) on {ctx.target_host}; {confirmed} confirmed."
        _emit(on_event, "stage_done", stage="summary", summary=txt)
        return txt

    facts = [
        {"title": c.title, "kind": c.kind, "severity": c.severity, "verdict": c.verdict, "evidence": c.proof_artifact[:200]}
        for c in records
    ]
    brief = (
        f"Write a concise 2-4 sentence executive summary for {ctx.target_host} (mode={ctx.mode}) "
        f"using ONLY these verified facts. Do NOT invent any new CVEs or findings:\n\n"
        + json.dumps(facts, ensure_ascii=False)
    )
    prompt = render_stage_prompt(
        [{"role": "user", "content": brief}],
        "Stage 5: Summarize verified findings only. No tool calls.",
        STAGE_ALLOWED_TOOLS["summary"],
    )
    out = (gen(prompt) or "").strip()
    _emit(on_event, "reasoning", stage="summary", text=out)
    _emit(on_event, "stage_done", stage="summary", summary=out)
    return out


def run_pipeline(
    target_host: str,
    url: str,
    mode: str = "safe",
    max_steps_per_stage: int = 8,
    wall_clock_sec: int = 1800,
    llm=None,
    generate_fn=None,
    dispatch_fn=None,
    retriever=None,
    fetch=None,
    oob=None,
    handshake_fn=None,
    persist: bool = True,
    on_event=None,
) -> dict:
    """Run the 5-stage Verified Pentest Pipeline and return the structured report dict."""
    host = D.canonical_host(target_host)
    if host is None:
        raise ValueError(f"Invalid single-host target: {target_host!r}")
    ctx = D.AgentContext(target_host=host, mode=mode, retriever=retriever)
    scoped_url = ctx.scope_url(url) or f"http://{host}"
    disp = dispatch_fn or D.dispatch
    ret = retriever if retriever is not None else ctx.retriever

    if generate_fn is not None:
        gen = generate_fn
    elif llm is not None:
        gen = lambda prompt, **k: L.generate_turn(llm, None, prompt, **k)
    else:
        gen = None

    deadline = time.time() + max(0, int(wall_clock_sec))
    recon = stage_recon(ctx, scoped_url, gen, disp, max_steps=max_steps_per_stage, on_event=on_event)
    cands = stage_enumerate(ctx, recon, ret, gen, disp, on_event=on_event)
    verified = stage_exploit_verify(
        ctx, cands, gen, disp, deadline,
        fetch=fetch, oob=oob, handshake_fn=handshake_fn, on_event=on_event,
    )
    verified = verified + _pivot_discover(
        ctx, verified, disp, ret, deadline, fetch=fetch, oob=oob,
        handshake_fn=handshake_fn, on_event=on_event,
    )
    summary = stage_summary(ctx, verified, gen, on_event=on_event)

    _emit(on_event, "stage_start", stage="report")
    rep = R.build_report(verified, host, mode, summary=summary)
    if persist:
        R.persist_report(rep)
    _emit(on_event, "stage_done", stage="report", report_path=rep.get("_report_path", ""))
    _emit(on_event, "done", report=rep)
    return rep


def _main(argv=None):
    ap = argparse.ArgumentParser(description="Verified Pentest Pipeline (staged recon->enumerate->verify->report)")
    ap.add_argument("--target", required=True, help="single in-scope host (IP or hostname)")
    ap.add_argument("--url", default="", help="base URL (default http://<target>)")
    ap.add_argument("--active", action="store_true", help="enable active probes (default: safe)")
    ap.add_argument("--base", action="store_true", help="use base model, no LoRA adapter")
    ap.add_argument("--no-llm", action="store_true", help="deterministic code-only pipeline (no LLM calls)")
    ap.add_argument("--backend", default=None, choices=("mlx", "transformers", "ollama", "openai_compat"))
    ap.add_argument("--wall-clock", type=int, default=1800, help="overall wall-clock budget in seconds")
    ap.add_argument("--no-persist", action="store_true", help="do not write report/feedback files")
    args = ap.parse_args(argv)

    url = args.url or f"http://{args.target}"
    mode = "active" if args.active else "safe"
    llm = None
    if not args.no_llm:
        backend = args.backend or detect_inference_backend()
        llm, _ = L.load_model(use_adapter=not args.base, backend=backend)

    rep = run_pipeline(
        args.target,
        url,
        mode=mode,
        wall_clock_sec=args.wall_clock,
        llm=llm,
        persist=not args.no_persist,
    )
    print(R.render_markdown(rep))
    if rep.get("_report_path"):
        print(f"\n[report -> {rep['_report_path']}]")


if __name__ == "__main__":
    _main()
