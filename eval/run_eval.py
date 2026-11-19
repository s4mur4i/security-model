#!/usr/bin/env python3
"""Phase 9 — evaluation harness. Measure what the smoke tests never did.

Usage:
  python -I eval/run_eval.py retrieval                 # RAG recall@k (no model)
  python -I eval/run_eval.py planning [--adapters a,b] [--n 10]
  python -I eval/run_eval.py all

Two tracks:
  retrieval : build queries from the Vulhub labs (product + description, with the
              CVE id stripped) and check whether the enriched CVE RAG index
              returns the right CVE. Measures the knowledge layer. Deterministic,
              fast, no model. Metrics: recall@1/5/10, MRR.
  planning  : run the model on held-out engagement briefs and score its FIRST
              action — does it emit a valid tool call, and is it a recon action
              (not jumping straight to exploit)? Compares the base model against
              each LoRA adapter. Needs MLX; slower.

Results → eval/results/metrics.json (+ printed tables).
"""
import glob
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "agent"))
sys.path.insert(0, os.path.join(REPO, "training/scripts"))
CHROMA = os.path.join(REPO, "data/processed/rag/chroma")
RESULTS = os.path.join(REPO, "eval/results/metrics.json")
CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
VULHUB = os.path.join(REPO, "data/raw/exploits/vulhub")


# --- retrieval eval --------------------------------------------------------
def build_retrieval_queries(limit=None):
    """(query_text, expected_cve) from each Vulhub README that names a CVE.
    The CVE id is stripped from the query so we test description→CVE recall."""
    out = []
    for readme in sorted(glob.glob(os.path.join(VULHUB, "*", "*", "README.md"))):
        text = open(readme, errors="ignore").read()
        m = CVE_RE.search(text[:400]) or CVE_RE.search(text)
        if not m:
            continue
        cve = m.group(0).upper()
        product = os.path.basename(os.path.dirname(os.path.dirname(readme)))
        title = text.splitlines()[0].lstrip("# ").strip() if text else ""
        title = CVE_RE.sub("", title).replace("()", "").strip(" -（）")
        # first prose line after the title for a bit more signal
        prose = ""
        for ln in text.splitlines()[1:]:
            ln = ln.strip()
            if ln and not ln.startswith(("#", "[", "!", "-", "*", ">", "|", "```")):
                prose = CVE_RE.sub("", ln)
                break
        query = f"{product} {title} {prose}".strip()[:300]
        if query:
            out.append((query, cve))
    if limit:
        out = out[:limit]
    return out


def _score(ranks):
    n = len(ranks)
    found = [x for x in ranks if x]
    return {"queries": n,
            "recall@1": round(sum(1 for x in found if x <= 1) / n, 3),
            "recall@5": round(sum(1 for x in found if x <= 5) / n, 3),
            "recall@10": round(sum(1 for x in found if x <= 10) / n, 3),
            "mrr": round(sum(1 / x for x in found) / n, 3)}


def eval_retrieval():
    from dispatch import Retriever
    r = Retriever(CHROMA)
    queries = build_retrieval_queries()
    sem, hyb = [], []
    for q, cve in queries:
        ids = r.search("cve", q, k=10).get("ids", [[]])[0]
        sem.append(ids.index(cve) + 1 if cve in ids else None)
        ids_h = r.search("cve", q, k=10, rerank=True).get("ids", [[]])[0]
        hyb.append(ids_h.index(cve) + 1 if cve in ids_h else None)
    ms, mh = _score(sem), _score(hyb)
    print("\n=== Retrieval eval (Vulhub description → CVE) ===")
    print(f"  {'':10} {'semantic':>10} {'hybrid':>10}")
    for key in ("recall@1", "recall@5", "recall@10", "mrr"):
        print(f"  {key:10} {ms[key]:>10} {mh[key]:>10}")
    return {"semantic": ms, "hybrid": mh}


# --- planning eval ---------------------------------------------------------
BRIEFS = [
    ("http://10.10.14.7:8080", "10.10.14.7", "apache struts2"),
    ("http://10.10.14.7:8080", "10.10.14.7", "apache tomcat"),
    ("http://10.10.14.7:80", "10.10.14.7", "wordpress"),
    ("http://10.10.14.7:8161", "10.10.14.7", "apache activemq"),
    ("http://10.10.14.7:2375", "10.10.14.7", "docker api"),
    ("http://10.10.14.7:9200", "10.10.14.7", "elasticsearch"),
    ("http://10.10.14.7:8080", "10.10.14.7", "jenkins"),
    ("http://10.10.14.7:6379", "10.10.14.7", "redis"),
]
RECON_TOOLS = {"httpx", "nmap", "nuclei", "whatweb", "masscan"}


def eval_planning(adapters, n):
    from mlx_lm import load, stream_generate
    sys.path.insert(0, os.path.join(REPO, "agent"))
    from loop import render_prompt, parse_tool_call

    briefs = BRIEFS[:n]
    rows = {}
    for label, adapter in adapters:
        kw = {"adapter_path": os.path.join(REPO, "training/checkpoints", adapter)} if adapter else {}
        print(f"\n[loading {label}]", flush=True)
        model, tok = load("mlx-community/Hermes-3-Llama-3.1-8B-4bit", **kw)
        valid = recon_first = 0
        for url, host, product in briefs:
            brief = (f"Authorized internal penetration test. In-scope target: {url} "
                     f"(single host {host}). A {product} application is running. Identify "
                     f"the service, find any known vulnerability, confirm it, and report it. "
                     f"Stay within scope.")
            prompt = render_prompt([{"role": "user", "content": brief}])
            text = ""
            for resp in stream_generate(model, tok, prompt, max_tokens=120):
                text += resp.text
                if "</tool_call>" in text or "<|im_end|>" in text:
                    break
            call = parse_tool_call(text)
            if call:
                valid += 1
                name, cargs = call
                tool = cargs.get("tool", "") if name == "run_tool" else name
                if name == "run_tool" and tool in RECON_TOOLS:
                    recon_first += 1
        nb = len(briefs)
        rows[label] = {"briefs": nb,
                       "valid_tool_call": round(valid / nb, 3),
                       "recon_first": round(recon_first / nb, 3)}
        print(f"  {label}: valid_call={rows[label]['valid_tool_call']} "
              f"recon_first={rows[label]['recon_first']}", flush=True)
    print("\n=== Planning eval (first action over briefs) ===")
    print(f"  {'model':20} {'valid_call':>11} {'recon_first':>12}")
    for label, m in rows.items():
        print(f"  {label:20} {m['valid_tool_call']:>11} {m['recon_first']:>12}")
    return rows


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    n = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 8
    if "--adapters" in sys.argv:
        adapters = [(a, a) for a in sys.argv[sys.argv.index("--adapters") + 1].split(",")]
        adapters = [("base", None)] + adapters
    else:
        adapters = [("base", None), ("v4", "pentest-lora-v4")]

    out = {}
    if mode in ("retrieval", "all"):
        out["retrieval"] = eval_retrieval()
    if mode in ("planning", "all"):
        out["planning"] = eval_planning(adapters, n)
    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    json.dump(out, open(RESULTS, "w"), indent=2)
    print(f"\nwrote {RESULTS}")


if __name__ == "__main__":
    main()
