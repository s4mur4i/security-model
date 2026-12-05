#!/usr/bin/env python3
"""Call an OpenRouter model (e.g. GPT-6 Astra) as an independent cross-family critic.

Reads prompt material from files (--file, repeatable) and writes the model's
response + any reasoning summary to --out. The API key is read from the
OPENROUTER_API_KEY env var or <repo>/.env.local — never printed.

Usage:
  python critic_call.py --model openai/gpt-6-astra --effort high \
      --system "You are the independent critic..." \
      --file F00/contract-v1.md --file FINDINGS-REVERIFICATION.md \
      --out F00/review-gpt6astra-v1.md
"""
import argparse, json, os, sys, time, urllib.request, urllib.error

def _find_repo(start):
    d = os.path.dirname(os.path.abspath(start))
    for _ in range(8):
        if os.path.exists(os.path.join(d, ".git")) or os.path.exists(os.path.join(d, ".env.local")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return d


REPO = _find_repo(__file__)
BASE = "https://openrouter.ai/api/v1"


def load_env(path):
    out = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def get_key():
    k = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not k:
        env_path = os.path.join(REPO, ".env.local")
        if os.path.exists(env_path):
            k = load_env(env_path).get("OPENROUTER_API_KEY", "").strip()
    return k


def call(model, effort, system, user, max_tokens):
    key = get_key()
    if not key:
        raise SystemExit("no OPENROUTER_API_KEY (env or .env.local)")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {key}",
        "HTTP-Referer": "https://github.com/s4mur4i/security-model",
        "X-Title": "security-model-independent-critic",
    }
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_tokens": max_tokens,
    }
    if effort:
        payload["reasoning"] = {"effort": effort}
    body = json.dumps(payload).encode("utf-8")
    last_err = None
    for attempt in range(4):
        req = urllib.request.Request(BASE + "/chat/completions", data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=600) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            msg = (((data.get("choices") or [{}])[0].get("message")) or {})
            content = msg.get("content") or ""
            reasoning = msg.get("reasoning") or ""
            usage = data.get("usage") or {}
            return {
                "model": data.get("model", model),
                "content": content,
                "reasoning": reasoning,
                "usage": usage,
                "finish_reason": ((data.get("choices") or [{}])[0].get("finish_reason")),
            }
        except urllib.error.HTTPError as e:
            last_err = e
            detail = e.read().decode("utf-8", "ignore")[:500]
            # If reasoning param is unsupported, retry without it.
            if effort and e.code == 400 and "reasoning" in detail.lower():
                payload.pop("reasoning", None)
                body = json.dumps(payload).encode("utf-8")
                effort = None
                continue
            if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(min(30.0, 2.0 * (2 ** attempt)))
                continue
            raise SystemExit(f"HTTP {e.code}: {detail}")
    raise SystemExit(f"failed after retries: {last_err}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="openai/gpt-6-astra")
    ap.add_argument("--effort", default="high")
    ap.add_argument("--max-tokens", type=int, default=16000)
    ap.add_argument("--system", required=True)
    ap.add_argument("--system-file", default="")
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--user-prefix", default="")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    system = args.system
    if args.system_file:
        with open(args.system_file, encoding="utf-8") as fh:
            system = fh.read().strip()

    parts = []
    for f in args.file:
        with open(f, "rb") as fh:
            raw = fh.read()
        text = None
        for enc in ("utf-8", "utf-16", "utf-16-le"):
            try:
                text = raw.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if text is None:
            text = raw.decode("utf-8", "replace")
        parts.append(f"### FILE: {f}\n```\n{text}\n```")
    if args.user_prefix:
        parts.insert(0, args.user_prefix)
    user = "\n\n".join(parts)

    res = call(args.model, args.effort, system, user, args.max_tokens)
    out_path = args.out
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(f"# Independent critic review\n\n")
        fh.write(f"- model resolved: `{res['model']}`\n")
        fh.write(f"- finish_reason: `{res['finish_reason']}`\n")
        fh.write(f"- usage: {json.dumps(res['usage'])}\n\n")
        if res.get("reasoning"):
            fh.write("## Reasoning (summary)\n\n")
            fh.write(res["reasoning"].strip() + "\n\n")
        fh.write("## Verdict\n\n")
        fh.write(res["content"].strip() + "\n")
    print(f"WROTE {out_path}  (content_len={len(res['content'])}, reasoning_len={len(res.get('reasoning') or '')})")


if __name__ == "__main__":
    main()
