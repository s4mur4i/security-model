#!/usr/bin/env python3
"""Cross-platform LLM inference backend for agent/loop.py and eval/run_eval.py.

Backends (auto-detected via agent.platform_env.detect_inference_backend(), or
override with AGENT_BACKEND=openai_compat|ollama|transformers|mlx):

  * openai_compat : Default on macOS (run-only) for local `llama-server` GGUF
                    serving with GBNF constrained tool decoding, and also works
                    with vLLM, LM Studio, OpenAI, OpenRouter, or Gemini OpenAI API
                    via OPENAI_BASE_URL / base_url + OPENAI_API_KEY / api_key_env.
  * ollama        : Local Ollama HTTP API (OLLAMA_HOST, default
                    http://127.0.0.1:11434) using raw ChatML prompt completion.
  * transformers  : Windows / Linux CUDA (or CPU). Loads NousResearch/Hermes-3-
                    Llama-3.1-8B (or AGENT_MODEL), uses 4-bit bitsandbytes if
                    available on CUDA else bf16/fp16, and attaches a PEFT LoRA
                    adapter when present.
  * mlx           : Legacy macOS Apple Silicon opt-in (only when `mlx_lm` is
                    explicitly installed). No GBNF grammar support.
"""
import concurrent.futures
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

from platform_env import detect_inference_backend, detect_torch_device, has_module

DEFAULT_MLX_MODEL = os.environ.get("AGENT_MLX_MODEL", "mlx-community/Hermes-3-Llama-3.1-8B-4bit")
DEFAULT_HF_MODEL = os.environ.get("AGENT_HF_MODEL", "NousResearch/Hermes-3-Llama-3.1-8B")
DEFAULT_OLLAMA_MODEL = os.environ.get(
    "AGENT_OLLAMA_MODEL", "hf.co/NousResearch/Hermes-3-Llama-3.1-8B-GGUF"
)
DEFAULT_OPENAI_MODEL = os.environ.get("AGENT_OPENAI_MODEL", "")
DEFAULT_LOCAL_LLAMA_URL = "http://127.0.0.1:8081/v1"


def _is_local_url(url: str) -> bool:
    low = (url or "").lower()
    return any(h in low for h in ("127.0.0.1", "localhost", "0.0.0.0", "[::1]", "host.docker.internal"))


def _resolve_openai_base_url(base_url: str | None = None, api_key_env: str = "OPENAI_API_KEY") -> str:
    """Resolve OpenAI-compatible base URL: explicit arg -> OPENAI_BASE_URL ->
    cloud OpenAI if an API key is present, otherwise local llama-server."""
    if base_url:
        return base_url.rstrip("/")
    env_url = os.environ.get("OPENAI_BASE_URL", "").strip()
    if env_url:
        return env_url.rstrip("/")
    if os.environ.get(api_key_env, "").strip():
        return "https://api.openai.com/v1"
    return DEFAULT_LOCAL_LLAMA_URL

STOP_MARKERS = ("</tool_call>", "<|im_end|>", "<|im_start|>")
_CHATML_TURN_RE = re.compile(r"<\|im_start\|>(system|user|assistant|tool)\n(.*?)<\|im_end\|>", re.DOTALL)

# --- MLX single-thread executor --------------------------------------------
# mlx_lm's `generation_stream` is a *thread-local* MLX Stream created at import
# time. A model loaded (adapter-fused) on one thread binds lazy ops to that
# thread's stream; evaluating them on another thread raises
# "There is no Stream(gpu, N) in current thread." Textual/web servers call
# generate() from worker threads != the loader thread, so we pin ALL MLX work
# (load + every generate) onto one dedicated thread. Calls from other threads
# submit here and block on the result; a call already on this thread runs
# inline (no self-deadlock).
_MLX_THREAD_PREFIX = "mlx-infer"
_mlx_executor = None
_mlx_executor_lock = threading.Lock()


def mlx_executor() -> "concurrent.futures.ThreadPoolExecutor":
    global _mlx_executor
    if _mlx_executor is None:
        with _mlx_executor_lock:
            if _mlx_executor is None:
                _mlx_executor = concurrent.futures.ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix=_MLX_THREAD_PREFIX
                )
    return _mlx_executor


def run_on_mlx_thread(fn, *args, **kwargs):
    """Run fn on the dedicated MLX thread (inline if already on it)."""
    if threading.current_thread().name.startswith(_MLX_THREAD_PREFIX):
        return fn(*args, **kwargs)
    return mlx_executor().submit(lambda: fn(*args, **kwargs)).result()


def chatml_to_messages(prompt: str) -> list[dict]:
    """Parse our rendered ChatML prompt into standard OpenAI chat messages.
    Tool turns are mapped to user role with <tool_response> intact so every
    OpenAI-compatible server accepts them without requiring provider-specific
    tool_call_id metadata."""
    msgs = []
    for role, body in _CHATML_TURN_RE.findall(prompt):
        mapped = "user" if role == "tool" else role
        msgs.append({"role": mapped, "content": body.strip()})
    if not msgs:
        msgs.append({"role": "user", "content": prompt})
    return msgs


def _native_tool_calls_to_chatml(tool_calls: list | None) -> str:
    """Render OpenAI-style native `tool_calls` into ChatML <tool_call> text so the loop's
    parser handles them. `arguments` may be a JSON string or dict; invalid/missing-name or
    non-dict call/function entries are skipped (never silently dropped as an empty answer).
    Protocol-significant `<`/`>` are escaped as `\\u003c`/`\\u003e` so an embedded
    <tool_call>/</tool_call> cannot break the ChatML framing (json.loads decodes them back)."""
    if not isinstance(tool_calls, list):
        return ""
    out = []
    for tc in tool_calls:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function")
        if not isinstance(fn, dict):
            continue
        name = fn.get("name")
        args = fn.get("arguments")
        if not isinstance(name, str) or not name:
            continue
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:
                args = {}
        if not isinstance(args, dict):
            args = {}
        body = json.dumps({"name": name, "arguments": args}, ensure_ascii=False)
        body = body.replace("<", "\\u003c").replace(">", "\\u003e")
        out.append('<tool_call>' + body + '</tool_call>')
    return "\n".join(out)


def default_model_name(backend: str | None = None) -> str:
    b = backend or detect_inference_backend()
    if os.environ.get("AGENT_MODEL"):
        return os.environ["AGENT_MODEL"]
    if b == "mlx":
        return DEFAULT_MLX_MODEL
    if b == "ollama":
        return DEFAULT_OLLAMA_MODEL
    if b == "openai_compat":
        if DEFAULT_OPENAI_MODEL:
            return DEFAULT_OPENAI_MODEL
        base = _resolve_openai_base_url()
        return "pentest-agent" if _is_local_url(base) else "gpt-4o-mini"
    return DEFAULT_HF_MODEL


_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>\s*", re.DOTALL | re.IGNORECASE)


def trim_turn(text: str) -> str:
    """Cut at the first turn boundary, strip hidden `<think>` blocks if any,
    and keep a closed </tool_call> intact."""
    text = text.split("<|im_end|>", 1)[0].split("<|im_start|>", 1)[0]
    text = _THINK_BLOCK_RE.sub("", text)
    cut = text.find("</tool_call>")
    if cut != -1:
        text = text[: cut + len("</tool_call>")]
    return text


def build_tool_call_gbnf() -> str:
    """Return a compact GBNF grammar for llama.cpp server constraining output to
    either free-text reasoning + a valid `<tool_call>{"name":...,"arguments":{...}}</tool_call>`
    JSON object, OR a plain final answer (no malformed/unclosed tool tags)."""
    return (
        'root ::= thought toolcall | plain\n'
        'thought ::= [^<]*\n'
        'plain ::= [^<]+\n'
        'toolcall ::= "<tool_call>" ws "{" ws "\\"name\\"" ws ":" ws toolname ws "," ws "\\"arguments\\"" ws ":" ws obj ws "}" ws "</tool_call>"\n'
        'toolname ::= "\\"run_tool\\"" | "\\"http_request\\"" | "\\"cve_lookup\\"" | "\\"knowledge_lookup\\"" | "\\"run_exploit\\"" | "\\"run_command\\"" | "\\"write_report\\""\n'
        'obj ::= "{" ws (pair (ws "," ws pair)*)? ws "}"\n'
        'pair ::= string ws ":" ws value\n'
        'value ::= string | number | obj | arr | "true" | "false" | "null"\n'
        'arr ::= "[" ws (value (ws "," ws value)*)? ws "]"\n'
        'string ::= "\\"" ([^"\\\\\\x00-\\x1f] | "\\\\" (["\\\\/bfnrt] | "u" [0-9a-fA-F]{4}))* "\\""\n'
        'number ::= "-"? ("0" | [1-9] [0-9]*) ("." [0-9]+)? ([eE] [+-]? [0-9]+)?\n'
        'ws ::= [ \\t\\n\\r]*\n'
    )


def wait_for_server(base_url: str, timeout: float = 120.0, interval: float = 2.0) -> bool:
    """Poll an OpenAI-compatible server (llama-server / vLLM) until it answers
    `/health` (server root) or `/v1/models`. Returns True when ready, False on timeout."""
    base = _resolve_openai_base_url(base_url)
    root = base[:-3] if base.endswith("/v1") else base
    endpoints = [f"{root}/health", f"{base}/models"]
    if root != base:
        endpoints.append(f"{base}/health")
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        for url in endpoints:
            try:
                with urllib.request.urlopen(url, timeout=3) as resp:
                    if resp.status < 500:
                        return True
            except urllib.error.HTTPError as exc:
                # 404 on /v1/health is normal for llama-server; try next endpoint
                last_err = exc
                if exc.code in (401, 403):
                    return True
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        time.sleep(interval)
    print(f"[warn] server at {base} not ready within {timeout:.0f}s: {last_err}", flush=True)
    return False


class LLMBackend:
    """Unified handle returned by load_backend()."""

    def __init__(self, backend: str, model_name: str, adapter_path: str | None = None,
                 model=None, tokenizer=None, base_url: str | None = None,
                 api_key_env: str = "OPENAI_API_KEY"):
        self.backend = backend
        self.model_name = model_name
        self.adapter_path = adapter_path
        self.model = model
        self.tokenizer = tokenizer
        self.base_url = base_url
        self.api_key_env = api_key_env

    def generate(self, prompt: str, max_tokens: int = 900, temp: float = 0.0) -> str:
        if self.backend == "mlx":
            return self._gen_mlx(prompt, max_tokens, temp)
        if self.backend == "transformers":
            return self._gen_transformers(prompt, max_tokens, temp)
        if self.backend == "ollama":
            return self._gen_ollama(prompt, max_tokens, temp)
        if self.backend == "openai_compat":
            return self._gen_openai_compat(prompt, max_tokens, temp)
        raise RuntimeError(f"Unsupported backend: {self.backend}")

    def _gen_mlx(self, prompt: str, max_tokens: int, temp: float) -> str:
        # Pin to the dedicated MLX thread: the generation loop below drives the
        # lazy GPU evaluation, which must run on the same thread the model was
        # loaded on (mlx_lm's generation_stream is thread-local).
        return run_on_mlx_thread(self._gen_mlx_inline, prompt, max_tokens, temp)

    def _gen_mlx_inline(self, prompt: str, max_tokens: int, temp: float) -> str:
        from mlx_lm import stream_generate
        try:
            from mlx_lm.sample_utils import make_sampler
            sampler = make_sampler(temp=temp)
            stream = stream_generate(
                self.model, self.tokenizer, prompt, max_tokens=max_tokens, sampler=sampler
            )
        except Exception:
            stream = stream_generate(self.model, self.tokenizer, prompt, max_tokens=max_tokens)
        text = ""
        for resp in stream:
            text += resp.text
            if any(m in text for m in STOP_MARKERS):
                break
        return trim_turn(text)

    def _gen_transformers(self, prompt: str, max_tokens: int, temp: float) -> str:
        import torch
        from transformers import StoppingCriteria, StoppingCriteriaList

        tok = self.tokenizer
        inputs = tok(prompt, return_tensors="pt", add_special_tokens=False)
        device = next(self.model.parameters()).device
        inputs = {k: v.to(device) for k, v in inputs.items()}
        prompt_len = inputs["input_ids"].shape[1]

        class _MarkerStop(StoppingCriteria):
            def __call__(self, input_ids, scores, **kwargs):
                # Decode only a bounded tail window (O(1) per token instead of O(N^2));
                # longest stop marker is </tool_call> (~5-6 tokens), so 32 is ample.
                start = max(prompt_len, input_ids.shape[1] - 32)
                tail = tok.decode(input_ids[0][start:], skip_special_tokens=False)
                return any(m in tail for m in STOP_MARKERS)

        gen_kw = {
            "max_new_tokens": max_tokens,
            "do_sample": temp > 0.0,
            "pad_token_id": tok.eos_token_id,
            "stopping_criteria": StoppingCriteriaList([_MarkerStop()]),
        }
        if temp > 0.0:
            gen_kw["temperature"] = temp

        with torch.inference_mode():
            out_ids = self.model.generate(**inputs, **gen_kw)
        text = tok.decode(out_ids[0][prompt_len:], skip_special_tokens=False)
        del inputs, out_ids
        if device.type == "cuda":
            torch.cuda.empty_cache()
        return trim_turn(text)

    def _gen_ollama(self, prompt: str, max_tokens: int, temp: float) -> str:
        host = (self.base_url or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")).rstrip("/")
        eff_prompt = prompt
        # In raw ChatML mode, Qwen3 ignores Ollama's `think` flag and still opens
        # <think> blocks unless pre-closed with an empty <think>\n\n</think>\n.
        if "qwen3" in (self.model_name or "").lower() and os.environ.get("AGENT_OLLAMA_THINK", "0") != "1":
            if eff_prompt.rstrip().endswith("<|im_start|>assistant"):
                eff_prompt = eff_prompt + "<think>\n\n</think>\n"
        payload = {
            "model": self.model_name,
            "prompt": eff_prompt,
            "raw": True,
            "stream": False,
            "options": {
                "temperature": temp,
                "num_predict": max_tokens,
                "num_ctx": int(os.environ.get("AGENT_OLLAMA_NUM_CTX", "8192")),
                "stop": ["<|im_end|>", "<|im_start|>"],
            },
        }
        if "qwen3" in (self.model_name or "").lower() and os.environ.get("AGENT_OLLAMA_THINK", "0") != "1":
            payload["think"] = False
        body = json.dumps(payload).encode("utf-8")
        last_err = None
        for attempt in range(2):
            req = urllib.request.Request(
                f"{host}/api/generate",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=300) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                return trim_turn(data.get("response", ""))
            except urllib.error.HTTPError as e:
                last_err = e
                if e.code in (500, 502, 503) and attempt == 0:
                    time.sleep(2.0)
                    continue
                raise
        raise last_err

    def _gen_openai_compat(self, prompt: str, max_tokens: int, temp: float) -> str:
        base = _resolve_openai_base_url(self.base_url, self.api_key_env)
        api_key = os.environ.get(self.api_key_env, "").strip()
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        if "openrouter.ai" in base.lower():
            headers["HTTP-Referer"] = "https://github.com/s4mur4i/security-model"
            headers["X-Title"] = "security-model-benchmark"
        payload = {
            "model": self.model_name,
            "messages": chatml_to_messages(prompt),
            "temperature": temp,
            "max_tokens": max_tokens,
            "stop": ["<|im_end|>", "<|im_start|>"],
        }
        constrained_env = os.environ.get("AGENT_CONSTRAINED_TOOLS", "").strip().lower()
        use_gbnf = (
            constrained_env == "1"
            or (constrained_env == "" and _is_local_url(base))
        )
        if use_gbnf:
            # Supported natively by llama.cpp server (`llama-server`); enables
            # logit-level schema-valid <tool_call> JSON with optional thought text.
            payload["grammar"] = build_tool_call_gbnf()
        elif os.environ.get("AGENT_NATIVE_TOOLS", "").strip().lower() == "1":
            # Opt-in native function calling for cloud/OpenRouter backends. Native
            # tool_calls in the response are rendered to ChatML by _native_tool_calls_to_chatml.
            from trajectory_schema import AGENT_TOOLS  # noqa: E402
            payload["tools"] = AGENT_TOOLS
            payload["tool_choice"] = "auto"
        body_bytes = json.dumps(payload).encode("utf-8")
        last_err = None
        for attempt in range(5):
            req = urllib.request.Request(
                f"{base}/chat/completions",
                data=body_bytes,
                headers=headers,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                msg = ((data.get("choices") or [{}])[0].get("message")) or {}
                content = msg.get("content") or ""
                # A backend may return native tool_calls (with empty content); render them
                # as ChatML so the loop parser handles them instead of a silent empty answer.
                native = _native_tool_calls_to_chatml(msg.get("tool_calls"))
                if native:
                    content = (content.strip() + "\n" if content.strip() else "") + native
                return trim_turn(content)
            except urllib.error.HTTPError as e:
                last_err = e
                if e.code in (429, 500, 502, 503, 504) and attempt < 4:
                    time.sleep(min(30.0, 2.0 * (2 ** attempt)))
                    continue
                raise
            except (urllib.error.URLError, TimeoutError) as e:
                last_err = e
                if attempt < 4:
                    time.sleep(min(30.0, 2.0 * (2 ** attempt)))
                    continue
                raise
        raise last_err


def load_backend(adapter_path: str | None = None, backend: str | None = None,
                 model_name: str | None = None, base_url: str | None = None,
                 api_key_env: str = "OPENAI_API_KEY") -> LLMBackend:
    """Load the active inference backend for the current platform."""
    b = backend or detect_inference_backend()
    mname = model_name or default_model_name(b)

    if b == "mlx":
        from mlx_lm import load
        kw = {}
        if adapter_path and os.path.isdir(adapter_path) and os.path.exists(
            os.path.join(adapter_path, "adapters.safetensors")
        ):
            kw["adapter_path"] = adapter_path
        # Load on the dedicated MLX thread so the model's thread-local GPU
        # stream matches the thread every generate() later runs on.
        model, tok = run_on_mlx_thread(load, mname, **kw)
        return LLMBackend("mlx", mname, kw.get("adapter_path"), model=model, tokenizer=tok)

    if b == "transformers":
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer

        device = detect_torch_device()
        tok = AutoTokenizer.from_pretrained(mname)
        load_kw = {}
        if device == "cuda":
            if has_module("bitsandbytes") and os.environ.get("AGENT_LOAD_4BIT", "1") == "1":
                from transformers import BitsAndBytesConfig
                load_kw["quantization_config"] = BitsAndBytesConfig(
                    load_in_4bit=True,
                    bnb_4bit_compute_dtype=torch.bfloat16,
                    bnb_4bit_quant_type="nf4",
                    bnb_4bit_use_double_quant=True,
                )
                load_kw["device_map"] = "auto"
            else:
                load_kw["torch_dtype"] = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
                load_kw["device_map"] = "auto"
        else:
            load_kw["torch_dtype"] = torch.float32

        model = AutoModelForCausalLM.from_pretrained(mname, **load_kw)
        used_adapter = None
        if adapter_path and os.path.isdir(adapter_path) and os.path.exists(
            os.path.join(adapter_path, "adapter_config.json")
        ):
            from peft import PeftModel
            model = PeftModel.from_pretrained(model, adapter_path)
            used_adapter = adapter_path
        model.eval()
        return LLMBackend("transformers", mname, used_adapter, model=model, tokenizer=tok)

    if b == "ollama":
        return LLMBackend("ollama", mname, adapter_path=None, base_url=base_url)

    if b == "openai_compat":
        return LLMBackend("openai_compat", mname, adapter_path=None,
                          base_url=base_url, api_key_env=api_key_env)

    raise RuntimeError(f"Unknown backend: {b}")
