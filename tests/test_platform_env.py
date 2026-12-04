"""Cross-platform Windows / macOS / Linux auto-detection and backend tests."""
import os
import sys
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "agent"))
sys.path.insert(0, os.path.join(REPO, "training", "scripts"))

import llm_backend
import platform_env
import train_lora


def test_platform_summary_shape():
    s = platform_env.platform_summary()
    for key in ("os", "arch", "python", "venv_python", "torch_device",
                "has_llama_server", "inference_backend", "training_backend"):
        assert key in s
    assert s["os"] in ("darwin", "windows", "linux")
    assert s["inference_backend"] in ("openai_compat", "ollama", "transformers", "mlx")
    assert s["training_backend"] in ("cuda_peft", "cpu_peft", "unsupported", "mlx")


def test_auto_detect_mac_vs_windows(monkeypatch):
    monkeypatch.delenv("AGENT_BACKEND", raising=False)
    monkeypatch.delenv("AGENT_TRAIN_BACKEND", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    monkeypatch.delenv("ALLOW_MAC_TRAINING", raising=False)

    # macOS run-only: prefers llama-server (openai_compat), disables local training
    with mock.patch.object(platform_env, "is_mac", return_value=True), \
         mock.patch.object(platform_env, "is_arm", return_value=True), \
         mock.patch.object(platform_env.shutil, "which", side_effect=lambda b: "/opt/homebrew/bin/llama-server" if b == "llama-server" else None), \
         mock.patch.object(platform_env, "has_module", return_value=False):
        assert platform_env.detect_inference_backend() == "openai_compat"
        assert platform_env.detect_training_backend() == "unsupported"

    # macOS run-only with Ollama only (no llama-server) -> falls back to ollama
    with mock.patch.object(platform_env, "is_mac", return_value=True), \
         mock.patch.object(platform_env, "is_arm", return_value=True), \
         mock.patch.object(platform_env.shutil, "which", side_effect=lambda b: "/opt/homebrew/bin/ollama" if b == "ollama" else None), \
         mock.patch.object(platform_env, "has_module", return_value=False):
        assert platform_env.detect_inference_backend() == "ollama"
        assert platform_env.detect_training_backend() == "unsupported"

    # macOS explicit developer override ALLOW_MAC_TRAINING=1 re-enables legacy MLX training
    monkeypatch.setenv("ALLOW_MAC_TRAINING", "1")
    with mock.patch.object(platform_env, "is_mac", return_value=True), \
         mock.patch.object(platform_env, "is_arm", return_value=True):
        assert platform_env.detect_training_backend() == "mlx"
    monkeypatch.delenv("ALLOW_MAC_TRAINING", raising=False)

    # Simulate Windows with NVIDIA GPU + transformers -> cuda_peft / transformers
    with mock.patch.object(platform_env, "is_mac", return_value=False), \
         mock.patch.object(platform_env, "is_arm", return_value=False), \
         mock.patch.object(platform_env, "detect_torch_device", return_value="cuda"), \
         mock.patch.object(platform_env, "detect_nvidia_gpu", return_value={"available": True}), \
         mock.patch.object(platform_env, "has_module", side_effect=lambda m: m in ("torch", "transformers")):
        assert platform_env.detect_inference_backend() == "transformers"
        assert platform_env.detect_training_backend() == "cuda_peft"


def test_backend_env_override(monkeypatch):
    monkeypatch.setenv("AGENT_BACKEND", "ollama")
    assert platform_env.detect_inference_backend() == "ollama"
    assert "GGUF" in llm_backend.default_model_name("ollama") or llm_backend.default_model_name("ollama")

    # AGENT_BACKEND=openai_compat must be respected (used by Mac/portable llama-server)
    monkeypatch.setenv("AGENT_BACKEND", "openai_compat")
    assert platform_env.detect_inference_backend() == "openai_compat"
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    assert llm_backend._resolve_openai_base_url() == "http://127.0.0.1:8081/v1"
    assert llm_backend.default_model_name("openai_compat") == "pentest-agent"


def test_trim_turn_and_assistant_spans():
    raw = 'Think.\n<tool_call>{"name":"run_tool","arguments":{}}</tool_call>\n<|im_start|>tool\nfake'
    assert llm_backend.trim_turn(raw).endswith("</tool_call>")
    assert "<|im_start|>" not in llm_backend.trim_turn(raw)

    chatml = (
        "<|im_start|>system\nsys<|im_end|>\n"
        "<|im_start|>user\nhi<|im_end|>\n"
        "<|im_start|>assistant\nhello<|im_end|>\n"
        "<|im_start|>tool\n<tool_response>out</tool_response><|im_end|>\n"
        "<|im_start|>assistant\ndone<|im_end|>"
    )
    spans = train_lora._assistant_spans(chatml)
    assert len(spans) == 2
    assert chatml[spans[0][0]:spans[0][1]] == "hello<|im_end|>"
    assert chatml[spans[1][0]:spans[1][1]] == "done<|im_end|>"


def test_load_env_local_sets_hf_token_without_overwriting(tmp_path, monkeypatch):
    monkeypatch.delenv("HF_TOKEN", raising=False)
    monkeypatch.delenv("HUGGING_FACE_HUB_TOKEN", raising=False)
    monkeypatch.setenv("EXISTING_KEY", "keep-me")
    (tmp_path / ".env.local").write_text(
        '# comment\nexport HF_TOKEN="hf_test_123"\nEXISTING_KEY=override-me\n',
        encoding="utf-8",
    )
    loaded = platform_env.load_env_local(str(tmp_path))
    assert loaded["HF_TOKEN"] is True
    assert loaded["EXISTING_KEY"] is False
    assert os.environ["HF_TOKEN"] == "hf_test_123"
    assert os.environ["HUGGING_FACE_HUB_TOKEN"] == "hf_test_123"
    assert os.environ["EXISTING_KEY"] == "keep-me"


def test_openai_compat_auto_gbnf_local_vs_cloud(monkeypatch):
    import json
    monkeypatch.delenv("AGENT_CONSTRAINED_TOOLS", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    captured = []

    class _FakeResp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()

    def _fake_urlopen(req, timeout=300):
        captured.append((req.full_url, json.loads(req.data.decode())))
        return _FakeResp()

    with mock.patch.object(llm_backend.urllib.request, "urlopen", side_effect=_fake_urlopen):
        # Local llama-server -> GBNF grammar auto-enabled
        b_local = llm_backend.LLMBackend("openai_compat", "pentest-agent", base_url="http://127.0.0.1:8081/v1")
        b_local.generate("<|im_start|>user\nhi<|im_end|>")
        assert "grammar" in captured[-1][1]

        # Explicit AGENT_CONSTRAINED_TOOLS=0 -> disabled even locally
        monkeypatch.setenv("AGENT_CONSTRAINED_TOOLS", "0")
        b_local.generate("<|im_start|>user\nhi<|im_end|>")
        assert "grammar" not in captured[-1][1]
        monkeypatch.delenv("AGENT_CONSTRAINED_TOOLS", raising=False)

        # Remote OpenAI cloud -> GBNF grammar NOT sent by default
        b_cloud = llm_backend.LLMBackend("openai_compat", "gpt-4o-mini", base_url="https://api.openai.com/v1")
        b_cloud.generate("<|im_start|>user\nhi<|im_end|>")
        assert "grammar" not in captured[-1][1]


def test_merge_and_export_two_step_k_quant(tmp_path, monkeypatch):
    import merge_and_export as me

    fake_conv = tmp_path / "convert_hf_to_gguf.py"
    fake_conv.write_text("# stub\n", encoding="utf-8")
    fake_qbin = tmp_path / "llama-quantize"
    fake_qbin.write_text("# stub\n", encoding="utf-8")
    out_dir = tmp_path / "merged"
    out_dir.mkdir()

    calls = []

    def _fake_run(cmd, check=False):
        calls.append(cmd)
        # Simulate step 1 creating model-f16.gguf so step 2 cleanup is exercised
        if "--outfile" in cmd:
            out_f = cmd[cmd.index("--outfile") + 1]
            open(out_f, "wb").write(b"GGUF")
        return mock.Mock(returncode=0)

    with mock.patch.object(me, "find_convert_script", return_value=str(fake_conv)), \
         mock.patch.object(me, "find_quantize_bin", return_value=str(fake_qbin)), \
         mock.patch.object(me.subprocess, "run", side_effect=_fake_run):
        res = me.convert_to_gguf(str(out_dir), "q5_k_m", auto=True)
        assert os.path.basename(res) == "model-q5_k_m.gguf"
        assert len(calls) == 2
        assert "--outtype" in calls[0] and calls[0][calls[0].index("--outtype") + 1] == "f16"
        assert calls[1][0] == str(fake_qbin) and calls[1][-1] == "Q5_K_M"
        # Intermediate f16 file cleaned up by default
        assert not (out_dir / "model-f16.gguf").exists()
