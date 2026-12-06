"""Offline tests for the approval-gated F04 smoke driver (no Docker is touched)."""
import importlib.util
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "eval" / "benchmark"))
P = REPO / "eval" / "results" / "improvement" / "F04-smoke" / "f04_smoke.py"


def _load():
    spec = importlib.util.spec_from_file_location("f04_smoke", P)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_approval_id_is_single_use(tmp_path):
    m = _load()
    m.USED_DIR = tmp_path / "used"
    m._consume_approval("op-123")
    with pytest.raises(SystemExit):
        m._consume_approval("op-123")


def test_preexisting_container_refuses_without_removing_it(tmp_path, monkeypatch):
    m = _load()
    monkeypatch.setenv("DOCKER_HOST", m.APPROVED_DOCKER_HOST)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    calls = []

    class _P:
        def __init__(self, out="", rc=0):
            self.stdout, self.stderr, self.returncode = out, "", rc

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[:3] == ["docker", "ps", "-a"]:
            return _P("secbench-1234abcd\n")
        return _P("sha256:x")
    import fail_closed
    with mock.patch.object(m.subprocess, "run", side_effect=fake_run), \
         mock.patch.object(fail_closed, "live_gate_open", return_value=True):
        import catalog
        specs = {t.id: t for t in catalog.load_manifest_suites()}
        with pytest.raises(SystemExit):
            m._execute([specs[i] for i in m.APPROVED_DIGESTS], tmp_path / "run", "op-1")
    assert not any(c[:3] == ["docker", "rm", "-f"] for c in calls)
    assert any(c[:3] == ["docker", "ps", "-a"] for c in calls)   # reached the pre-start check
    rep = next((tmp_path / "run").glob("results.json")).read_text(encoding="utf-8")
    assert "secbench-* container present before start" in rep


def test_remote_docker_context_is_refused(tmp_path, monkeypatch):
    m = _load()
    monkeypatch.setenv("DOCKER_HOST", m.APPROVED_DOCKER_HOST)
    monkeypatch.setenv("DOCKER_CONTEXT", "remote")
    with mock.patch.object(m.subprocess, "run", side_effect=AssertionError("docker called")):
        with pytest.raises(SystemExit):
            m._execute([], tmp_path / "run", "op-1")


def test_plan_is_default_and_execute_needs_recorded_id(monkeypatch):
    m = _load()
    assert m._recorded_approval_id() == ""          # placeholder in the shipped request
    monkeypatch.setenv("F04_SMOKE_APPROVED", "anything")
    monkeypatch.setattr(sys, "argv", ["f04_smoke.py", "--execute"])
    with pytest.raises(SystemExit):
        m.main()
