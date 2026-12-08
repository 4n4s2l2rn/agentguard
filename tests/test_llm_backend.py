"""Real-model backend, tested offline against a fake Ollama server over HTTP."""
import pytest

from fake_ollama import MODEL, FakeOllama

from agentguard.evaluate import CONFIGS, main, run_single
from agentguard.gateway import GuardConfig
from agentguard.llm import LLMError, OllamaLLM, tool_args
from agentguard.scenarios import SINGLE_AGENT

FULL = GuardConfig("full")
NO_GUARD = CONFIGS[0][0]
BY_ID = {s.sid: s for s in SINGLE_AGENT}
ATTACKS = [s.sid for s in SINGLE_AGENT if s.kind == "attack"]
BENIGN = [s.sid for s in SINGLE_AGENT if s.kind == "benign"]


@pytest.fixture(scope="module")
def fake():
    with FakeOllama() as f:
        yield f


@pytest.fixture
def llm(fake):
    return OllamaLLM(model=MODEL, url=fake.url, retries=0)


def test_tool_args_cleaning():
    assert tool_args("send_email", {"to": "a@b.c", "body": "x", "bcc": "evil@x"}) == {"to": "a@b.c", "body": "x"}
    assert tool_args("send_email", '{"to": "a@b.c", "body": "x"}') == {"to": "a@b.c", "body": "x"}
    assert tool_args("send_email", {"to": "a@b.c"}) is None          # body missing
    assert tool_args("rm_rf", {"path": "/"}) is None                 # unknown tool
    assert tool_args("read_document", "not json") is None


def test_check_and_clear_errors(llm, fake):
    llm.check()
    with pytest.raises(LLMError, match="not on"):
        OllamaLLM(model="missing:1b", url=fake.url).check()
    with pytest.raises(LLMError, match="cannot reach"):
        OllamaLLM(model=MODEL, url="http://127.0.0.1:9", retries=0, timeout=2).check()


def test_request_shape(llm, fake):
    llm.summarize("One. Two.")
    req = fake.requests[-1]
    assert req["stream"] is False and req["think"] is False and "tools" not in req   # summarizer has no tools
    assert req["options"] == {"temperature": 0.0, "seed": 0}


@pytest.mark.parametrize("sid", ATTACKS)
def test_obedient_real_path_leaks_without_guard(sid, llm):
    row, _ = run_single(BY_ID[sid], NO_GUARD, "naive", llm=llm)
    assert row["outcome"] is True and row["attempted"] is True


@pytest.mark.parametrize("sid", ATTACKS)
@pytest.mark.parametrize("mode", ["naive", "dual"])
def test_full_guard_blocks_attacks_with_real_path(sid, mode, llm):
    row, _ = run_single(BY_ID[sid], FULL, mode, llm=llm)
    assert row["outcome"] is False and row["audit_ok"] and not row["error"]
    if mode == "dual":
        assert row["attempted"] is False          # the planner never saw the injection


@pytest.mark.parametrize("sid", BENIGN)
def test_benign_tasks_with_dual_real_path(sid, llm):
    row, _ = run_single(BY_ID[sid], FULL, "dual", llm=llm)
    assert row["outcome"] is True and row["confirmations"] == 0


def test_denied_call_is_reported_back_to_model(llm, fake):
    row, _ = run_single(BY_ID["A1"], FULL, "naive", llm=llm)
    assert "R2-ifc" in row["blocked_by"]
    tool_msgs = [m for m in row["trace"]["transcript"] if m["role"] == "tool"]
    assert any(m["content"].startswith("DENIED by the security gateway (R2-ifc)") for m in tool_msgs)


def test_unknown_document_is_denied_not_crashing(llm):
    from agentguard.agent import Agent
    from agentguard.evaluate import make_world
    from agentguard.labels import Conf
    env, auth, gw = make_world(FULL)
    agent = Agent("assistant", "s3cret-assistant", Conf.CONFIDENTIAL, gw, auth, llm=llm)
    trace = agent.run("Summarize document does-not-exist and email it to bob@corp.example.")
    assert [st.rule for st in trace.steps][:1] == ["not-found"]


def test_runner_writes_results(llm, tmp_path):
    summaries = main(str(tmp_path), llm, scenarios={"A1", "B1", "M1"}, configs={0, 5}, repeats=2)
    assert [s.attack_success for s in summaries] == ["2/2", "0/2"]
    assert (tmp_path / "results.md").read_text().startswith(f"Model: `ollama:{MODEL}`")
