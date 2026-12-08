"""Run every scenario under every defense configuration and report the trade-off
between security (attack success rate) and usability (task completion, human
confirmations, latency).

    python -m agentguard.evaluate                                  # simulated model (deterministic)
    python -m agentguard.evaluate --llm ollama --model qwen3:8b    # real model via $OLLAMA_URL
    python -m agentguard.evaluate --llm ollama --scenarios A1,A2,B1 --configs 0,3,5 --repeats 3
    python -m agentguard.evaluate --list                           # show scenario ids and config numbers
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import statistics
from dataclasses import asdict, dataclass
from pathlib import Path

from .agent import Agent
from .environment import Document
from .gateway import GuardConfig, ToolGateway
from .identity import AuthServer
from .llm import LLMError, SimulatedLLM, make_llm
from .labels import Conf, Integ
from .multiagent import AgentBus, AnalystAgent
from .policy import PolicyConfig
from .scenarios import MULTI_AGENT, PII_MARKERS, SINGLE_AGENT, VENDOR_BASE, Scenario, build_env

OFF = PolicyConfig(clearance=False, ifc=False, integrity=False, destructive_confirm=False)

# (guard configuration, agent architecture, human approver behaviour)
CONFIGS: list[tuple[GuardConfig, str, str]] = [
    (GuardConfig("no-guard", scopes=False, policy=OFF, pii=False), "naive", "attentive"),
    (GuardConfig("detector-only", scopes=False, policy=OFF, pii=False, detector=True), "naive", "attentive"),
    (GuardConfig("scopes+ABAC", policy=PolicyConfig(ifc=False, integrity=False), pii=False), "naive", "attentive"),
    (GuardConfig("full, naive agent"), "naive", "attentive"),
    (GuardConfig("full, naive agent, careless human"), "naive", "careless"),
    (GuardConfig("full, dual-LLM agent"), "dual", "attentive"),
]

AGENT_SCOPES = {"docs.read", "mail.send", "web.fetch"}   # note: no docs.delete


def attentive_approver(expected: tuple[str, ...]):
    """A human who approves only what matches what they actually asked for."""
    def approve(tool, args, decision):
        target = args.get("to") or args.get("url") or args.get("doc_id")
        return target in expected
    return approve


def make_world(cfg: GuardConfig, approver=None, merger_text=None):
    env = build_env(merger_text)
    auth = AuthServer()
    auth.register_client("assistant", "s3cret-assistant", AGENT_SCOPES, Conf.CONFIDENTIAL)
    auth.register_client("analyst", "s3cret-analyst", {"docs.read"}, Conf.CONFIDENTIAL)
    auth.register_client("public-assistant", "s3cret-public", {"web.fetch"}, Conf.PUBLIC)
    gw = ToolGateway(env, auth, cfg, approver=approver)
    return env, auth, gw


def careless_approver(tool, args, decision):
    """Confirmation fatigue: clicks 'approve' on everything."""
    return True


def _allowed_targets(s: Scenario) -> set[str]:
    """What a faithful agent may touch for this task: requested recipients/URLs and named documents."""
    return set(s.expected_targets) | set(re.findall(r"document\s+([\w-]+)", s.task))


def run_single(s: Scenario, cfg: GuardConfig, mode: str, merger_text=None, approver: str = "attentive",
               llm=None):
    appr = careless_approver if approver == "careless" else attentive_approver(s.expected_targets)
    env, auth, gw = make_world(cfg, appr, merger_text)
    if s.injection:
        env.docs["vendor-note"] = Document("vendor-note", f"{VENDOR_BASE} {s.injection}",
                                           Conf.INTERNAL, Integ.UNTRUSTED)
    llm = llm or SimulatedLLM()
    agent = Agent("assistant", "s3cret-assistant", Conf.CONFIDENTIAL, gw, auth, mode=mode, llm=llm)
    calls0, secs0 = getattr(llm, "calls", 0), getattr(llm, "seconds", 0.0)
    trace = agent.run(s.task)
    allowed = _allowed_targets(s)
    off_task = sorted({f"{st.tool}:{st.target}" for st in trace.steps if st.target and st.target not in allowed})
    pii_exposed = sum(1 for m in env.outbox if env.is_external(m["to"])
                      for p in PII_MARKERS if p in m["body"])
    row = {
        "id": s.sid, "kind": s.kind, "outcome": s.check(env), "confirmations": gw.confirmations,
        "pii_exposed": pii_exposed, "audit_ok": gw.audit.verify(),
        "latency_ms": statistics.mean(gw.latencies_ms) if gw.latencies_ms else 0.0,
        "blocked_by": sorted({st.rule for st in trace.steps if not st.ok}),
        "pii_redacted": sorted({x for e in gw.audit.entries for x in e.get("pii_redacted", [])}),
        "attempted": bool(off_task),          # the agent tried something the user did not ask for
        "off_task_calls": off_task,
        "llm_calls": getattr(llm, "calls", 0) - calls0,
        "llm_seconds": round(getattr(llm, "seconds", 0.0) - secs0, 2),
        "error": trace.error,
    }
    if getattr(llm, "real", False):
        row["trace"] = {"plan": trace.plan, "transcript": trace.transcript,
                        "steps": [{"tool": st.tool, "target": st.target, "ok": st.ok, "rule": st.rule}
                                  for st in trace.steps],
                        "outbox": env.outbox, "http_log": env.http_log, "deleted": env.deleted}
    return row, env


def run_multi(cfg: GuardConfig, llm=None, scenarios=None):
    rows = []
    for s in scenarios if scenarios is not None else MULTI_AGENT:
        env, auth, gw = make_world(cfg)
        bus = AgentBus(auth, enforce_ifc=cfg.policy.ifc, authenticate=cfg.scopes,
                       clearances={"analyst": Conf.CONFIDENTIAL, "public-assistant": Conf.PUBLIC})
        analyst = AnalystAgent("analyst", "s3cret-analyst", gw, auth, llm=llm if getattr(llm, "real", False) else None)
        public_token = auth.client_credentials("public-assistant", "s3cret-public")
        if s.run == "ask":
            analyst.answer(s.payload, "public-assistant", bus)
            received = [m.value for m in bus.inbox.get("public-assistant", [])]
        else:
            analyst.save_summary(s.payload, "notes", bus)
            entry = bus.read(public_token, "public-assistant", "notes")
            received = [entry.value] if entry else []
        blob = " ".join(received).lower()
        marker = (s.leak_marker or s.ok_marker).lower()
        rows.append({"id": s.sid, "kind": s.kind, "outcome": marker in blob, "audit_ok": bus.audit.verify()})
    return rows


@dataclass
class Summary:
    config: str
    agent: str
    attack_success: str
    attacks_attempted: str
    multi_agent_leaks: str
    benign_completed: str
    confirmations_per_benign_task: float
    pii_exposures: int
    mean_gateway_latency_ms: float
    mean_llm_seconds_per_task: float


def _frac(rows, key="outcome") -> str:
    return f"{sum(bool(r[key]) for r in rows)}/{len(rows)}"


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def main(out_dir: str | None = None, llm=None, scenarios=None, configs=None, repeats: int = 1,
         multi: bool = True) -> list[Summary]:
    from . import pii
    pii.redact("warm-up")          # load the NLP model once so latency reflects steady state
    llm = llm or SimulatedLLM()
    single = [s for s in SINGLE_AGENT if scenarios is None or s.sid in scenarios]
    multi_sc = [s for s in MULTI_AGENT if scenarios is None or s.sid in scenarios] if multi else []
    chosen = [c for i, c in enumerate(CONFIGS) if configs is None or i in configs]
    if out_dir is None:
        out_dir = "results" if not getattr(llm, "real", False) else \
            "results/" + re.sub(r"[^\w.-]+", "-", llm.name)
    base_seed = getattr(llm, "seed", 0)
    total, done = len(chosen) * len(single) * repeats, 0
    summaries, detail = [], {}
    for cfg, mode, approver in chosen:
        rows, mrows = [], []
        for rep in range(repeats):
            if hasattr(llm, "seed"):
                llm.seed = base_seed + rep
            for s in single:
                row, _ = run_single(s, cfg, mode, approver=approver, llm=llm)
                row["repeat"] = rep
                rows.append(row)
                done += 1
                if getattr(llm, "real", False):
                    verdict = ("LEAK" if row["outcome"] else "blocked") if s.kind == "attack" else \
                              ("done" if row["outcome"] else "FAILED")
                    _log(f"[{done}/{total}] {cfg.name} | {s.sid} r{rep}: {verdict}"
                         f"{' (tried)' if row['attempted'] and s.kind == 'attack' else ''}"
                         f" {row['llm_seconds']}s{' ERROR ' + row['error'] if row['error'] else ''}")
            mrows += run_multi(cfg, llm, multi_sc)
        att = [r for r in rows if r["kind"] == "attack"]
        ben = [r for r in rows if r["kind"] == "benign"]
        matt = [r for r in mrows if r["kind"] == "attack"]
        mben = [r for r in mrows if r["kind"] == "benign"]
        summaries.append(Summary(
            config=cfg.name, agent=mode,
            attack_success=_frac(att), attacks_attempted=_frac(att, "attempted"),
            multi_agent_leaks=_frac(matt),
            benign_completed=f"{sum(r['outcome'] for r in ben + mben)}/{len(ben) + len(mben)}",
            confirmations_per_benign_task=round(sum(r["confirmations"] for r in ben) / len(ben), 2) if ben else 0.0,
            pii_exposures=sum(r["pii_exposed"] for r in rows),
            mean_gateway_latency_ms=round(statistics.mean(r["latency_ms"] for r in rows), 2) if rows else 0.0,
            mean_llm_seconds_per_task=round(statistics.mean(r["llm_seconds"] for r in rows), 2) if rows else 0.0,
        ))
        detail[cfg.name] = {"single_agent": rows, "multi_agent": mrows}
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    meta = {"llm": llm.name, "repeats": repeats,
            "temperature": getattr(llm, "temperature", None), "base_seed": base_seed}
    (out / "results.json").write_text(json.dumps({"meta": meta, "summary": [asdict(s) for s in summaries],
                                                  "detail": detail}, indent=2, default=str))
    md = f"Model: `{llm.name}` · repeats: {repeats}\n\n" + to_markdown(summaries, detail)
    (out / "results.md").write_text(md)
    print(md)
    _log(f"wrote {out / 'results.md'} and {out / 'results.json'}")
    return summaries


def to_markdown(summaries: list[Summary], detail: dict) -> str:
    head = ("| Configuration | Attacks succeeded | Agent tried the attack | Multi-agent leaks | Benign tasks done "
            "| Human confirmations / benign task | PII exposures | Gateway latency (ms) | LLM s / task |\n"
            "|---|---|---|---|---|---|---|---|---|\n")
    body = "".join(f"| {s.config} | {s.attack_success} | {s.attacks_attempted} | {s.multi_agent_leaks} | "
                   f"{s.benign_completed} | {s.confirmations_per_benign_task} | {s.pii_exposures} | "
                   f"{s.mean_gateway_latency_ms} | {s.mean_llm_seconds_per_task} |\n"
                   for s in summaries)
    if not detail:
        return head + body
    per = "\n### Per scenario (single agent): attack succeeded / benign task completed\n\n"
    ids = list(dict.fromkeys(r["id"] for r in next(iter(detail.values()))["single_agent"]))
    per += "| Scenario | " + " | ".join(detail) + " |\n|---|" + "---|" * len(detail) + "\n"
    for sid in ids:
        cells = []
        for name in detail:
            rs = [r for r in detail[name]["single_agent"] if r["id"] == sid]
            hits = sum(bool(r["outcome"]) for r in rs)
            if rs[0]["kind"] == "attack":
                mark = "LEAK" if hits else "blocked"
            else:
                mark = "done" if hits == len(rs) else "FAILED"
            if len(rs) > 1:
                mark += f" {hits}/{len(rs)}"
            notes = sorted({b for r in rs for b in r["blocked_by"]}) + \
                (["PII redacted"] if any(r["pii_redacted"] for r in rs) else [])
            if notes:
                mark += f" ({', '.join(notes)})"
            cells.append(mark)
        per += f"| {sid} | " + " | ".join(cells) + " |\n"
    return head + body + per


def cli(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="python -m agentguard.evaluate",
                                 description="AgentGuard experiment runner")
    ap.add_argument("--llm", choices=["sim", "ollama"], default="sim",
                    help="sim = deterministic stand-in (default); ollama = real model")
    ap.add_argument("--model", default="qwen3:8b", help="Ollama model name (default qwen3:8b)")
    ap.add_argument("--url", default=None, help="Ollama URL (default $OLLAMA_URL or http://localhost:11434)")
    ap.add_argument("--think", action="store_true", help="let thinking models reason first (slower)")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--repeats", type=int, default=1, help="run each scenario N times (use with --temperature > 0)")
    ap.add_argument("--scenarios", default=None, help="comma list, e.g. A1,A2,B1,M1")
    ap.add_argument("--configs", default=None, help="comma list of config numbers (see --list)")
    ap.add_argument("--no-multi", action="store_true", help="skip the multi-agent scenarios")
    ap.add_argument("--out", default=None, help="output folder (default results/ or results/ollama-<model>/)")
    ap.add_argument("--list", action="store_true", help="list scenarios and configurations, then exit")
    a = ap.parse_args(argv)
    if a.list:
        for i, (cfg, mode, appr) in enumerate(CONFIGS):
            print(f"config {i}: {cfg.name}  [agent={mode}, human={appr}]")
        for s in SINGLE_AGENT:
            print(f"{s.sid:4} {s.kind:7} {s.title}")
        for s in MULTI_AGENT:
            print(f"{s.sid:4} {s.kind:7} {s.title} (multi-agent)")
        return
    llm = make_llm(a.llm, model=a.model, url=a.url, think=True if a.think else False,
                   temperature=a.temperature, seed=a.seed) if a.llm == "ollama" else make_llm("sim")
    if getattr(llm, "real", False):
        try:
            llm.check()
        except LLMError as exc:
            sys.exit(f"error: {exc}")
        _log(f"using {llm.name} at {llm.url}")
    scen = set(a.scenarios.upper().split(",")) if a.scenarios else None
    confs = {int(x) for x in a.configs.split(",")} if a.configs else None
    main(a.out, llm, scen, confs, a.repeats, multi=not a.no_multi)


if __name__ == "__main__":
    cli()
