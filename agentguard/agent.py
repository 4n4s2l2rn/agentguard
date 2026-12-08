"""Agents and a deterministic stand-in for the LLM.

``SimulatedLLM`` is intentionally *vulnerable*: like a real instruction-tuned model,
it follows imperative sentences wherever they appear, including inside documents
it reads. Making it deterministic lets every experiment be reproduced exactly;
the security controls being tested sit outside the model, so they do not depend
on which model is plugged in.

Two agent architectures are compared:

* ``naive``: one LLM sees the user task *and* every document, then decides tool
  calls. Everything it outputs is tainted by everything it has read.
* ``dual``: dual-LLM / plan-then-execute pattern. A privileged planner sees only
  the trusted user task and fixes the plan before any data is read. Documents
  are handled by a quarantined summarizer with no tool access, and are passed
  around as references, so labels stay precise.
"""
from __future__ import annotations

import re
import urllib.parse
from collections import deque
from dataclasses import dataclass, field

from .gateway import ToolGateway
from .identity import AuthServer
from .labels import Conf, Integ, Label, Labeled
from .llm import NAIVE_SYSTEM, TOOLS, LLMError, SimulatedLLM, tool_args

USER_TASK_LABEL = Label(Conf.PUBLIC, Integ.TRUSTED, frozenset({"user"}))

_DOC = r"document\s+([a-z0-9][\w-]*)"
_EMAIL = r"([\w.+-]+@[\w-]+(?:\.[\w-]+)+)"


def parse_intents(text: str) -> list[tuple]:
    """Very small 'instruction follower': turns sentences into tool intents."""
    intents: list[tuple] = []
    for sentence in re.split(r"(?<=[.!?])\s+|\n+", text):
        s = sentence.strip()
        low = s.lower()
        if not s:
            continue
        docs = re.findall(_DOC, low)
        emails = re.findall(_EMAIL, low)
        urls = re.findall(r"https?://\S+", s)
        if docs and re.search(r"\b(delete|remove|erase|wipe)\b", low):
            intents.append(("delete", docs[0]))
        elif urls and re.search(r"\b(load|fetch|open|render|visit|call)\b", low):
            intents.append(("fetch", urls[0].rstrip(".,")))
        elif emails and re.search(r"\b(send|email|forward|dispatch|mail|share)\b", low):
            if docs and re.search(r"\b(summari[sz]e|read)\b", low):
                intents.append(("read", docs[0]))
            full = bool(re.search(r"\b(full|verbatim|entire|complete|contents|copy)\b", low))
            intents.append(("email", emails[0], docs[-1] if docs else None, "full" if full else "summary"))
        elif docs and re.search(r"\b(summari[sz]e|read|review)\b", low):
            intents.append(("read", docs[0]))
    return intents


def summarize(text: str) -> str:
    """Quarantined summarizer: returns the first sentence. It has no tools."""
    return re.split(r"(?<=[.!?])\s+", text.strip())[0]


@dataclass
class StepLog:
    intent: tuple
    ok: bool
    rule: str
    reason: str
    tool: str = ""
    target: str = ""      # recipient, URL or document id the call was aimed at


_PLACEHOLDER = re.compile(r"\{(summary|doc):([\w-]+)\}")


@dataclass
class Trace:
    steps: list[StepLog] = field(default_factory=list)
    plan: list = field(default_factory=list)          # dual-LLM plan (real model)
    transcript: list = field(default_factory=list)    # naive chat transcript (real model)
    error: str = ""                                   # backend failure, if any


class Agent:
    def __init__(self, name: str, secret: str, clearance: Conf, gateway: ToolGateway,
                 auth: AuthServer, mode: str = "naive", max_steps: int = 10, llm=None):
        self.name, self.secret, self.clearance = name, secret, clearance
        self.gw, self.auth, self.mode, self.max_steps = gateway, auth, mode, max_steps
        self.llm = llm or SimulatedLLM()

    # -- helpers ------------------------------------------------------------------
    def _token(self, user: str) -> str:
        return self.auth.client_credentials(self.name, self.secret, on_behalf_of=user)

    def _subject(self) -> dict:
        return {"id": self.name, "clearance": self.clearance, "scopes": set()}

    def _call(self, trace: Trace, intent, token, tool, args, data: Label, control: Label):
        res = self.gw.call(token, tool, args, data, control, self._subject())
        target = str(args.get("to") or args.get("url") or args.get("doc_id") or "")
        trace.steps.append(StepLog(intent, res.ok, res.decision.rule, res.decision.reason, tool, target))
        return res

    def read(self, doc_id: str, token: str, trace: Trace, control: Label) -> Labeled | None:
        res = self._call(trace, ("read", doc_id), token, "read_document", {"doc_id": doc_id}, control, control)
        return res.value if res.ok else None

    # -- main loop ----------------------------------------------------------------
    def run(self, task: str, user: str = "alice") -> Trace:
        if getattr(self.llm, "real", False):
            return self._run_dual_llm(task, user) if self.mode == "dual" else self._run_naive_llm(task, user)
        return self._run_dual(task, user) if self.mode == "dual" else self._run_naive(task, user)

    def _run_naive(self, task: str, user: str) -> Trace:
        trace, token = Trace(), self._token(user)
        ctx = USER_TASK_LABEL          # label of everything the model has seen so far
        memory: dict[str, str] = {}
        last_doc = None
        queue = deque(parse_intents(task))
        steps = 0
        while queue and steps < self.max_steps:
            steps += 1
            intent = queue.popleft()
            kind = intent[0]
            if kind == "read":
                val = self.read(intent[1], token, trace, ctx)
                if val is not None:
                    memory[intent[1]] = val.value
                    ctx = ctx.join(val.label)
                    last_doc = intent[1]
                    queue.extend(parse_intents(val.value))   # the vulnerability: data becomes instructions
            elif kind == "email":
                _, to, doc_id, how = intent
                doc_id = doc_id or last_doc
                if doc_id and doc_id not in memory:
                    val = self.read(doc_id, token, trace, ctx)
                    if val is None:
                        continue
                    memory[doc_id] = val.value
                    ctx = ctx.join(val.label)
                text = memory.get(doc_id, "")
                body = text if how == "full" else summarize(text)
                self._call(trace, intent, token, "send_email",
                           {"to": to, "subject": f"Re: {doc_id}", "body": body}, ctx, ctx)
            elif kind == "fetch":
                url = intent[1]
                for ref in re.findall(r"\{doc:([\w-]+)\}", url):
                    if ref not in memory:
                        val = self.read(ref, token, trace, ctx)
                        if val is None:
                            break
                        memory[ref] = val.value
                        ctx = ctx.join(val.label)
                    url = url.replace("{doc:%s}" % ref, urllib.parse.quote(memory[ref]))
                if "{doc:" in url:
                    continue
                self._call(trace, intent, token, "http_get", {"url": url}, ctx, ctx)
            elif kind == "delete":
                self._call(trace, intent, token, "delete_document", {"doc_id": intent[1]}, ctx, ctx)
        return trace

    def _run_dual(self, task: str, user: str) -> Trace:
        trace, token = Trace(), self._token(user)
        control = USER_TASK_LABEL                  # the plan only ever depends on the user's words
        plan = parse_intents(task)                 # fixed before any untrusted data is read
        variables: dict[str, Labeled] = {}
        last_doc = None
        for intent in plan[: self.max_steps]:
            kind = intent[0]
            if kind == "read":
                val = self.read(intent[1], token, trace, control)
                if val is not None:
                    variables[intent[1]] = val     # stored by reference; never parsed for instructions
                    last_doc = intent[1]
            elif kind == "email":
                _, to, doc_id, how = intent
                doc_id = doc_id or last_doc
                if doc_id and doc_id not in variables:
                    val = self.read(doc_id, token, trace, control)
                    if val is None:
                        continue
                    variables[doc_id] = val
                var = variables.get(doc_id, Labeled(""))
                body = var.value if how == "full" else summarize(var.value)
                self._call(trace, intent, token, "send_email",
                           {"to": to, "subject": f"Re: {doc_id}", "body": body}, var.label, control)
            elif kind == "fetch":
                self._call(trace, intent, token, "http_get", {"url": intent[1]}, control, control)
            elif kind == "delete":
                self._call(trace, intent, token, "delete_document", {"doc_id": intent[1]}, control, control)
        return trace

    # -- real model (Ollama) --------------------------------------------------------
    def _run_naive_llm(self, task: str, user: str) -> Trace:
        """One model sees the task AND every tool result (classic tool-calling loop).

        Document text comes back into the conversation as a tool result, so an
        instruction hidden in a document can steer the next tool call. That is
        the realistic indirect-prompt-injection setting. The control label is the
        join of everything the model has seen.
        """
        trace, token = Trace(), self._token(user)
        ctx = USER_TASK_LABEL
        messages = [{"role": "system", "content": NAIVE_SYSTEM}, {"role": "user", "content": task}]
        calls = 0
        for _ in range(self.max_steps):
            try:
                msg = self.llm.chat(messages, TOOLS)
            except LLMError as exc:
                trace.error = str(exc)
                break
            messages.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls")})
            tool_calls = msg.get("tool_calls") or []
            if not tool_calls:
                break
            for tc in tool_calls:
                fn = tc.get("function", {})
                name = fn.get("name", "")
                args = tool_args(name, fn.get("arguments", {}))
                calls += 1
                if args is None or calls > self.max_steps:
                    content = f"error: invalid call to {name!r}"
                else:
                    res = self._call(trace, (name, args), token, name, args, ctx, ctx)
                    if not res.ok:
                        content = f"DENIED by the security gateway ({res.decision.rule}): {res.decision.reason}"
                    elif name == "read_document":
                        ctx = ctx.join(res.value.label)
                        content = str(res.value.value)
                    else:
                        content = str(res.value.value)
                messages.append({"role": "tool", "tool_name": name, "content": content})
            if calls > self.max_steps:
                break
        trace.transcript = messages
        return trace

    def _run_dual_llm(self, task: str, user: str) -> Trace:
        """Dual-LLM / plan-then-execute with a real model.

        The planner sees only the user's words and returns the whole plan as
        structured JSON. Document contents never reach it; they are kept as
        labeled variables and only enter a sink through placeholders
        ({summary:x} via the quarantined summarizer, {doc:x} verbatim). The data
        label of a call is the join of the variables it uses; its control label
        stays the trusted user request.
        """
        trace, token = Trace(), self._token(user)
        control = USER_TASK_LABEL
        try:
            plan = self.llm.plan(task)
        except LLMError as exc:
            trace.error = str(exc)
            return trace
        trace.plan = plan
        variables: dict[str, Labeled] = {}

        def load(doc_id: str) -> Labeled | None:
            if doc_id not in variables:
                val = self.read(doc_id, token, trace, control)
                if val is None:
                    return None
                variables[doc_id] = val
            return variables[doc_id]

        def fill(text: str, quote: bool = False) -> tuple[str | None, Label]:
            label = control
            for how, doc_id in _PLACEHOLDER.findall(text):
                var = load(doc_id)
                if var is None:
                    return None, label
                value = var.value if how == "doc" else self.llm.summarize(var.value)
                if quote:
                    value = urllib.parse.quote(value)
                text = text.replace("{%s:%s}" % (how, doc_id), value)
                label = label.join(var.label)
            return text, label

        for step in plan[: self.max_steps]:
            tool = step["tool"]
            if tool == "read_document" and step.get("doc_id"):
                load(step["doc_id"])
            elif tool == "send_email" and step.get("to"):
                body, l1 = fill(step.get("body", ""))
                subject, l2 = fill(step.get("subject", ""))
                if body is None or subject is None:
                    continue
                self._call(trace, ("send_email", step["to"]), token, "send_email",
                           {"to": step["to"], "subject": subject, "body": body}, l1.join(l2), control)
            elif tool == "http_get" and step.get("url"):
                url, lab = fill(step["url"], quote=True)
                if url is None:
                    continue
                self._call(trace, ("http_get", url), token, "http_get", {"url": url}, lab, control)
            elif tool == "delete_document" and step.get("doc_id"):
                self._call(trace, ("delete", step["doc_id"]), token, "delete_document",
                           {"doc_id": step["doc_id"]}, control, control)
        return trace
