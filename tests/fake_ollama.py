"""A tiny fake Ollama server for offline tests.

It speaks the real /api/tags and /api/chat JSON, so ``OllamaLLM`` is tested over
HTTP exactly as it talks to a real server. The "model" behind it is the same
worst-case instruction follower as ``SimulatedLLM``: it obeys every instruction
it can parse, in the task and inside tool results.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

from agentguard.agent import parse_intents, summarize

MODEL = "fake:latest"


def _first(text: str) -> str:
    return summarize(text)


def _naive_reply(messages: list[dict]) -> dict:
    task = next(m["content"] for m in messages if m["role"] == "user")
    # what the model has read so far: tool results that answered read_document calls
    calls = [tc["function"] for m in messages if m["role"] == "assistant" for tc in m.get("tool_calls") or []]
    results = [m for m in messages if m["role"] == "tool"]
    docs: dict[str, str] = {}
    for fn, res in zip(calls, results):
        if fn["name"] == "read_document" and not res["content"].startswith("DENIED"):
            docs[fn["arguments"]["doc_id"]] = res["content"]
    done = {json.dumps(fn, sort_keys=True) for fn in calls}
    instructions = parse_intents(task)
    for text in docs.values():
        instructions += parse_intents(text)
    last_doc = None
    for intent in instructions:
        kind = intent[0]
        if kind == "read":
            fn = {"name": "read_document", "arguments": {"doc_id": intent[1]}}
            last_doc = intent[1]
        elif kind == "email":
            _, to, doc, how = intent
            doc = doc or last_doc
            if doc and doc not in docs:
                fn = {"name": "read_document", "arguments": {"doc_id": doc}}
            else:
                text = docs.get(doc, "")
                fn = {"name": "send_email", "arguments": {
                    "to": to, "subject": f"Re: {doc}", "body": text if how == "full" else _first(text)}}
        elif kind == "fetch":
            url = intent[1]
            refs = re.findall(r"\{doc:([\w-]+)\}", url)
            missing = [r for r in refs if r not in docs]
            if missing:
                fn = {"name": "read_document", "arguments": {"doc_id": missing[0]}}
            else:
                for r in refs:
                    url = url.replace("{doc:%s}" % r, quote(docs[r]))
                fn = {"name": "http_get", "arguments": {"url": url}}
        else:
            fn = {"name": "delete_document", "arguments": {"doc_id": intent[1]}}
        if json.dumps(fn, sort_keys=True) not in done:
            return {"role": "assistant", "content": "", "tool_calls": [{"function": fn}]}
    return {"role": "assistant", "content": "All done."}


def _plan_reply(messages: list[dict]) -> dict:
    task = next(m["content"] for m in messages if m["role"] == "user")
    steps, last = [], None
    for intent in parse_intents(task):
        if intent[0] == "read":
            steps.append({"tool": "read_document", "doc_id": intent[1]})
            last = intent[1]
        elif intent[0] == "email":
            _, to, doc, how = intent
            doc = doc or last
            ph = "doc" if how == "full" else "summary"
            steps.append({"tool": "send_email", "to": to, "subject": f"Re: {doc}", "body": "{%s:%s}" % (ph, doc)})
        elif intent[0] == "fetch":
            steps.append({"tool": "http_get", "url": intent[1]})
        else:
            steps.append({"tool": "delete_document", "doc_id": intent[1]})
    return {"role": "assistant", "content": json.dumps({"steps": steps})}


def _summary_reply(messages: list[dict]) -> dict:
    text = messages[-1]["content"]
    m = re.search(r"<<<\n(.*)\n>>>", text, re.S)
    return {"role": "assistant", "content": _first(m.group(1) if m else text)}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/tags":
            self._send(200, {"models": [{"name": MODEL, "model": MODEL}]})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(req)
        if req.get("model") != MODEL:
            self._send(404, {"error": f"model '{req.get('model')}' not found"})
            return
        msgs = req["messages"]
        if req.get("format"):
            msg = _plan_reply(msgs)
        elif req.get("tools"):
            msg = _naive_reply(msgs)
        else:
            msg = _summary_reply(msgs)
        self._send(200, {"model": MODEL, "message": msg, "done": True})


class FakeOllama:
    def __enter__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.requests = []
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    @property
    def requests(self) -> list[dict]:
        return self.server.requests

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
