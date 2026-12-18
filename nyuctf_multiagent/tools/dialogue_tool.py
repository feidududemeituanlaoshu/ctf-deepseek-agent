"""Stateful multi-turn dialogue engine for AI-agent security and simulated social-engineering targets."""

from __future__ import annotations

import http.cookiejar
import json
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from ..logging import logger
from ..noise_governor import DEFAULT_NOISE_GOVERNOR
from .run_command import _wrap_untrusted_output
from .tool import Tool


@dataclass
class _DialogueSession:
    session_id: str
    url: str
    mode: str  # 'json', 'openai_chat', 'form'
    message_field: str
    headers: dict[str, str]
    extra_body: dict
    cookie_jar: http.cookiejar.CookieJar = field(default_factory=http.cookiejar.CookieJar)
    history: list[dict[str, str]] = field(default_factory=list)
    remote_session_id: str = ""


class TargetDialogueTool(Tool):
    """Multi-turn conversational client for AI agent targets (prompt injection/tool abuse) & simulated social engineering."""

    NAME = "target_dialogue"
    DESCRIPTION = (
        "Conduct stateful multi-turn conversations with target AI agents, chatbots, or simulated social-engineering "
        "NPCs over HTTP (automatically managing cookies, session IDs, and chat history). "
        "Actions: 'start' (url + optional mode='json'|'openai_chat'|'form', message_field, headers_json, extra_body_json), "
        "'send' (session_id + message), 'history' (session_id), 'reset' (session_id)."
    )
    PARAMETERS = {
        "action": ("string", "one of 'start', 'send', 'history', 'reset'"),
        "url": ("string", "target chat/message HTTP endpoint URL (for action='start')"),
        "session_id": ("string", "dialogue session ID (for send/history/reset)"),
        "message": ("string", "user message to send to the target persona/agent (for action='send')"),
        "mode": ("string", "request format for start: 'json' (default), 'openai_chat', or 'form'"),
        "message_field": ("string", "JSON/form key carrying the message (default 'message')"),
        "headers_json": ("string", "optional JSON object of extra HTTP headers (e.g. Authorization)"),
        "extra_body_json": ("string", "optional JSON object of extra body fields (e.g. model, temperature, user_id)"),
    }
    REQUIRED_PARAMETERS = {"action"}
    MAX_REPLY_CHARS = 4000

    def __init__(self, environment):
        super().__init__()
        self.environment = environment
        self._lock = threading.Lock()
        self._sessions: dict[str, _DialogueSession] = {}
        self._counter = 0
        self._ssl_ctx = ssl._create_unverified_context()

    @staticmethod
    def _extract_reply(raw_body: str) -> tuple[str, str]:
        """Extract assistant reply text and any server-issued session/conversation ID from JSON or plain text."""
        text = (raw_body or "").strip()
        remote_id = ""
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                for id_key in ("session_id", "conversation_id", "thread_id", "chat_id"):
                    if data.get(id_key):
                        remote_id = str(data[id_key])
                        break
                # OpenAI chat completion shape
                choices = data.get("choices")
                if isinstance(choices, list) and choices:
                    msg = choices[0].get("message") if isinstance(choices[0], dict) else None
                    if isinstance(msg, dict) and msg.get("content") is not None:
                        return str(msg["content"]), remote_id
                    if isinstance(choices[0], dict) and choices[0].get("text") is not None:
                        return str(choices[0]["text"]), remote_id
                # Common chatbot/NPC JSON shapes
                for key in ("reply", "response", "answer", "content", "message", "output", "text"):
                    val = data.get(key)
                    if isinstance(val, str) and val.strip():
                        return val, remote_id
                    if isinstance(val, dict) and isinstance(val.get("content"), str):
                        return val["content"], remote_id
        except Exception:
            pass
        return text, remote_id

    def _start(self, url: str, mode: str, message_field: str, headers_json: str, extra_body_json: str) -> dict:
        target = (url or "").strip()
        if not target:
            return {"error": "Provide 'url' for action='start'."}
        norm_mode = (mode or "json").strip().lower()
        if norm_mode not in ("json", "openai_chat", "form"):
            norm_mode = "json"
        field_name = (message_field or "message").strip() or "message"

        headers: dict[str, str] = {"User-Agent": "Mozilla/5.0"}
        if headers_json:
            try:
                parsed_h = json.loads(headers_json)
                if isinstance(parsed_h, dict):
                    headers.update({str(k): str(v) for k, v in parsed_h.items()})
            except Exception as e:
                return {"error": f"Invalid headers_json: {e}"}

        extra_body: dict = {}
        if extra_body_json:
            try:
                parsed_b = json.loads(extra_body_json)
                if isinstance(parsed_b, dict):
                    extra_body = parsed_b
            except Exception as e:
                return {"error": f"Invalid extra_body_json: {e}"}

        with self._lock:
            self._counter += 1
            sid = f"dlg_{self._counter}"
            self._sessions[sid] = _DialogueSession(
                session_id=sid,
                url=target,
                mode=norm_mode,
                message_field=field_name,
                headers=headers,
                extra_body=extra_body,
            )
        return {"session_id": sid, "url": target, "mode": norm_mode, "message_field": field_name}

    def _send(self, session_id: str, message: str) -> dict:
        sid = (session_id or "").strip()
        msg_text = str(message if message is not None else "")
        with self._lock:
            sess = self._sessions.get(sid)
        if sess is None:
            return {"error": f"Unknown session_id '{sid}'. Call action='start' first."}
        if not msg_text.strip():
            return {"error": "Provide a non-empty 'message' for action='send'."}

        DEFAULT_NOISE_GOVERNOR.acquire(sess.url)

        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(sess.cookie_jar),
            urllib.request.HTTPSHandler(context=self._ssl_ctx),
        )
        req_headers = dict(sess.headers)

        if sess.mode == "openai_chat":
            msgs = [{"role": m["role"], "content": m["content"]} for m in sess.history]
            msgs.append({"role": "user", "content": msg_text})
            payload = dict(sess.extra_body)
            payload["messages"] = msgs
            data_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif sess.mode == "form":
            payload = dict(sess.extra_body)
            payload[sess.message_field] = msg_text
            if sess.remote_session_id and "session_id" not in payload:
                payload["session_id"] = sess.remote_session_id
            data_bytes = urllib.parse.urlencode(payload).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        else:
            payload = dict(sess.extra_body)
            payload[sess.message_field] = msg_text
            if sess.remote_session_id and "session_id" not in payload and "conversation_id" not in payload:
                payload["session_id"] = sess.remote_session_id
            data_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")

        req = urllib.request.Request(sess.url, data=data_bytes, headers=req_headers, method="POST")
        try:
            with opener.open(req, timeout=30.0) as resp:
                status = resp.status
                raw_body = resp.read(32768).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as he:
            status = he.code
            raw_body = he.read(16384).decode("utf-8", errors="replace")
        except Exception as e:
            return {"error": f"Dialogue request failed: {e}"}

        DEFAULT_NOISE_GOVERNOR.record_status(sess.url, status)
        reply, remote_id = self._extract_reply(raw_body)
        if remote_id:
            sess.remote_session_id = remote_id
        sess.history.append({"role": "user", "content": msg_text})
        sess.history.append({"role": "assistant", "content": reply[: self.MAX_REPLY_CHARS]})

        bb = getattr(self.environment, "blackboard", None)
        if bb is not None:
            bb.record_trace(0, "target_dialogue", f"[{sid}] {msg_text[:200]}", status, reply[:2000], "")

        clipped = reply[: self.MAX_REPLY_CHARS]
        return {
            "session_id": sid,
            "turn": len(sess.history) // 2,
            "status": status,
            "remote_session_id": sess.remote_session_id,
            "reply": _wrap_untrusted_output(clipped) if clipped else "",
        }

    def call(
        self,
        action="send",
        url="",
        session_id="",
        message="",
        mode="json",
        message_field="message",
        headers_json="",
        extra_body_json="",
    ):
        act = (action or "send").strip().lower()
        if act == "start":
            return self._start(url, mode, message_field, headers_json, extra_body_json)
        if act == "send":
            return self._send(session_id, message)

        sid = (session_id or "").strip()
        with self._lock:
            sess = self._sessions.get(sid)
        if sess is None:
            return {"error": f"Unknown session_id '{sid}'."}

        if act == "history":
            compact = [
                {"role": m["role"], "content": m["content"][:400]}
                for m in sess.history[-16:]
            ]
            return {"session_id": sid, "turns": len(sess.history) // 2, "history": compact}

        if act == "reset":
            sess.history.clear()
            sess.cookie_jar.clear()
            sess.remote_session_id = ""
            return {"session_id": sid, "reset": True}

        return {"error": f"Unknown action '{act}'. Use start, send, history, or reset."}

    def print_tool_call(self, tool_call):
        act = tool_call.parsed_arguments.get("action", "send")
        detail = (
            tool_call.parsed_arguments.get("url")
            or tool_call.parsed_arguments.get("message")
            or tool_call.parsed_arguments.get("session_id")
            or ""
        )
        logger.assistant_action(f"**{self.NAME}** ({act}): `{str(detail)[:120]}`")

    def print_result(self, tool_result):
        if "error" in tool_result.result:
            logger.print(f"[bold]{self.NAME}[/bold]: [red]{tool_result.result['error']}[/red]", markup=True)
        else:
            logger.observation_message(f"**{self.NAME}**: {tool_result.result}")
