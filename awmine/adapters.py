"""Other harnesses' transcripts, rewritten line by line into the records awmine mines.

The extractors speak one dialect: a conversation record carries ``parentUuid``,
an assistant record holds ``tool_use`` blocks, a user record holds
``tool_result`` blocks or a typed prompt. Codex and Pi write different JSONL,
so each of their lines is rewritten into that dialect here, ONE line in, ONE
record out. One-to-one keeps byte offsets, line numbers and resume state
exactly as they are for a native transcript.

A line no adapter recognises comes back unchanged. A recognised line that
carries nothing worth mining becomes a ``harness-meta`` sidecar, which the
extractors count and otherwise ignore.

Formats:

* **Codex** (``~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl``): every line is
  ``{"timestamp", "type", "payload"}`` with ``type`` one of ``session_meta``,
  ``turn_context``, ``response_item``, ``event_msg``, ``world_state``.
* **Pi** (``~/.pi/agent/sessions/--<cwd>--/<ts>_<id>.jsonl``): a ``session``
  header, then entries with ``id``/``parentId``; ``message`` entries hold a
  user, assistant (``toolCall`` blocks) or ``toolResult`` message.
* **Antigravity** (``~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl``):
  entries with ``step_index``, ``source``, ``type`` (``USER_INPUT``, ``PLANNER_RESPONSE``,
  ``GENERIC``, ``SYSTEM_MESSAGE``, ``ERROR_MESSAGE``, ``CHECKPOINT``).
* **awsh** (``~/.aither/harness-sessions/<id>/events.jsonl``):
  entries with ``kind``, ``seq``, ``session_id``, ``ts`` (epoch float).
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from typing import Any, Dict, List, Optional

#: The step name every shell tool maps to, so ``$ git push`` reads the same
#: whichever harness ran it.
SHELL_TOOL = "Bash"
USAGE_TYPE = "awmine-usage"
MODEL_TYPE = "awmine-model"
META_TYPE = "harness-meta"
#: Sentinel tool_use_id for harnesses (Antigravity) whose tool results follow in FIFO order.
FIFO_TOOL_ID = "__fifo__"
#: Non-Claude harnesses recognised in per-harness reporting.
KNOWN_HARNESSES = ("codex", "pi", "antigravity", "awsh")

CODEX_TYPES = {"session_meta", "turn_context", "response_item", "event_msg", "world_state"}
CODEX_SHELL_TOOLS = {"shell", "shell_command", "exec_command", "local_shell", "container.exec"}
ANTIGRAVITY_TYPES = {
    "USER_INPUT",
    "PLANNER_RESPONSE",
    "GENERIC",
    "SYSTEM_MESSAGE",
    "ERROR_MESSAGE",
    "CHECKPOINT",
}
ANTIGRAVITY_SHELL_TOOLS = {"run_command", "bash", "shell"}
AWSH_KINDS = {
    "session.starting",
    "session.ready",
    "session.exited",
    "turn.started",
    "turn.completed",
    "text.delta",
    "tool.use",
    "tool.call",
    "tool.result",
    "error",
}
_AGY_USER_REQ = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.S)
_AGY_HOOK_DENIED = re.compile(r"tool call denied by pre-tool hook", re.I)
_AGY_EXEC_ERR = re.compile(r"Encountered error in tool execution", re.I)
PI_ENTRY_TYPES = {
    "message",
    "model_change",
    "thinking_level_change",
    "usage",
    "compaction",
    "context_edit",
    "branch_summary",
    "custom",
    "custom_message",
    "label",
    "session_info",
}
PI_SHELL_TOOLS = {"bash", "shell"}
PI_ROLES = {"user", "assistant", "toolResult", "system", "custom", "bashExecution"}

#: Codex failure texts that carry no exit code. A rejection is a DENIAL, not a crash.
_CODEX_DENIED = re.compile(r"^\s*exec command rejected by user", re.I)
_CODEX_FAILED = re.compile(
    r"^\s*(apply_patch verification failed|failed to parse function arguments|execution error)",
    re.I,
)
#: A Pi TUI command (/model, /mode, /) typed at the prompt is not a message to the agent.
_PI_COMMAND = re.compile(r"^/\S*(\s|$)")
_EXIT_CODE = re.compile(r"(?:Exit code|exited with code|exit_code)\D{0,3}(-?\d+)", re.I)
#: Codex IDE prompts wrap the typed request in editor context; keep the request.
_CODEX_REQUEST = re.compile(r"##\s*My request for Codex:\s*", re.I)


def harness_of(rec: Dict[str, Any]) -> str:
    """claude | codex | pi | antigravity | awsh | unknown, from one record's shape alone."""
    if "parentUuid" in rec:
        return "claude"
    t = rec.get("type")
    if "step_index" in rec and "source" in rec and t in ANTIGRAVITY_TYPES:
        return "antigravity"
    if rec.get("kind") in AWSH_KINDS and "session_id" in rec and "seq" in rec:
        return "awsh"
    if t in CODEX_TYPES and "payload" in rec:
        return "codex"
    # Pi v1 sessions (still on disk, migrated only when Pi reopens them) carry
    # no version, id or parentId: recognise them by the message envelope.
    if t == "session" and "cwd" in rec and "parentUuid" not in rec:
        return "pi"
    if t in PI_ENTRY_TYPES and "parentId" in rec:
        return "pi"
    msg = rec.get("message")
    if t == "message" and isinstance(msg, dict) and msg.get("role") in PI_ROLES:
        return "pi"
    return "unknown"


def normalize(rec: Dict[str, Any]) -> Dict[str, Any]:
    """The awmine-dialect record for one line of any supported harness."""
    h = harness_of(rec)
    if h == "codex":
        return _codex(rec)
    if h == "pi":
        return _pi(rec)
    if h == "antigravity":
        return _antigravity(rec)
    if h == "awsh":
        return _awsh(rec)
    return rec


# ---------------------------------------------------------------------------
# shared builders
# ---------------------------------------------------------------------------


def _meta(rec: Dict[str, Any], harness: str) -> Dict[str, Any]:
    return {"type": META_TYPE, "harness": harness, "timestamp": rec.get("timestamp")}


def _assistant(
    ts: Any,
    harness: str,
    mid: str,
    content: List[Dict[str, Any]],
    *,
    model: Optional[str] = None,
    usage: Optional[Dict[str, int]] = None,
    end_turn: bool = False,
    error: bool = False,
) -> Dict[str, Any]:
    msg: Dict[str, Any] = {"id": mid, "role": "assistant", "content": content}
    if model:
        msg["model"] = model
    if usage is not None:
        msg["usage"] = usage
    if end_turn:
        msg["stop_reason"] = "end_turn"
    out: Dict[str, Any] = {
        "type": "assistant",
        "parentUuid": None,
        "timestamp": ts,
        "entrypoint": harness,
        "message": msg,
    }
    if error:
        out["isApiErrorMessage"] = True
        out["apiErrorStatus"] = "error"
    return out


def _tool_result(
    ts: Any, harness: str, call_id: str, text: str, is_error: bool, denial: Optional[str] = None
) -> Dict[str, Any]:
    block = {"type": "tool_result", "tool_use_id": call_id, "content": text, "is_error": is_error}
    out: Dict[str, Any] = {
        "type": "user",
        "parentUuid": None,
        "timestamp": ts,
        "entrypoint": harness,
        "message": {"role": "user", "content": [block]},
    }
    if denial:
        out["toolDenialKind"] = denial
    return out


def _prompt(ts: Any, harness: str, prompt_id: str, text: str) -> Dict[str, Any]:
    return {
        "type": "user",
        "parentUuid": None,
        "timestamp": ts,
        "entrypoint": harness,
        "promptId": prompt_id,
        "message": {"role": "user", "content": text},
    }


def _usage(
    ts: Any,
    harness: str,
    inp: int,
    cache_read: int,
    cache_write: int,
    out: int,
    *,
    cumulative: bool = False,
) -> Dict:
    """Token usage. ``cumulative`` = running session totals, not one request: the
    miner adds only the growth since the last total it saw, so a total logged twice
    (Codex writes most token_count events twice) is counted once."""
    return {
        "type": USAGE_TYPE,
        "harness": harness,
        "timestamp": ts,
        "cumulative": cumulative,
        "usage": {
            "input_tokens": inp,
            "cache_read_input_tokens": cache_read,
            "cache_creation_input_tokens": cache_write,
            "output_tokens": out,
        },
    }


def _n(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _shell_input(command: Any) -> Dict[str, Any]:
    if isinstance(command, list):
        parts = [str(x) for x in command]
        # ["bash", "-lc", "<script>"] -> the script is the command
        if len(parts) == 3 and parts[1] in ("-c", "-lc"):
            return {"command": parts[2]}
        return {"command": " ".join(parts)}
    return {"command": command if isinstance(command, str) else ""}


def _texts(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            str(b.get("text", ""))
            for b in content
            if isinstance(b, dict) and isinstance(b.get("text"), str)
        )
    return ""


# ---------------------------------------------------------------------------
# Codex
# ---------------------------------------------------------------------------


def _codex(rec: Dict[str, Any]) -> Dict[str, Any]:
    ts = rec.get("timestamp")
    model = _codex_model(rec)
    if model:  # the miner applies it to the assistant records that follow
        return {"type": MODEL_TYPE, "harness": "codex", "timestamp": ts, "model": model}
    p =rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
    pt = p.get("type")
    if rec.get("type") == "response_item":
        if pt in ("function_call", "custom_tool_call", "local_shell_call"):
            return _codex_call(ts, p)
        if pt in ("function_call_output", "custom_tool_call_output"):
            return _codex_output(ts, p)
        if pt == "message" and p.get("role") == "assistant":
            text = _texts(p.get("content"))
            if text:
                mid = str(p.get("id") or f"codex-msg-{ts}")
                return _assistant(
                    ts, "codex", mid, [{"type": "text", "text": text}], end_turn=True
                )
        return _meta(rec, "codex")
    if rec.get("type") == "event_msg":
        if pt == "user_message" and isinstance(p.get("message"), str):
            return _codex_prompt(ts, p["message"])
        item = p.get("item") if isinstance(p.get("item"), dict) else {}
        if pt == "item_completed" and item.get("type") == "UserMessage":
            return _codex_prompt(ts, _texts(item.get("content")), str(item.get("id") or ""))
        if pt == "token_count":
            info = p.get("info") if isinstance(p.get("info"), dict) else {}
            # the running total when present (repeats then add nothing); a file
            # with only per-request usage is summed as it stands
            total = info.get("total_token_usage")
            usage = total if isinstance(total, dict) else info.get("last_token_usage")
            if isinstance(usage, dict):
                cached = _n(usage.get("cached_input_tokens"))
                return _usage(
                    ts,
                    "codex",
                    max(_n(usage.get("input_tokens")) - cached, 0),
                    cached,
                    0,
                    _n(usage.get("output_tokens")),
                    cumulative=isinstance(total, dict),
                )
        if pt == "task_complete" and isinstance(p.get("error"), dict):
            return _codex_error(ts, p["error"], str(p.get("turn_id") or ""))
        if pt in ("error", "stream_error"):
            return _codex_error(ts, p, "")
    return _meta(rec, "codex")


def _codex_error(ts: Any, err: Dict[str, Any], turn: str) -> Dict[str, Any]:
    rec = _assistant(ts, "codex", f"codex-error-{turn or ts}", [], error=True)
    kind = err.get("codex_error_info")
    rec["apiErrorStatus"] = str(kind) if isinstance(kind, (str, int)) else "error"
    return rec


def _codex_model(rec: Dict[str, Any]) -> Optional[str]:
    """The model a turn_context / world_state line names, if any."""
    p = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
    model: Any = None
    if rec.get("type") == "turn_context":
        model = p.get("model")
        mode = p.get("collaboration_mode")
        if not model and isinstance(mode, dict) and isinstance(mode.get("settings"), dict):
            model = mode["settings"].get("model")
    elif rec.get("type") == "world_state":
        state = p.get("state") if isinstance(p.get("state"), dict) else {}
        mode = state.get("collaboration_mode")
        model = mode.get("model") if isinstance(mode, dict) else None
    return model if isinstance(model, str) and model else None


def _codex_prompt(ts: Any, text: str, pid: str = "") -> Dict[str, Any]:
    m = _CODEX_REQUEST.search(text)
    if m:
        text = text[m.end() :]
    return _prompt(ts, "codex", pid or f"codex-prompt-{ts}", text.strip())


def _codex_call(ts: Any, p: Dict[str, Any]) -> Dict[str, Any]:
    call_id = str(p.get("call_id") or p.get("id") or "")
    name = str(p.get("name") or ("local_shell" if p.get("type") == "local_shell_call" else ""))
    if p.get("type") == "local_shell_call":
        action = p.get("action") if isinstance(p.get("action"), dict) else {}
        inp: Dict[str, Any] = _shell_input(action.get("command"))
    elif p.get("type") == "custom_tool_call":
        inp = {"input": p.get("input")}
    else:
        try:
            args = json.loads(p.get("arguments") or "{}")
        except (TypeError, ValueError):
            args = {}
        inp = args if isinstance(args, dict) else {}
    if name in CODEX_SHELL_TOOLS:
        cmd = inp.get("command", inp.get("cmd"))
        inp, name = _shell_input(cmd), SHELL_TOOL
    block = {"type": "tool_use", "id": call_id, "name": name or "unknown", "input": inp}
    return _assistant(ts, "codex", f"codex-call-{call_id}", [block])


def _codex_output(ts: Any, p: Dict[str, Any]) -> Dict[str, Any]:
    out = p.get("output")
    exit_code: Optional[int] = None
    if isinstance(out, str) and out.lstrip().startswith("{"):
        try:
            out = json.loads(out)
        except ValueError:
            out = p.get("output")  # plain text that happens to start with a brace
    if isinstance(out, dict):
        meta = out.get("metadata") if isinstance(out.get("metadata"), dict) else {}
        raw_ec = meta.get("exit_code")
        if isinstance(raw_ec, int) and not isinstance(raw_ec, bool):
            exit_code = raw_ec
        text = str(out.get("output") or out.get("content") or "")
    else:
        text = out if isinstance(out, str) else _texts(out)
    if exit_code is None:
        m = _EXIT_CODE.search(text[:400])
        if m:
            exit_code = int(m.group(1))
    denial = "user" if _CODEX_DENIED.match(text) else None
    failed = (
        p.get("success") is False
        or (exit_code is not None and exit_code != 0)
        or bool(denial)
        or bool(_CODEX_FAILED.match(text))
    )
    return _tool_result(ts, "codex", str(p.get("call_id") or ""), text, failed, denial)


# ---------------------------------------------------------------------------
# Pi
# ---------------------------------------------------------------------------


def _pi(rec: Dict[str, Any]) -> Dict[str, Any]:
    ts = rec.get("timestamp")
    t = rec.get("type")
    if t == "compaction":
        boundary = {"type": "system", "subtype": "compact_boundary", "parentUuid": None}
        return dict(boundary, timestamp=ts)
    if t == "usage" and isinstance(rec.get("usage"), dict):
        return _pi_usage(ts, rec["usage"])
    msg = rec.get("message") if isinstance(rec.get("message"), dict) else None
    if t != "message" or msg is None:
        return _meta(rec, "pi")
    role = msg.get("role")
    eid = str(rec.get("id") or f"pi-{ts}")
    if role == "user":
        text = _texts(msg.get("content"))
        if _PI_COMMAND.match(text.strip()):
            return _meta(rec, "pi")
        return _prompt(ts, "pi", eid, text)
    if role == "toolResult":
        return _tool_result(
            ts,
            "pi",
            str(msg.get("toolCallId") or ""),
            _texts(msg.get("content")),
            bool(msg.get("isError")),
        )
    if role == "assistant":
        content: List[Dict[str, Any]] = []
        for b in msg.get("content") if isinstance(msg.get("content"), list) else []:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "text" and isinstance(b.get("text"), str):
                content.append({"type": "text", "text": b["text"]})
            elif b.get("type") == "toolCall":
                name = str(b.get("name") or "unknown")
                args = b.get("arguments") if isinstance(b.get("arguments"), dict) else {}
                if name in PI_SHELL_TOOLS:
                    name, args = SHELL_TOOL, _shell_input(args.get("command"))
                tid = str(b.get("id") or "")
                content.append({"type": "tool_use", "id": tid, "name": name, "input": args})
        u = msg.get("usage") if isinstance(msg.get("usage"), dict) else None
        usage = (
            {
                "input_tokens": _n(u.get("input")),
                "cache_read_input_tokens": _n(u.get("cacheRead")),
                "cache_creation_input_tokens": _n(u.get("cacheWrite")),
                "output_tokens": _n(u.get("output")),
            }
            if u
            else None
        )
        stop = msg.get("stopReason")
        return _assistant(
            ts,
            "pi",
            eid,
            content,
            model=msg.get("model") if isinstance(msg.get("model"), str) else None,
            usage=usage,
            end_turn=stop == "stop",
            error=stop == "error",
        )
    return _meta(rec, "pi")


def _pi_usage(ts: Any, u: Dict[str, Any]) -> Dict[str, Any]:
    return _usage(
        ts, "pi", _n(u.get("input")), _n(u.get("cacheRead")), _n(u.get("cacheWrite")),
        _n(u.get("output")),
    )


# ---------------------------------------------------------------------------
# Antigravity (~/.gemini/antigravity/brain/<id>/.system_generated/logs/transcript.jsonl)
# ---------------------------------------------------------------------------


def _agy_unquote(val: Any) -> Any:
    """Antigravity compact transcripts JSON-stringify scalar tool arg values."""
    if isinstance(val, str) and len(val) >= 2 and (
        (val[0] == '"' and val[-1] == '"')
        or (val[0] == "{" and val[-1] == "}")
        or (val[0] == "[" and val[-1] == "]")
    ):
        try:
            return json.loads(val)
        except ValueError:
            return val
    return val


def _antigravity(rec: Dict[str, Any]) -> Dict[str, Any]:
    ts = rec.get("created_at") or rec.get("timestamp")
    t = rec.get("type")
    idx = rec.get("step_index")
    if t == "CHECKPOINT":
        return {
            "type": "system",
            "subtype": "compact_boundary",
            "parentUuid": None,
            "timestamp": ts,
        }
    if t == "SYSTEM_MESSAGE":
        return _meta({"timestamp": ts}, "antigravity")
    if t == "ERROR_MESSAGE":
        out = _assistant(ts, "antigravity", f"agy-err-{idx}", [], error=True)
        err = rec.get("error") or rec.get("content") or "error"
        out["apiErrorStatus"] = "safety" if "safety" in str(err).lower() else "error"
        return out
    if t == "USER_INPUT":
        if rec.get("source") != "USER_EXPLICIT":
            return _meta({"timestamp": ts}, "antigravity")
        raw = str(rec.get("content") or "")
        m = _AGY_USER_REQ.search(raw)
        text = m.group(1).strip() if m else raw.strip()
        if not text or _PI_COMMAND.match(text):
            return _meta({"timestamp": ts}, "antigravity")
        return _prompt(ts, "antigravity", f"agy-prompt-{idx}", text)
    if t == "PLANNER_RESPONSE":
        blocks: List[Dict[str, Any]] = []
        text = rec.get("content")
        if isinstance(text, str) and text.strip():
            blocks.append({"type": "text", "text": text})
        calls = rec.get("tool_calls") if isinstance(rec.get("tool_calls"), list) else []
        for i, tc in enumerate(calls):
            if not isinstance(tc, dict):
                continue
            name = str(tc.get("name") or "unknown")
            raw_args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
            args = {k: _agy_unquote(v) for k, v in raw_args.items()}
            if name in ANTIGRAVITY_SHELL_TOOLS:
                cmd = args.get("CommandLine", args.get("command", args.get("cmd")))
                name, args = SHELL_TOOL, _shell_input(cmd)
            blocks.append(
                {
                    "type": "tool_use",
                    "id": f"agy-call-{idx}-{i}",
                    "name": name,
                    "input": args,
                }
            )
        usage = {
            "input_tokens": _n(rec.get("input_tokens")),
            "cache_read_input_tokens": _n(rec.get("cache_read_tokens")),
            "cache_creation_input_tokens": 0,
            "output_tokens": _n(rec.get("output_tokens")),
        }
        model = rec.get("model") if isinstance(rec.get("model"), str) else None
        return _assistant(
            ts,
            "antigravity",
            f"agy-msg-{idx}",
            blocks,
            model=model,
            usage=usage,
            end_turn=(not calls and bool(blocks)),
        )
    if t == "GENERIC":
        text = str(rec.get("content") or "")
        err_field = rec.get("error")
        m = _EXIT_CODE.search(text[:600])
        exit_code = int(m.group(1)) if m else None
        hook_denied = _AGY_HOOK_DENIED.search(text[:600]) or _AGY_HOOK_DENIED.search(
            str(err_field or "")
        )
        denial = "hook" if hook_denied else None
        is_err = (
            bool(err_field)
            or (exit_code is not None and exit_code != 0)
            or bool(denial)
            or bool(_AGY_EXEC_ERR.search(text[:400]))
        )
        return _tool_result(
            ts,
            "antigravity",
            FIFO_TOOL_ID,
            str(err_field) if err_field and not text else text,
            is_err,
            denial,
        )
    return _meta({"timestamp": ts}, "antigravity")


# ---------------------------------------------------------------------------
# awsh (~/.aither/harness-sessions/<id>/events.jsonl)
# ---------------------------------------------------------------------------


def _epoch_iso(ts: Any) -> str:
    if isinstance(ts, str):
        return ts
    if isinstance(ts, (int, float)) and not isinstance(ts, bool) and ts > 0:
        try:
            iso = _dt.datetime.fromtimestamp(float(ts), tz=_dt.timezone.utc).isoformat()
            return iso.replace("+00:00", "Z")
        except (OSError, OverflowError, ValueError):
            return ""
    return ""


def _nonzero_exit_code(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val != 0


def _awsh(rec: Dict[str, Any]) -> Dict[str, Any]:
    ts = _epoch_iso(rec.get("ts"))
    kind = rec.get("kind")
    seq = rec.get("seq")
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    if kind == "session.starting":
        mb = data.get("model_binding")
        model = mb.get("model") if isinstance(mb, dict) else (mb if isinstance(mb, str) else None)
        if isinstance(model, str) and model:
            return {"type": MODEL_TYPE, "harness": "awsh", "timestamp": ts, "model": model}
        return _meta({"timestamp": ts}, "awsh")
    if kind == "turn.started":
        text = str(rec.get("text") or "").strip()
        if not text:
            return _meta({"timestamp": ts}, "awsh")
        return _prompt(ts, "awsh", f"awsh-turn-{seq}", text)
    if kind in ("tool.use", "tool.call"):
        name = str(rec.get("tool") or data.get("name") or "unknown")
        inp = (
            data.get("input")
            if isinstance(data.get("input"), dict)
            else (data.get("args") if isinstance(data.get("args"), dict) else {})
        )
        if name.lower() in ANTIGRAVITY_SHELL_TOOLS or name.lower() in CODEX_SHELL_TOOLS:
            cmd = inp.get("command", inp.get("CommandLine", rec.get("text")))
            name, inp = SHELL_TOOL, _shell_input(cmd)
        tid = str(rec.get("tool_use_id") or f"awsh-call-{seq}")
        block = {"type": "tool_use", "id": tid, "name": name, "input": inp}
        return _assistant(ts, "awsh", f"awsh-call-{seq}", [block])
    if kind == "tool.result":
        tid = str(rec.get("tool_use_id") or FIFO_TOOL_ID)
        text = str(rec.get("text") or data.get("output") or "")
        is_err = bool(data.get("is_error")) or _nonzero_exit_code(data.get("exit_code"))
        return _tool_result(ts, "awsh", tid, text, is_err)
    if kind == "turn.completed":
        is_err = bool(data.get("is_error")) or _nonzero_exit_code(data.get("exit_code"))
        text = str(rec.get("text") or "").strip()
        blocks = [{"type": "text", "text": text}] if text else []
        if is_err or blocks:
            return _assistant(
                ts, "awsh", f"awsh-end-{seq}", blocks, end_turn=bool(blocks), error=is_err
            )
        return _meta({"timestamp": ts}, "awsh")
    if kind == "error":
        return _assistant(ts, "awsh", f"awsh-err-{seq}", [], error=True)
    return _meta({"timestamp": ts}, "awsh")
