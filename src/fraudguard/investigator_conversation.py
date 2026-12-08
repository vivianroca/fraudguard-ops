"""Stateless, scope-bound signatures for short-lived Investigator chat continuity."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from typing import Any

from fraudguard import config

MAX_CONTINUITY_MESSAGES = 10


def _key() -> bytes:
    if not config.HASH_SALT:
        raise ValueError("conversation_signing_secret_unavailable")
    return hmac.new(config.HASH_SALT.encode("utf-8"),
                    b"fraudguard-investigator-continuity-v1", hashlib.sha256).digest()


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
        separators=(",", ":")).encode("utf-8")).hexdigest()


def bounded_history(history: list[dict]) -> list[dict]:
    """Match the request schema/frontend window, retaining whole user/assistant pairs."""
    bounded = list(history[-MAX_CONTINUITY_MESSAGES:])
    if bounded and bounded[0].get("role") == "assistant":
        bounded = bounded[1:]
    if bounded and bounded[-1].get("role") == "user":
        bounded = bounded[:-1]
    return bounded


def scope_fingerprint(run_id: str, case_refs: list[str], *, all_cases: bool,
                      excluded: list[str], analyst_subject: str) -> tuple[str, str]:
    key = _key()
    scope = _digest({"run_id": run_id, "case_refs": sorted(case_refs),
                     "all_cases": all_cases, "excluded": sorted(excluded)})
    analyst = hmac.new(key, analyst_subject.encode("utf-8"), hashlib.sha256).hexdigest()
    return analyst, scope


def issue_continuity_token(*, conversation_id: str, analyst: str, scope: str,
                           history: list[dict], turn_count: int, ttl_seconds: int = 3600) -> str:
    history = bounded_history(history)
    payload = {"v": 1, "cid": conversation_id, "analyst": analyst, "scope": scope,
        "history": _digest(history), "turns": turn_count, "exp": int(time.time()) + ttl_seconds}
    encoded = base64.urlsafe_b64encode(json.dumps(payload, sort_keys=True,
        separators=(",", ":")).encode()).decode().rstrip("=")
    signature = hmac.new(_key(), encoded.encode(), hashlib.sha256).digest()
    return encoded + "." + base64.urlsafe_b64encode(signature).decode().rstrip("=")


def verify_continuity_token(token: str, *, conversation_id: str, analyst: str,
                            scope: str, history: list[dict]) -> int:
    history = bounded_history(history)
    try:
        encoded, signature_text = token.split(".", 1)
        signature = base64.urlsafe_b64decode(signature_text + "=" * (-len(signature_text) % 4))
        expected = hmac.new(_key(), encoded.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError("conversation_token_invalid")
        payload = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    except (ValueError, json.JSONDecodeError, TypeError) as exc:
        raise ValueError("conversation_token_invalid") from exc
    if (payload.get("v") != 1 or payload.get("cid") != conversation_id
            or payload.get("analyst") != analyst or payload.get("scope") != scope
            or payload.get("history") != _digest(history)
            or not isinstance(payload.get("exp"), int) or payload["exp"] < int(time.time())):
        raise ValueError("conversation_context_scope_mismatch")
    turns = payload.get("turns")
    if not isinstance(turns, int) or turns < 1 or turns > 12:
        raise ValueError("conversation_turn_limit_exceeded")
    return turns


def new_conversation_id() -> str:
    return uuid.uuid4().hex
