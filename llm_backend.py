"""LLM backends for Blazar — local action brain vs optional UX polish.

Hard split:
- Action loop (``run`` / ``report`` / ``ask_scope``) → ``OllamaBackend`` by
  default; opt-in OpenAI-compatible / vLLM when ``BLAZAR_LLM=openai`` or
  ``vllm`` (N57 — never silent default; N52 llama.cpp path stays reverted).
- Operator-facing card readability → optional OpenAI-compatible UX backend.
  UX never chooses tools, invents vulns, or drives Stage 2.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from typing import Any, Mapping, Sequence

from agent_common import (
    ACTION_JSON_SCHEMA_BASE,
    DEFAULT_OLLAMA_MODEL,
    action_json_schema,
    ollama_model_cascade,
    response_content,
    response_needs_model_fallback,
)

try:
    import ollama
except ImportError:  # pragma: no cover - self-test / CI without ollama
    ollama = None

MessageDict = dict[str, str]

# N30/N54: same-model schema micro-retries before cascading to fallbacks.
_SCHEMA_MICRO_RETRIES = 2
# N54: compact nudge — JSON only + deep-run rationale ≤120 citing evidence tag.
_SCHEMA_ONLY_NUDGE = (
    "Your previous reply was empty, refused, or not valid ACTION JSON. "
    "Emit ONLY one JSON object matching ACTION_JSON_SCHEMA "
    '(keys: action in {"run","report","ask_scope"}, plus fields required by that action). '
    'For action=\"run\" (deep): fill \"rationale\" ≤120 chars citing an evidence tag '
    "(e.g. xss_candidate, auth_wall, hist pending). "
    "No prose, no markdown fences, no explanation — schema-valid JSON only."
)

# N57/N58: opt-in OpenAI-compatible / vLLM action brain (~8 GB 5070 Laptop defaults).
_DEFAULT_VLLM_BASE_URL = "http://127.0.0.1:8000/v1"
_DEFAULT_LOCAL_API_KEY = "sk-local"
_DEFAULT_ACTION_TIMEOUT_S = 180.0
# Locked served id from n57 Parrot smoke (compressed-tensors 9B + cpu-offload).
# 14B AWQ OOMs on ~8 GB; classic --quantization awq fails validation; 27B does not fit.
DEFAULT_VLLM_MODEL = "huihui-qwen3.5-9b-abliterated-awq"
DEFAULT_VLLM_FALLBACK_MODEL = "nicklas373/Huihui-Qwen3.5-9B-abliterated-AWQ"
DEFAULT_VLLM_HF_MODEL = "nicklas373/Huihui-Qwen3.5-9B-abliterated-AWQ"
DEFAULT_VLLM_LARGER_VRAM_MODEL = "warshanks/Huihui-Qwen3-14B-abliterated-v2-AWQ"
_OPENAI_ACTION_MODE_ALIASES = frozenset(
    {
        "openai",
        "vllm",
    }
)
_ACTION_SCHEMA_SYSTEM = (
    "You are Blazar's action brain. Reply with ONLY one JSON object matching "
    "ACTION_JSON_SCHEMA (action in {run, report, ask_scope} plus required fields). "
    "No prose, no markdown fences."
)


def schema_only_nudge() -> str:
    """N54 micro-retry user message (tests + OllamaBackend / OpenAI action)."""
    return _SCHEMA_ONLY_NUDGE


def ollama_think_arg(model: str) -> bool | None:
    """Value for ``ollama.chat(think=…)``, or ``None`` to omit the kwarg.

    ``gpt-oss`` returns empty ``message.content`` when ``think=False`` (Ollama
    quirk observed 2026-09). Omit the kwarg so structured JSON still lands in
    content. Other cascade models keep ``False`` to skip thinking tokens on
    ~8GB boxes.
    """
    name = (model or "").strip().lower()
    if "gpt-oss" in name:
        return None
    return False


def _env_float(name: str, default: float, environ: Mapping[str, str] | None = None) -> float:
    env = environ if environ is not None else os.environ
    raw = str(env.get(name, "")).strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def resolve_action_llm_mode(
    environ: Mapping[str, str] | None = None,
) -> str:
    """Return ``ollama`` (default) or ``openai`` (N57 opt-in vLLM / OpenAI-compat).

    Accepted opt-in env values: ``openai`` (canonical) and ``vllm`` (alias).
    N52 ``llama_cpp`` / ``openai_compat`` stay **reverted** — unknown values
    soft-warn and force ollama (never silent flip).
    """
    env = environ if environ is not None else os.environ
    raw = str(env.get("BLAZAR_LLM", "ollama")).strip().lower() or "ollama"
    if raw in {"ollama", ""}:
        return "ollama"
    if raw in _OPENAI_ACTION_MODE_ALIASES:
        return "openai"
    print(f"[LLM] BLAZAR_LLM={raw!r} ignored for actions; forcing ollama")
    return "ollama"


def action_llm_raw_mode(environ: Mapping[str, str] | None = None) -> str:
    """Raw ``BLAZAR_LLM`` token (for vllm default base-url behavior)."""
    env = environ if environ is not None else os.environ
    return str(env.get("BLAZAR_LLM", "ollama")).strip().lower() or "ollama"


def is_vllm_mode(environ: Mapping[str, str] | None = None) -> bool:
    """True when operator opted into the vLLM alias (default local base URL)."""
    return action_llm_raw_mode(environ) == "vllm"


def openai_action_model_cascade(
    primary: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Primary + optional fallback served ids for N57 OpenAI/vLLM action path."""
    env = environ if environ is not None else os.environ
    first = (primary or "").strip()
    if not first:
        first = (
            str(env.get("BLAZAR_MODEL", "")).strip()
            or str(env.get("OPENAI_MODEL", "")).strip()
            or DEFAULT_VLLM_MODEL
        )
    fallback = (
        str(env.get("BLAZAR_MODEL_FALLBACK", "")).strip()
        or str(env.get("OPENAI_MODEL_FALLBACK", "")).strip()
        or DEFAULT_VLLM_FALLBACK_MODEL
    )
    out: list[str] = []
    for name in (first, fallback):
        if name and name not in out:
            out.append(name)
    return out or [DEFAULT_VLLM_MODEL]


class LLMBackend(ABC):
    """Minimal chat interface shared by action + UX backends."""

    @abstractmethod
    def chat(
        self,
        messages: Sequence[MessageDict],
        *,
        format: Any | None = None,
        model: str | None = None,
    ) -> str:
        """Return assistant text content (may be empty on soft failure for UX)."""


class OllamaBackend(LLMBackend):
    """Local pentest brain: primary + fallbacks, structured retry / refusal cascade."""

    def __init__(
        self,
        *,
        primary: str | None = None,
        require_valid_action: bool = True,
        schema_micro_retries: int = _SCHEMA_MICRO_RETRIES,
        require_run_rationale: bool = True,
    ) -> None:
        self.primary = (primary or "").strip() or None
        self.require_valid_action = require_valid_action
        self.schema_micro_retries = max(0, int(schema_micro_retries))
        # N54: deep attack profile requires rationale on action=run.
        self.require_run_rationale = bool(require_run_rationale)
        # Counters for HUD mishaps / n30 chip (reset per chat() call).
        self.schema_fail_count = 0
        self.schema_retry_ok_count = 0
        self.last_schema_fail_reason = ""

    def _default_schema(self) -> dict[str, Any]:
        if not self.require_valid_action:
            return ACTION_JSON_SCHEMA_BASE
        return action_json_schema(deep=self.require_run_rationale)

    def _chat_once(
        self,
        *,
        candidate: str,
        messages: Sequence[MessageDict],
        schema: Any | None,
    ) -> str:
        assert ollama is not None
        kwargs: dict[str, Any] = {
            "model": candidate,
            "messages": list(messages),
            "stream": False,
        }
        think = ollama_think_arg(candidate)
        if think is not None:
            kwargs["think"] = think
        if schema is not None:
            kwargs["format"] = schema
        response = ollama.chat(**kwargs)
        return response_content(response)

    def _record_schema_fail(self, content: str) -> None:
        self.schema_fail_count += 1
        excerpt = (content or "").strip().replace("\n", " ")[:80]
        if not excerpt:
            self.last_schema_fail_reason = "empty/refused ACTION JSON"
        elif self.require_run_rationale and '"action"' in excerpt.lower():
            self.last_schema_fail_reason = "run missing rationale or invalid schema"
        else:
            self.last_schema_fail_reason = f"invalid ACTION JSON: {excerpt}"

    def chat(
        self,
        messages: Sequence[MessageDict],
        *,
        format: Any | None = None,
        model: str | None = None,
    ) -> str:
        if ollama is None:
            raise RuntimeError("ollama is not installed; install requirements.txt")
        # Reset per-call counters so session stampers see this chat only.
        self.schema_fail_count = 0
        self.schema_retry_ok_count = 0
        self.last_schema_fail_reason = ""
        cascade = ollama_model_cascade(model or self.primary)
        schema = format if format is not None else (
            self._default_schema() if self.require_valid_action else None
        )
        last_error: Exception | None = None
        last_content = ""
        for index, candidate in enumerate(cascade):
            attempt_messages: list[MessageDict] = [dict(m) for m in messages]
            micro_attempts = 1 + (
                self.schema_micro_retries if self.require_valid_action else 0
            )
            for micro in range(micro_attempts):
                try:
                    content = self._chat_once(
                        candidate=candidate,
                        messages=attempt_messages,
                        schema=schema,
                    )
                except Exception as exc:  # noqa: BLE001 — try next model
                    last_error = exc
                    print(f"[Model] {candidate} error — trying next fallback ({exc})")
                    break
                if not response_needs_model_fallback(
                    content,
                    require_valid_action=self.require_valid_action,
                    require_run_rationale=self.require_run_rationale,
                ):
                    label = candidate if index == 0 else f"{candidate} (fallback)"
                    if micro > 0:
                        label = f"{label} (schema-retry {micro})"
                        self.schema_retry_ok_count += 1
                    print(f"[Model] {label}")
                    return content
                last_content = content
                self._record_schema_fail(content)
                # N30/N54: same-model micro-retry with schema + rationale nudge
                # before cascading to the next fallback model.
                if micro + 1 >= micro_attempts:
                    print(
                        f"[Model] {candidate} empty/refused/invalid — trying next fallback"
                    )
                    break
                print(
                    f"[Model] {candidate} empty/refused/invalid — "
                    f"same-model schema retry {micro + 1}/{self.schema_micro_retries}"
                )
                attempt_messages = [
                    *attempt_messages,
                    {"role": "assistant", "content": content or ""},
                    {"role": "user", "content": _SCHEMA_ONLY_NUDGE},
                ]
        detail = last_error or last_content[:200] or "all models failed"
        raise RuntimeError(
            f"Ollama cascade exhausted ({', '.join(cascade)}). Last issue: {detail}"
        )


class OpenAICompatibleBackend(LLMBackend):
    """OpenAI-compatible HTTP chat — UX polish by default; N57 action when opted in."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
        require_valid_action: bool = False,
        schema_micro_retries: int = _SCHEMA_MICRO_RETRIES,
        require_run_rationale: bool = True,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        env = environ if environ is not None else os.environ
        # N57: vllm alias defaults local vLLM OpenAI server base URL (port 8000).
        default_base = _DEFAULT_VLLM_BASE_URL if is_vllm_mode(env) else ""
        resolved_base = (
            base_url
            if base_url is not None
            else str(env.get("OPENAI_BASE_URL", "") or default_base)
        ).rstrip("/")
        if api_key is not None:
            resolved_key = api_key
        else:
            resolved_key = str(env.get("OPENAI_API_KEY", "")).strip()
            if require_valid_action and not resolved_key:
                resolved_key = _DEFAULT_LOCAL_API_KEY
        if model is not None:
            resolved_model = model.strip()
        elif require_valid_action:
            resolved_model = (
                str(env.get("BLAZAR_MODEL", "")).strip()
                or str(env.get("OPENAI_MODEL", "")).strip()
                or DEFAULT_VLLM_MODEL
            )
        else:
            resolved_model = (
                str(env.get("BLAZAR_UX_MODEL", "")).strip()
                or str(env.get("OPENAI_MODEL", "")).strip()
                or "gpt-4o-mini"
            )
        if timeout is not None:
            resolved_timeout = float(timeout)
        elif require_valid_action:
            resolved_timeout = _env_float(
                "BLAZAR_LLM_TIMEOUT", _DEFAULT_ACTION_TIMEOUT_S, env
            )
        else:
            resolved_timeout = 45.0
        self.base_url = resolved_base
        self.api_key = resolved_key
        self.model = resolved_model
        self.timeout = resolved_timeout
        self.require_valid_action = require_valid_action
        self.schema_micro_retries = max(0, int(schema_micro_retries))
        self.require_run_rationale = bool(require_run_rationale)
        self._environ = env
        self.schema_fail_count = 0
        self.schema_retry_ok_count = 0
        self.last_schema_fail_reason = ""

    @property
    def configured(self) -> bool:
        if self.require_valid_action:
            # Action path: base_url + model required; api_key defaults to sk-local.
            return bool(self.base_url and self.model)
        return bool(self.base_url and self.api_key and self.model)

    def _default_schema(self) -> dict[str, Any]:
        if not self.require_valid_action:
            return ACTION_JSON_SCHEMA_BASE
        return action_json_schema(deep=self.require_run_rationale)

    def _record_schema_fail(self, content: str) -> None:
        self.schema_fail_count += 1
        excerpt = (content or "").strip().replace("\n", " ")[:80]
        if not excerpt:
            self.last_schema_fail_reason = "empty/refused ACTION JSON"
        elif self.require_run_rationale and '"action"' in excerpt.lower():
            self.last_schema_fail_reason = "run missing rationale or invalid schema"
        else:
            self.last_schema_fail_reason = f"invalid ACTION JSON: {excerpt}"

    def _messages_for_request(
        self,
        messages: Sequence[MessageDict],
        *,
        schema: Any | None,
    ) -> list[MessageDict]:
        out: list[MessageDict] = [dict(m) for m in messages]
        if not self.require_valid_action:
            return out
        has_system = any(m.get("role") == "system" for m in out)
        nudge = _ACTION_SCHEMA_SYSTEM
        if schema is not None:
            try:
                nudge = (
                    f"{_ACTION_SCHEMA_SYSTEM}\nSchema JSON:\n"
                    f"{json.dumps(schema, separators=(',', ':'))}"
                )
            except (TypeError, ValueError):
                pass
        if not has_system:
            out.insert(0, {"role": "system", "content": nudge})
        return out

    def _post_chat(
        self,
        *,
        messages: Sequence[MessageDict],
        model: str,
        use_json_object: bool,
    ) -> str:
        url = f"{self.base_url}/chat/completions"
        payload: dict[str, Any] = {
            "model": model,
            "messages": [
                {
                    "role": m.get("role", "user"),
                    "content": m.get("content", ""),
                }
                for m in messages
            ],
            "temperature": 0.2,
        }
        if use_json_object:
            payload["response_format"] = {"type": "json_object"}
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key or _DEFAULT_LOCAL_API_KEY}",
            },
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
        choices = body.get("choices") or []
        if not choices:
            return ""
        message = choices[0].get("message") or {}
        content = message.get("content") or ""
        return content.strip() if isinstance(content, str) else ""

    def _chat_once_action(
        self,
        *,
        messages: Sequence[MessageDict],
        model: str,
        schema: Any | None,
    ) -> str:
        attempt = self._messages_for_request(messages, schema=schema)
        # Prefer json_object; fall back to prompt-only nudge if server rejects it.
        try:
            return self._post_chat(
                messages=attempt, model=model, use_json_object=True
            )
        except urllib.error.HTTPError as exc:
            if exc.code in {400, 404, 422}:
                return self._post_chat(
                    messages=attempt, model=model, use_json_object=False
                )
            raise

    def chat(
        self,
        messages: Sequence[MessageDict],
        *,
        format: Any | None = None,
        model: str | None = None,
    ) -> str:
        if not self.require_valid_action:
            # UX path: free-form text only; fail open to empty.
            if not self.configured:
                return ""
            try:
                return self._post_chat(
                    messages=list(messages),
                    model=(model or self.model).strip(),
                    use_json_object=False,
                )
            except (
                urllib.error.URLError,
                urllib.error.HTTPError,
                TimeoutError,
                OSError,
                ValueError,
                AttributeError,
                IndexError,
                TypeError,
                KeyError,
            ) as exc:
                print(f"[UX LLM] polish failed ({type(exc).__name__}); keeping raw card")
                return ""

        # N57 action path — fail closed when unconfigured / exhausted.
        self.schema_fail_count = 0
        self.schema_retry_ok_count = 0
        self.last_schema_fail_reason = ""
        if not self.base_url:
            raise RuntimeError(
                "OpenAI-compatible action brain requires OPENAI_BASE_URL "
                "(or BLAZAR_LLM=vllm for default http://127.0.0.1:8000/v1)"
            )
        if not self.model and not model:
            raise RuntimeError(
                "OpenAI-compatible action brain requires BLAZAR_MODEL or OPENAI_MODEL"
            )
        schema = format if format is not None else self._default_schema()
        cascade = openai_action_model_cascade(
            model or self.model, environ=self._environ
        )
        last_error: Exception | None = None
        last_content = ""
        for index, candidate in enumerate(cascade):
            attempt_messages: list[MessageDict] = [dict(m) for m in messages]
            micro_attempts = 1 + self.schema_micro_retries
            for micro in range(micro_attempts):
                try:
                    content = self._chat_once_action(
                        messages=attempt_messages,
                        model=candidate,
                        schema=schema,
                    )
                except (
                    urllib.error.URLError,
                    urllib.error.HTTPError,
                    TimeoutError,
                    OSError,
                    ValueError,
                ) as exc:
                    last_error = exc
                    print(
                        f"[Model] {candidate} error — openai/vllm trying next "
                        f"({exc})"
                    )
                    break
                if not response_needs_model_fallback(
                    content,
                    require_valid_action=True,
                    require_run_rationale=self.require_run_rationale,
                ):
                    label = candidate if index == 0 else f"{candidate} (fallback)"
                    if micro > 0:
                        label = f"{label} (schema-retry {micro})"
                        self.schema_retry_ok_count += 1
                    print(f"[Model] {label} (openai/vllm)")
                    return content
                last_content = content
                self._record_schema_fail(content)
                if micro + 1 >= micro_attempts:
                    print(
                        f"[Model] {candidate} empty/refused/invalid — "
                        "openai/vllm trying next"
                    )
                    break
                print(
                    f"[Model] {candidate} empty/refused/invalid — "
                    f"same-model schema retry {micro + 1}/{self.schema_micro_retries}"
                )
                attempt_messages = [
                    *attempt_messages,
                    {"role": "assistant", "content": content or ""},
                    {"role": "user", "content": _SCHEMA_ONLY_NUDGE},
                ]
        detail = last_error or last_content[:200] or "openai/vllm failed"
        raise RuntimeError(
            f"OpenAI-compatible action cascade exhausted ({', '.join(cascade)}). "
            f"Last issue: {detail}"
        )


def action_llm_enabled() -> bool:
    """True when an action brain is available (always — default Ollama)."""
    resolve_action_llm_mode()
    return True


def ux_llm_mode() -> str:
    """Return ``openai`` | ``off`` for the optional UX summarizer."""
    raw = str(os.environ.get("BLAZAR_UX_LLM", "")).strip().lower()
    if raw in {"openai", "on", "1", "true", "yes"}:
        return "openai"
    if raw in {"off", "0", "false", "no", ""}:
        # Auto-enable only when explicitly set to openai; default off.
        return "off"
    if raw == "auto":
        backend = OpenAICompatibleBackend()
        return "openai" if backend.configured else "off"
    return "off"


def get_action_backend(
    *,
    primary: str | None = None,
    require_run_rationale: bool = True,
) -> LLMBackend:
    """Factory for the local pentest action cascade (Ollama default; N57 opt-in)."""
    mode = resolve_action_llm_mode()
    if mode == "openai":
        backend = OpenAICompatibleBackend(
            model=(primary or "").strip() or None,
            require_valid_action=True,
            require_run_rationale=require_run_rationale,
        )
        if not backend.base_url:
            raise RuntimeError(
                "BLAZAR_LLM=openai requires OPENAI_BASE_URL "
                "(or use BLAZAR_LLM=vllm for default http://127.0.0.1:8000/v1)"
            )
        print(
            f"[LLM] action brain=openai/vllm "
            f"base={backend.base_url} model={backend.model} "
            f"timeout={backend.timeout}s"
        )
        return backend
    return OllamaBackend(
        primary=primary,
        require_valid_action=True,
        require_run_rationale=require_run_rationale,
    )


def apply_backend_schema_stats(session: Any, backend: LLMBackend) -> None:
    """Stamp action-backend schema-fail counters onto the session (N54 HUD)."""
    from agent_common import note_schema_fail, note_schema_retry_ok

    fails = int(getattr(backend, "schema_fail_count", 0) or 0)
    retries = int(getattr(backend, "schema_retry_ok_count", 0) or 0)
    reason = str(getattr(backend, "last_schema_fail_reason", "") or "")
    for _ in range(max(0, fails)):
        note_schema_fail(session, reason)
    for _ in range(max(0, retries)):
        note_schema_retry_ok(session)


def get_ux_backend() -> OpenAICompatibleBackend | None:
    """Factory for optional UX polish; None when off / unconfigured."""
    if ux_llm_mode() != "openai":
        return None
    backend = OpenAICompatibleBackend()
    if not backend.configured:
        print("[UX LLM] BLAZAR_UX_LLM=openai but OPENAI_BASE_URL/KEY missing — off")
        return None
    return backend


_UX_SYSTEM = (
    "You rewrite security assessment cards for operator readability only. "
    "Preserve every finding, path, port, severity, remediation, and open route. "
    "Do NOT invent vulnerabilities, CVEs, credentials, or next attack steps. "
    "Do NOT propose tools, shell commands, or exploit payloads. "
    "Keep markdown structure. If uncertain, keep the original wording."
)


def polish_operator_card(body: str, *, locale_hint: str = "") -> str:
    """Optionally rewrite an evidence card for readability. Fail open to raw body."""
    text = (body or "").strip()
    if not text:
        return body or ""
    backend = get_ux_backend()
    if backend is None:
        return text
    locale = (locale_hint or os.environ.get("BLAZAR_UX_LOCALE", "")).strip()
    user = text
    if locale:
        user = f"Rewrite the following assessment card for clarity in {locale}.\n\n{text}"
    else:
        user = f"Rewrite the following assessment card for clarity.\n\n{text}"
    try:
        polished = backend.chat(
            [
                {"role": "system", "content": _UX_SYSTEM},
                {"role": "user", "content": user},
            ]
        )
    except Exception as exc:  # noqa: BLE001
        print(f"[UX LLM] polish error ({type(exc).__name__}); keeping raw card")
        return text
    if not polished.strip():
        return text
    # Safety: refuse UX output that looks like it is proposing tool runs.
    low = polished.lower()
    if any(
        marker in low
        for marker in (
            '{"action"',
            "action\": \"run",
            "```bash",
            "sqlmap -u",
            "hydra -",
            "nuclei -u",
        )
    ):
        print("[UX LLM] polish looked like tool proposals — keeping raw card")
        return text
    print("[UX LLM] polished assessment card for readability")
    return polished.strip()


def primary_action_model() -> str:
    """Resolve primary local model: BLAZAR_MODEL → OLLAMA_MODEL → default.

    Under N57/N58 openai / vllm, also consult OPENAI_MODEL; default to served 9B id.
    """
    mode = resolve_action_llm_mode()
    keys = ("BLAZAR_MODEL", "OLLAMA_MODEL")
    if mode == "openai":
        keys = ("BLAZAR_MODEL", "OPENAI_MODEL", "OLLAMA_MODEL")
    for key in keys:
        value = str(os.environ.get(key, "")).strip()
        if value:
            return value
    if mode == "openai":
        return DEFAULT_VLLM_MODEL
    return DEFAULT_OLLAMA_MODEL


# N59 — active Ollama/vLLM + model monitor (HUD poll; short probes; cached).
_DEFAULT_OLLAMA_BASE = "http://127.0.0.1:11434"
_ACTION_BRAIN_PROBE_TIMEOUT_S = 0.75
_ACTION_BRAIN_CACHE_TTL_S = 2.0
_action_brain_cache: tuple[float, dict[str, Any]] | None = None


def _utc_iso_z() -> str:
    from datetime import datetime, timezone

    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def ollama_base_url(environ: Mapping[str, str] | None = None) -> str:
    """Ollama HTTP root (``OLLAMA_HOST`` may be host:port or full URL)."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("OLLAMA_HOST", "") or "").strip() or _DEFAULT_OLLAMA_BASE
    if "://" not in raw:
        raw = f"http://{raw}"
    return raw.rstrip("/")


def openai_compat_base_url(environ: Mapping[str, str] | None = None) -> str:
    """OpenAI-compat / vLLM base URL (…/v1). Empty when unset and not vllm alias."""
    env = environ if environ is not None else os.environ
    raw = str(env.get("OPENAI_BASE_URL", "") or "").strip()
    if not raw and is_vllm_mode(env):
        raw = _DEFAULT_VLLM_BASE_URL
    return raw.rstrip("/")


def _http_get_json(url: str, *, timeout: float) -> Any | None:
    """Fail-open GET JSON; None on any error / non-object-or-list body."""
    try:
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "blazar-n59"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
        data = json.loads(raw.decode("utf-8", errors="replace"))
        return data
    except Exception:  # noqa: BLE001 — probe fail-open
        return None


def probe_vllm_model_ids(
    base_url: str,
    *,
    timeout: float = _ACTION_BRAIN_PROBE_TIMEOUT_S,
) -> list[str]:
    """GET ``{base}/models`` → list of served ids (empty when unhealthy)."""
    root = (base_url or "").rstrip("/")
    if not root:
        return []
    url = root if root.endswith("/models") else f"{root}/models"
    data = _http_get_json(url, timeout=timeout)
    if not isinstance(data, dict):
        return []
    rows = data.get("data")
    if not isinstance(rows, list):
        return []
    out: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        mid = str(row.get("id") or "").strip()
        if mid and mid not in out:
            out.append(mid)
    return out


def probe_ollama_model_ids(
    base_url: str,
    *,
    timeout: float = _ACTION_BRAIN_PROBE_TIMEOUT_S,
) -> list[str]:
    """GET ``{base}/api/tags`` → list of local model names (empty when down)."""
    root = (base_url or "").rstrip("/")
    if not root:
        return []
    data = _http_get_json(f"{root}/api/tags", timeout=timeout)
    if not isinstance(data, dict):
        return []
    rows = data.get("models")
    if not isinstance(rows, list):
        return []
    out: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        name = str(row.get("name") or row.get("model") or "").strip()
        if name and name not in out:
            out.append(name)
    return out


def format_action_brain_chip(brain: Mapping[str, Any]) -> str:
    """Short tmux/HUD chip: ``brain:vllm · model`` / ``brain:ollama · model``."""
    backend = str(brain.get("backend") or "ollama").strip() or "ollama"
    model = str(brain.get("model") or "").strip() or "?"
    # Keep status-right compact.
    if len(model) > 48:
        model = model[:47] + "…"
    return f"brain:{backend} · {model}"


def detect_action_brain(
    environ: Mapping[str, str] | None = None,
    *,
    probe: bool = True,
    timeout: float = _ACTION_BRAIN_PROBE_TIMEOUT_S,
    use_cache: bool = True,
    vllm_ids: Sequence[str] | None = None,
    ollama_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Active action-brain snapshot for HUD / dash (N59).

    Prefers what the agent pane is wired to (``BLAZAR_LLM``):
    - ``vllm`` / ``openai`` **and** vLLM healthy → ``backend=vllm`` + served/env model
    - else → ``backend=ollama`` + primary Ollama model (even if vLLM also up)

    Probes are fail-open and TTL-cached so HUD poll does not block the dash.
    Never enables Cursor bridge; never changes ALWAYS_BLOCK.
    """
    import time

    global _action_brain_cache
    env = environ if environ is not None else os.environ
    if (
        use_cache
        and probe
        and vllm_ids is None
        and ollama_ids is None
        and environ is None
        and _action_brain_cache is not None
    ):
        age = time.monotonic() - _action_brain_cache[0]
        if age < _ACTION_BRAIN_CACHE_TTL_S:
            return dict(_action_brain_cache[1])

    raw = action_llm_raw_mode(env)
    wired_openai = resolve_action_llm_mode(env) == "openai"
    vllm_base = openai_compat_base_url(env)
    ollama_root = ollama_base_url(env)

    env_vllm_model = (
        str(env.get("BLAZAR_MODEL", "")).strip()
        or str(env.get("OPENAI_MODEL", "")).strip()
        or DEFAULT_VLLM_MODEL
    )
    env_ollama_model = (
        str(env.get("BLAZAR_MODEL", "")).strip()
        or str(env.get("OLLAMA_MODEL", "")).strip()
        or DEFAULT_OLLAMA_MODEL
    )

    # Probe only what the display decision needs (HUD poll must stay snappy).
    served_vllm: list[str] = []
    served_ollama: list[str] = []
    vllm_healthy = False
    ollama_healthy = False

    if wired_openai:
        if vllm_ids is not None:
            served_vllm = [str(x).strip() for x in vllm_ids if str(x).strip()]
        elif probe and vllm_base:
            served_vllm = probe_vllm_model_ids(vllm_base, timeout=timeout)
        elif not probe and vllm_ids is None:
            # Trust env wiring when probes disabled (unit tests).
            served_vllm = [env_vllm_model]
        vllm_healthy = bool(served_vllm)

    need_ollama = (not wired_openai) or (not vllm_healthy)
    if need_ollama:
        if ollama_ids is not None:
            served_ollama = [str(x).strip() for x in ollama_ids if str(x).strip()]
        elif probe:
            served_ollama = probe_ollama_model_ids(ollama_root, timeout=timeout)
        elif not probe and ollama_ids is None:
            served_ollama = [env_ollama_model]
        ollama_healthy = bool(served_ollama)

    # Prefer wired agent brain; fall back to Ollama when vLLM opted-in but down.
    if wired_openai and vllm_healthy:
        backend = "vllm"
        model = env_vllm_model
        if served_vllm:
            if env_vllm_model in served_vllm:
                model = env_vllm_model
            else:
                model = served_vllm[0]
        base_url = vllm_base or _DEFAULT_VLLM_BASE_URL
        healthy = True
    else:
        backend = "ollama"
        model = env_ollama_model
        if served_ollama and not (
            str(env.get("BLAZAR_MODEL", "")).strip()
            or str(env.get("OLLAMA_MODEL", "")).strip()
        ):
            model = served_ollama[0]
        base_url = ollama_root
        if probe or ollama_ids is not None:
            healthy = bool(ollama_healthy)
        else:
            healthy = True

    brain: dict[str, Any] = {
        "backend": backend,
        "model": model,
        "base_url": base_url,
        "healthy": healthy,
        "checked_at": _utc_iso_z(),
        "wired": raw,
        "vllm_healthy": vllm_healthy,
        "ollama_healthy": ollama_healthy,
    }
    brain["display"] = format_action_brain_chip(brain)

    if (
        use_cache
        and probe
        and vllm_ids is None
        and ollama_ids is None
        and environ is None
    ):
        _action_brain_cache = (time.monotonic(), dict(brain))
    return brain


def clear_action_brain_cache() -> None:
    """Test helper — drop N59 probe cache."""
    global _action_brain_cache
    _action_brain_cache = None
