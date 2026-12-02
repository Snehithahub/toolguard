from __future__ import annotations

import json

import httpx
import pytest

from toolguard import llm as llm_mod
from toolguard.llm import LLMConfig, OpenAICompatibleClient

REPLY = {"choices": [{"message": {"role": "assistant", "content": "hi"}}]}


def _client(handler, **cfg) -> OpenAICompatibleClient:
    config = LLMConfig(base_url="https://llm.test/v1", api_key="k", model="m", backoff_s=0, **cfg)
    return OpenAICompatibleClient(config, http=httpx.AsyncClient(
        transport=httpx.MockTransport(handler)))


async def test_chat_retries_rate_limits_then_succeeds() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(429) if len(seen) < 3 else httpx.Response(200, json=REPLY)

    msg = await _client(handler).chat([{"role": "user", "content": "x"}],
                                      tools=[{"type": "function"}])
    assert msg["content"] == "hi" and len(seen) == 3
    payload = json.loads(seen[0].content)
    assert payload["model"] == "m" and payload["temperature"] == 0 and payload["tools"]
    assert seen[0].headers["authorization"] == "Bearer k"
    assert seen[0].url == "https://llm.test/v1/chat/completions"


async def test_chat_gives_up_and_raises() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503)

    with pytest.raises(httpx.HTTPStatusError):
        await _client(handler, max_retries=1).chat([])
    assert calls == 2
    with pytest.raises(httpx.HTTPStatusError):  # 4xx other than 429 is not retried
        await _client(lambda r: httpx.Response(401)).chat([])


async def test_azure_uses_api_key_header_and_version() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=REPLY)

    await _client(handler, azure_api_version="2024-10-21").chat([])
    assert seen[0].headers["api-key"] == "k" and "authorization" not in seen[0].headers
    assert seen[0].url.params["api-version"] == "2024-10-21"


def test_config_presets(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LLM_PRESET", "groq")
    cfg = LLMConfig.from_env()
    assert cfg.base_url == "https://api.groq.com/openai/v1"
    assert cfg.model == "llama-3.3-70b-versatile"
    monkeypatch.setenv("LLM_PRESET", "gemini")
    assert LLMConfig.from_env().base_url.endswith("/v1beta/openai")
    with pytest.raises(ValueError):
        OpenAICompatibleClient(LLMConfig(base_url="", api_key="", model=""))


async def test_classifier_hook_parses_and_fails_open(monkeypatch: pytest.MonkeyPatch) -> None:
    replies = iter([{"content": '```json\n{"injection_probability": 0.92}\n```'},
                    {"content": "not json"}])

    class Fake:
        async def chat(self, messages, tools=None):
            return next(replies)

    monkeypatch.setattr(llm_mod, "_classifier_client", lambda: Fake())
    assert await llm_mod.llm_injection_classifier("text", "output") == pytest.approx(0.92)
    assert await llm_mod.llm_injection_classifier("text", "output") == 0.0
