"""
Concurrent model calls are capped (OWASP API4, unrestricted resource consumption): a local CPU model serves one
request at a time, so extra callers wait instead of all running together and all timing out. No network.
"""

from __future__ import annotations

import asyncio

import httpx

from app.core.config import Settings
from app.modules.ai.llm import manager as _manager  # noqa: F401  (imported first, as the other provider tests do)
from app.modules.ai.providers.ollama import provider as provider_module
from app.modules.ai.providers.ollama.provider import OllamaProvider
from app.schemas.ai import LLMMessage, LLMRequest, MessageRole


def _request() -> LLMRequest:
    return LLMRequest(messages=[LLMMessage(role=MessageRole.USER, content="hi")], model="qwen3:4b", max_tokens=64, json_mode=True)


async def _peak_in_flight(callers: int) -> int:
    state = {"now": 0, "peak": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        state["now"] += 1
        state["peak"] = max(state["peak"], state["now"])
        await asyncio.sleep(0.05)
        state["now"] -= 1
        return httpx.Response(200, json={"message": {"content": "{}"}, "done": True, "done_reason": "stop"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        # A new provider per call, as the application does, so the cap must be shared across instances.
        await asyncio.gather(*[OllamaProvider(model="qwen3:4b", client=client).generate(_request()) for _ in range(callers)])
    return state["peak"]


def test_default_setting_allows_one_model_call_at_a_time():
    assert Settings(_env_file=None).LLM_MAX_CONCURRENCY == 1


def test_four_simultaneous_calls_reach_the_model_one_at_a_time(monkeypatch):
    monkeypatch.setattr(provider_module, "_configured_limit", lambda: 1)
    assert asyncio.run(_peak_in_flight(4)) == 1


def test_a_higher_configured_limit_is_honoured(monkeypatch):
    monkeypatch.setattr(provider_module, "_configured_limit", lambda: 2)
    assert asyncio.run(_peak_in_flight(4)) == 2


# ── Bounded wait queue (security audit 2026-12-07, E-07) ─────────────────────────────────────────────────────────────────────


def _ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"message": {"content": "{}"}, "done": True, "done_reason": "stop"})


async def _outcomes(callers: int) -> tuple[list[object], int]:
    calls = {"n": 0}

    async def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        await asyncio.sleep(0.05)
        return _ok(request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        results = await asyncio.gather(
            *[OllamaProvider(model="qwen3:4b", client=client).generate(_request()) for _ in range(callers)], return_exceptions=True
        )
    return list(results), calls["n"]


def test_default_wait_queue_is_bounded():
    assert Settings(_env_file=None).LLM_MAX_PENDING == 4


def test_callers_beyond_the_wait_queue_fail_fast_without_a_model_call(monkeypatch):
    from app.modules.ai.llm.exceptions import LLMBusyError, LLMConnectionError, LLMError, safe_fallback_reason

    monkeypatch.setattr(provider_module, "_configured_limit", lambda: 1)
    monkeypatch.setattr(provider_module, "_configured_max_pending", lambda: 2)
    results, model_calls = asyncio.run(_outcomes(5))
    busy = [r for r in results if isinstance(r, LLMBusyError)]
    assert len(busy) == 2 and model_calls == 3                       # 1 running + 2 waiting are served; 2 refused, never sent
    # Existing GatedGenerator callers turn any LLMError (and LLMConnectionError explicitly) into the deterministic report.
    assert isinstance(busy[0], LLMConnectionError) and isinstance(busy[0], LLMError)
    assert safe_fallback_reason(busy[0]) == "LLM busy: too many model calls are waiting (llm_busy)"


def test_zero_pending_means_no_waiting(monkeypatch):
    from app.modules.ai.llm.exceptions import LLMBusyError

    monkeypatch.setattr(provider_module, "_configured_limit", lambda: 1)
    monkeypatch.setattr(provider_module, "_configured_max_pending", lambda: 0)
    results, model_calls = asyncio.run(_outcomes(3))
    assert model_calls == 1 and sum(isinstance(r, LLMBusyError) for r in results) == 2


def test_the_queue_drains_and_later_callers_are_served(monkeypatch):
    monkeypatch.setattr(provider_module, "_configured_limit", lambda: 1)
    monkeypatch.setattr(provider_module, "_configured_max_pending", lambda: 1)

    async def run() -> tuple[list[object], list[object]]:
        first, _ = await _outcomes(4)
        second, _ = await _outcomes(2)
        return first, second

    first, second = asyncio.run(run())
    assert sum(isinstance(r, Exception) for r in first) == 2
    assert not any(isinstance(r, Exception) for r in second)         # the waiting counter returned to zero


def test_a_cancelled_waiter_releases_its_queue_place(monkeypatch):
    monkeypatch.setattr(provider_module, "_configured_limit", lambda: 1)
    monkeypatch.setattr(provider_module, "_configured_max_pending", lambda: 1)

    async def run() -> None:
        async def handler(request: httpx.Request) -> httpx.Response:
            await asyncio.sleep(0.05)
            return _ok(request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            running = asyncio.create_task(OllamaProvider(model="qwen3:4b", client=client).generate(_request()))
            await asyncio.sleep(0)
            waiter = asyncio.create_task(OllamaProvider(model="qwen3:4b", client=client).generate(_request()))
            await asyncio.sleep(0)
            waiter.cancel()
            await asyncio.gather(waiter, return_exceptions=True)
            await OllamaProvider(model="qwen3:4b", client=client).generate(_request())  # takes the freed place, not refused
            await running

    asyncio.run(run())
