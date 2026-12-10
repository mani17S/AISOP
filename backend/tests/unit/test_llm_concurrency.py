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


# ── Bounded queue wait time (security audit 2026-12-07, E-07 follow-up) ──────────────────────────────────────────────────────


def test_default_queue_wait_is_bounded():
    assert Settings(_env_file=None).LLM_MAX_QUEUE_WAIT_SECONDS == 30.0


def test_queue_wait_must_be_positive_and_capped():
    import pytest
    from pydantic import ValidationError

    for bad in (0, -1, 601):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, LLM_MAX_QUEUE_WAIT_SECONDS=bad)


def _slow_running_then_waiter(hold: float, wait_limit: float, monkeypatch) -> tuple[object, int, int]:
    """One call holds the only slot for `hold` s; a second waits at most `wait_limit` s. Returns (waiter outcome, model calls, waiting after)."""
    monkeypatch.setattr(provider_module, "_configured_limit", lambda: 1)
    monkeypatch.setattr(provider_module, "_configured_max_pending", lambda: 4)
    monkeypatch.setattr(provider_module, "_configured_queue_wait", lambda: wait_limit)

    async def run() -> tuple[object, int, int]:
        calls = {"n": 0}

        async def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            await asyncio.sleep(hold)
            return _ok(request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            running = asyncio.create_task(OllamaProvider(model="qwen3:4b", client=client).generate(_request()))
            await asyncio.sleep(0)
            waiter = await asyncio.gather(OllamaProvider(model="qwen3:4b", client=client).generate(_request()), return_exceptions=True)
            await running
            waiting_after = provider_module._WAITING.get(asyncio.get_running_loop(), 0)
            # The slot is free again: a later caller is served at once.
            await OllamaProvider(model="qwen3:4b", client=client).generate(_request())
        return waiter[0], calls["n"], waiting_after

    return asyncio.run(run())


def test_a_waiter_past_the_queue_wait_limit_gets_llm_busy_without_a_model_call(monkeypatch):
    from app.modules.ai.llm.exceptions import LLMBusyError, safe_fallback_reason

    outcome, model_calls, waiting_after = _slow_running_then_waiter(hold=0.3, wait_limit=0.05, monkeypatch=monkeypatch)
    assert isinstance(outcome, LLMBusyError) and outcome.details.get("queue_wait_timeout") is True
    assert safe_fallback_reason(outcome) == "LLM busy: too many model calls are waiting (llm_busy)"
    assert model_calls == 2                                           # the running call and the later one; the timed-out waiter sent nothing
    assert waiting_after == 0                                         # its queue place was freed


def test_a_waiter_within_the_queue_wait_limit_is_served(monkeypatch):
    outcome, model_calls, waiting_after = _slow_running_then_waiter(hold=0.05, wait_limit=5.0, monkeypatch=monkeypatch)
    assert not isinstance(outcome, Exception)
    assert model_calls == 3 and waiting_after == 0


def test_timed_out_waiters_do_not_leak_slots_or_queue_places(monkeypatch):
    from app.modules.ai.llm.exceptions import LLMBusyError

    monkeypatch.setattr(provider_module, "_configured_limit", lambda: 1)
    monkeypatch.setattr(provider_module, "_configured_max_pending", lambda: 2)
    monkeypatch.setattr(provider_module, "_configured_queue_wait", lambda: 0.05)

    async def run() -> tuple[list[object], int, bool]:
        async def handler(request: httpx.Request) -> httpx.Response:
            await asyncio.sleep(0.2)
            return _ok(request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            first = await asyncio.gather(
                *[OllamaProvider(model="qwen3:4b", client=client).generate(_request()) for _ in range(3)], return_exceptions=True
            )
            loop = asyncio.get_running_loop()
            # Both waiters timed out; the counter is back to zero and the single slot is free (not held by a timed-out waiter).
            return list(first), provider_module._WAITING.get(loop, 0), provider_module._GATES[loop].locked()

    first, waiting_after, locked = asyncio.run(run())
    assert sum(isinstance(r, LLMBusyError) for r in first) == 2
    assert waiting_after == 0 and locked is False
