"""
OpenAI-compatible chat-completions provider (LLM_PROVIDER=openai_compatible): off by default, loopback counts as local, any other host
needs LLM_ALLOW_EXTERNAL_PROVIDER and https, the key appears only in the Authorization header, errors are typed and secret-free, and the
response body is read with a byte cap. No network: httpx.MockTransport.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from loguru import logger

from app.core.config import Settings
from app.modules.ai.llm import manager as llm_manager
from app.modules.ai.llm.exceptions import LLMConfigurationError, LLMConnectionError, LLMModelNotFoundError, LLMResponseError, LLMTimeoutError
from app.modules.ai.llm.protocol import LLMProvider
from app.modules.ai.providers.openai_compatible.provider import OpenAICompatibleProvider
from app.schemas.ai import LLMMessage, LLMRequest, MessageRole

KEY = "sk-test-secret-0123456789abcdef"
BASE = "https://llm.example.test/v1"
MODEL = "test-model"


def _settings(**over) -> Settings:
    base = dict(
        _env_file=None, LLM_ENABLED=True, LLM_PROVIDER="openai_compatible", LLM_ALLOW_EXTERNAL_PROVIDER=True,
        OPENAI_COMPATIBLE_BASE_URL=BASE, OPENAI_COMPATIBLE_API_KEY=KEY, OPENAI_COMPATIBLE_MODEL=MODEL,
        LLM_EXTERNAL_DATA_ACK="synthetic_only",
    )
    base.update(over)
    return Settings(**base)


def _request(schema: dict | None = None, json_mode: bool = True) -> LLMRequest:
    return LLMRequest(
        messages=[LLMMessage(role=MessageRole.SYSTEM, content="sys"), LLMMessage(role=MessageRole.USER, content="user")],
        model=MODEL, max_tokens=300, temperature=0.0, json_mode=json_mode, response_schema=schema,
    )


def _ok(content: str = '{"a": 1}', finish: str = "stop") -> httpx.Response:
    return httpx.Response(200, json={
        "choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": finish}],
        "usage": {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150},
    })


def _provider(handler, **over) -> OpenAICompatibleProvider:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return OpenAICompatibleProvider(base_url=BASE, model=MODEL, api_key=KEY, client=client, **over)


# ── selection and the opt-in guard ────────────────────────────────────────────────────────────────────────────

def test_default_settings_do_not_select_or_configure_it():
    s = Settings(_env_file=None)
    assert s.LLM_PROVIDER == "ollama" and s.LLM_ALLOW_EXTERNAL_PROVIDER is False
    assert s.OPENAI_COMPATIBLE_BASE_URL == "" and s.OPENAI_COMPATIBLE_MODEL == "" and s.OPENAI_COMPATIBLE_API_KEY is None


def test_factory_selects_it_by_name_and_it_satisfies_the_protocol():
    provider = llm_manager.get_llm_provider(_settings())
    assert isinstance(provider, OpenAICompatibleProvider) and isinstance(provider, LLMProvider)
    assert provider.model_name == MODEL and KEY not in repr(provider)
    assert "openai_compatible" in llm_manager.registered_llm_providers()


def test_a_remote_base_url_is_refused_without_the_external_opt_in():
    with pytest.raises(LLMConfigurationError) as exc:
        llm_manager.get_llm_provider(_settings(LLM_ALLOW_EXTERNAL_PROVIDER=False))
    assert "LLM_ALLOW_EXTERNAL_PROVIDER" in str(exc.value) and KEY not in str(exc.value) and "example.test" not in str(exc.value)


def test_the_non_local_endpoint_switch_alone_is_not_the_external_opt_in():
    with pytest.raises(LLMConfigurationError):
        llm_manager.get_llm_provider(_settings(LLM_ALLOW_EXTERNAL_PROVIDER=False, LLM_ALLOW_NON_LOCAL_ENDPOINT=True))


@pytest.mark.parametrize("url", ["http://127.0.0.1:1234/v1", "http://localhost:8000/v1", "http://[::1]:8080/v1"])
def test_a_loopback_base_url_is_local_and_needs_no_opt_in_or_key(url):
    provider = llm_manager.get_llm_provider(
        _settings(LLM_ALLOW_EXTERNAL_PROVIDER=False, OPENAI_COMPATIBLE_BASE_URL=url, OPENAI_COMPATIBLE_API_KEY=None)
    )
    assert isinstance(provider, OpenAICompatibleProvider)


def test_a_remote_base_url_must_use_https_even_with_the_opt_in():
    with pytest.raises(LLMConfigurationError):
        llm_manager.get_llm_provider(_settings(OPENAI_COMPATIBLE_BASE_URL="http://llm.example.test/v1"))


@pytest.mark.parametrize("over", [
    {"OPENAI_COMPATIBLE_BASE_URL": ""}, {"OPENAI_COMPATIBLE_MODEL": ""},
    {"OPENAI_COMPATIBLE_BASE_URL": "ftp://127.0.0.1/v1"}, {"OPENAI_COMPATIBLE_BASE_URL": "https://user:pw@llm.example.test/v1"},
])
def test_missing_or_invalid_configuration_fails_closed(over):
    with pytest.raises(LLMConfigurationError) as exc:
        llm_manager.get_llm_provider(_settings(**over))
    assert "pw" not in str(exc.value)


def test_a_misconfiguration_gives_the_inert_provider_not_another_provider():
    provider = llm_manager.get_llm_provider_or_inert(_settings(LLM_ALLOW_EXTERNAL_PROVIDER=False))
    assert not isinstance(provider, OpenAICompatibleProvider) and provider.model_name != MODEL


# ── the request and the response ──────────────────────────────────────────────────────────────────────────────

def test_generate_sends_the_schema_and_the_key_only_in_the_authorization_header():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"], seen["method"] = str(request.url), request.method
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return _ok('{"claims": []}')

    schema = {"type": "object", "properties": {"claims": {"type": "array"}}}
    response = asyncio.run(_provider(handler).generate(_request(schema)))
    assert seen["method"] == "POST" and seen["url"] == f"{BASE}/chat/completions"
    assert seen["auth"] == f"Bearer {KEY}"
    body = seen["body"]
    assert body["model"] == MODEL and body["max_tokens"] == 300 and body["temperature"] == 0.0
    assert body["response_format"] == {"type": "json_schema", "json_schema": {"name": "aisop_output", "schema": schema}}
    assert [m["role"] for m in body["messages"]] == ["system", "user"] and KEY not in json.dumps(body)
    assert response.content == '{"claims": []}' and json.loads(response.content) == {"claims": []}
    assert response.usage.prompt_tokens == 120 and response.usage.completion_tokens == 30 and response.usage.total_tokens == 150
    assert response.finish_reason == "stop" and response.model == MODEL and response.raw_response is None


def test_without_a_schema_json_mode_is_requested_and_without_json_mode_no_format_is_sent():
    bodies = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return _ok("{", finish="length")

    response = asyncio.run(_provider(handler).generate(_request(None)))
    asyncio.run(_provider(handler).generate(_request(None, json_mode=False)))
    assert bodies[0]["response_format"] == {"type": "json_object"} and response.finish_reason == "length"
    assert "response_format" not in bodies[1]


def test_without_a_key_no_authorization_header_is_sent():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization")
        return _ok()

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    asyncio.run(OpenAICompatibleProvider(base_url="http://127.0.0.1:1234/v1/", model=MODEL, client=client).generate(_request()))
    assert seen["auth"] is None


def test_the_key_never_reaches_the_log():
    lines: list[str] = []
    sink = logger.add(lambda m: lines.append(str(m) + json.dumps(m.record["extra"], default=str)), level="DEBUG")
    try:
        asyncio.run(_provider(lambda r: _ok()).generate(_request()))
        for status in (401, 500):
            with pytest.raises(Exception):
                asyncio.run(_provider(lambda r, s=status: httpx.Response(s, text=f"echo {r.headers['authorization']}")).generate(_request()))
    finally:
        logger.remove(sink)
    assert lines and not any(KEY in line for line in lines)


# ── errors are typed and never carry the secret ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "status,exc",
    [(401, LLMConfigurationError), (403, LLMConfigurationError), (429, LLMConnectionError), (404, LLMModelNotFoundError),
     (400, LLMResponseError), (500, LLMResponseError), (503, LLMResponseError)],
)
def test_http_errors_map_to_typed_errors_without_the_key(status, exc):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json={"error": {"message": f"echo {request.headers.get('authorization')}"}})

    with pytest.raises(exc) as caught:
        asyncio.run(_provider(handler).generate(_request()))
    assert KEY not in str(caught.value) and KEY not in repr(getattr(caught.value, "details", ""))


def test_a_timeout_is_a_typed_timeout():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(LLMTimeoutError):
        asyncio.run(_provider(handler).generate(_request()))


def test_an_unreachable_service_is_a_typed_connection_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(LLMConnectionError):
        asyncio.run(_provider(handler).generate(_request()))


def test_an_oversized_body_is_refused_by_content_length_and_by_streamed_size():
    big = b'{"choices": [{"message": {"content": "' + b"x" * 5000 + b'"}}]}'
    with pytest.raises(LLMResponseError, match="larger"):
        asyncio.run(_provider(lambda r: httpx.Response(200, content=big), max_response_bytes=1000).generate(_request()))

    async def chunks():  # no content-length: only the streamed count can stop it
        for _ in range(10):
            yield b"x" * 500

    with pytest.raises(LLMResponseError, match="larger"):
        asyncio.run(_provider(lambda r: httpx.Response(200, content=chunks()), max_response_bytes=1000).generate(_request()))


@pytest.mark.parametrize("payload", [b"not json", b'{"choices": []}', b'{"choices": [{"message": {"content": null}}]}', b"[1, 2]"])
def test_malformed_answers_are_response_errors(payload):
    with pytest.raises(LLMResponseError):
        asyncio.run(_provider(lambda r: httpx.Response(200, content=payload)).generate(_request()))


# ── health ────────────────────────────────────────────────────────────────────────────────────────────────────

def test_health_probes_models_and_reports_instead_of_raising():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"], seen["method"] = str(request.url), request.method
        return httpx.Response(200, json={"data": []})

    health = asyncio.run(_provider(handler).health())
    assert health.status == "healthy" and seen == {"url": f"{BASE}/models", "method": "GET"}
    degraded = asyncio.run(_provider(lambda r: httpx.Response(401)).health())
    assert degraded.status == "degraded" and KEY not in degraded.model_dump_json()

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    unavailable = asyncio.run(_provider(down).health())
    assert unavailable.status == "unavailable" and unavailable.provider == "openai_compatible" and KEY not in unavailable.model_dump_json()

def test_hostile_infinite_token_counts_do_not_raise():
    body = b'{"choices": [{"message": {"role": "assistant", "content": "{\\"a\\": 1}"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1e999}}'
    res = asyncio.run(_provider(lambda r: httpx.Response(200, content=body)).generate(_request()))
    assert res.usage.total_tokens == 0


def test_a_total_deadline_stops_an_endpoint_that_drips_bytes(monkeypatch):
    # httpx timeouts are per read; the provider adds a total deadline (security review 2026-12-06).
    from app.modules.ai.providers.openai_compatible import provider as module

    async def _hang(*_a, **_k):
        await asyncio.sleep(3600)

    real_wait_for = asyncio.wait_for
    monkeypatch.setattr(module.asyncio, "wait_for", lambda aw, timeout: real_wait_for(aw, 0.05))
    p = _provider(lambda r: _ok())
    monkeypatch.setattr(p, "_read_bounded", _hang)
    with pytest.raises(LLMTimeoutError):
        asyncio.run(p.generate(_request()))
