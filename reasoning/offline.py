"""Consolidated offline reasoning helpers (response import & passive provider)."""

# --- Merged from reasoning/response_import.py ---
def extract_answer(kind, envelope):
    def single(items):
        if not isinstance(items, list) or len(items) != 1:
            raise ValueError("Expected one answer")
        return items[0]

    try:
        if kind == "external":
            answer = envelope
        elif kind in ("groq", "openai", "openai-compatible", "local-compatible"):
            choice = single(envelope["choices"])
            msg = choice["message"]
            if choice["finish_reason"] != "stop" or msg["role"] != "assistant" or any(
                msg.get(key) for key in ("tool_calls", "function_call", "refusal", "audio")
            ):
                raise ValueError("Incomplete or non-text completion")
            answer = msg["content"]
        elif kind == "anthropic":
            part = single(envelope["content"])
            if envelope["role"] != "assistant" or envelope["stop_reason"] != "end_turn" or part["type"] != "text":
                raise ValueError("Incomplete or non-text message")
            answer = part["text"]
        elif kind == "gemini":
            candidate = single(envelope["candidates"])
            content = candidate["content"]
            part = single(content["parts"])
            if candidate["finishReason"] != "STOP" or content["role"] != "model" or set(part) != {"text"}:
                raise ValueError("Incomplete or non-text candidate")
            answer = part["text"]
        elif kind == "ollama":
            msg = envelope["message"]
            if envelope["done"] is not True or envelope.get("done_reason") != "stop" or (
                msg["role"] != "assistant" or msg.get("tool_calls") or msg.get("images")
            ):
                raise ValueError("Incomplete or non-text message")
            answer = msg["content"]
        else:
            raise ValueError("Unknown format")
        if not isinstance(answer, str) or not answer.strip() or len(answer.encode()) > 1024 * 1024:
            raise ValueError("Invalid text")
        return answer
    except (AttributeError, TypeError, KeyError, IndexError, UnicodeError) as exc:
        raise ValueError("Malformed provider response") from exc

# --- Merged from reasoning/passive_provider.py ---
import json
import re
from .llm_adapter import ProviderFailure, _build_provider_http_client, _validate_provider_endpoint


def native_reviewer(config, profile, credential):
    kind = config["kind"]
    required = {"kind", "model"} if kind == "ollama" else {"kind", "model", "credential_env"}
    if set(config) != required or not isinstance(config["model"], str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", config["model"]):
        raise ValueError("Invalid native provider configuration")
    model = config["model"]
    endpoints = {"anthropic": "https://api.anthropic.com/v1/messages",
                 "gemini": f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                 "ollama": "http://127.0.0.1:11434/api/chat",
                 "openai": "https://api.openai.com/v1/chat/completions"}
    endpoint = _validate_provider_endpoint(endpoints[kind], profile)

    def review(messages):
        import httpx
        system, user = (m["content"] for m in messages)
        headers = {"Accept-Encoding": "identity"}
        if kind == "anthropic":
            headers.update({"x-api-key": credential, "anthropic-version": "2023-06-01"})
            body = {"model": model, "max_tokens": 1024, "system": system, "messages": [messages[1]]}
        elif kind == "gemini":
            headers["x-goog-api-key"] = credential
            body = {"systemInstruction": {"parts": [{"text": system}]},
                    "contents": [{"role": "user", "parts": [{"text": user}]}],
                    "generationConfig": {"maxOutputTokens": 1024}}
        elif kind == "ollama":
            body = {"model": model, "messages": messages, "stream": False, "options": {"num_predict": 1024}}
        else:
            headers["Authorization"] = "Bearer " + credential
            body = {"model": model, "messages": messages, "max_completion_tokens": 1024}
        try:
            with _build_provider_http_client(endpoint, profile) as client:
                with client.stream("POST", endpoint, headers=headers, json=body, timeout=20) as response:
                    if response.status_code != 200:
                        code = {401:"PROVIDER_AUTH",403:"PROVIDER_AUTH",404:"MODEL_UNAVAILABLE",
                                429:"PROVIDER_RATE_LIMIT"}.get(response.status_code, "PROVIDER_REQUEST_REJECTED")
                        raise ProviderFailure(code)
                    if response.headers.get("content-encoding", "identity") != "identity":
                        raise ProviderFailure("UNSUPPORTED_PROVIDER_ENCODING")
                    data = bytearray()
                    for chunk in response.iter_bytes(chunk_size=16384):
                        if len(data) + len(chunk) > 1024 * 1024:
                            raise ProviderFailure("PROVIDER_RESPONSE_TOO_LARGE")
                        data.extend(chunk)
            return extract_answer(kind, json.loads(data))
        except httpx.TimeoutException:
            raise ProviderFailure("PROVIDER_TIMEOUT") from None
        except httpx.HTTPError:
            raise ProviderFailure("PROVIDER_CONNECTION") from None
        except (ValueError, RecursionError):
            raise ProviderFailure("INVALID_PROVIDER_RESPONSE") from None
    return review
