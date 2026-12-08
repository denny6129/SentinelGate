"""Decode completed text-only provider exports without contacting a provider."""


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
