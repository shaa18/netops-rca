"""Minimal HTTP tool-calling client for OpenAI, Ollama, or Gemini (no SDK bloat)."""

from __future__ import annotations

import json
from typing import Any

import httpx

from app.config import Settings


class LLMError(RuntimeError):
    pass


def _openai_base_url(settings: Settings) -> str:
    if settings.llm_base_url:
        return settings.llm_base_url
    if settings.llm_provider == "ollama":
        return "http://localhost:11434/v1"
    return "https://api.openai.com/v1"


def chat_with_tools(
    settings: Settings,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    timeout: float = 45.0,
) -> dict[str, Any]:
    """
    Send one turn to the configured LLM with function/tool definitions.

    Returns a normalized dict:
      {"content": str, "tool_calls": [{"id", "name", "args"}], "usage": {"prompt_tokens", "completion_tokens"}}
    """
    provider = settings.llm_provider.lower()
    if provider in {"openai", "ollama"}:
        return _call_openai_compat(settings, messages, tools, timeout)
    if provider == "gemini":
        return _call_gemini(settings, messages, tools, timeout)
    raise LLMError(f"Unsupported LLM provider: {settings.llm_provider}")


def _call_openai_compat(
    settings: Settings,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    timeout: float,
) -> dict[str, Any]:
    url = f"{_openai_base_url(settings)}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if settings.llm_api_key:
        headers["Authorization"] = f"Bearer {settings.llm_api_key}"

    payload: dict[str, Any] = {
        "model": settings.llm_model,
        "messages": messages,
        "temperature": 0,
    }
    if tools:
        payload["tools"] = tools

    with httpx.Client(timeout=timeout) as client:
        resp = client.post(url, headers=headers, json=payload)
    if resp.status_code >= 400:
        raise LLMError(f"{settings.llm_provider} HTTP {resp.status_code}: {resp.text[:300]}")

    data = resp.json()
    msg = (data.get("choices") or [{}])[0].get("message") or {}
    parsed_calls: list[dict[str, Any]] = []
    for tc in msg.get("tool_calls") or []:
        fn = tc.get("function") or {}
        raw_args = fn.get("arguments") or "{}"
        try:
            args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
        except json.JSONDecodeError:
            args = {}
        parsed_calls.append({"id": tc.get("id", "call"), "name": fn.get("name", ""), "args": args})

    usage = data.get("usage") or {}
    return {
        "content": msg.get("content") or "",
        "tool_calls": parsed_calls,
        "usage": {
            "prompt_tokens": int(usage.get("prompt_tokens") or 0),
            "completion_tokens": int(usage.get("completion_tokens") or 0),
        },
    }


def _call_gemini(
    settings: Settings,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    timeout: float,
) -> dict[str, Any]:
    base = settings.llm_base_url or "https://generativelanguage.googleapis.com/v1beta"
    url = f"{base}/models/{settings.llm_model}:generateContent?key={settings.llm_api_key}"

    system_parts: list[str] = []
    contents: list[dict[str, Any]] = []
    for m in messages:
        role = m.get("role")
        if role == "system":
            system_parts.append(str(m.get("content", "")))
        elif role == "user":
            contents.append({"role": "user", "parts": [{"text": str(m.get("content", ""))}]})
        elif role == "assistant":
            parts: list[dict[str, Any]] = []
            if m.get("content"):
                parts.append({"text": str(m["content"])})
            for tc in m.get("tool_calls") or []:
                parts.append({"functionCall": {"name": tc["name"], "args": tc.get("args", {})}})
            if parts:
                contents.append({"role": "model", "parts": parts})
        elif role == "tool":
            contents.append(
                {
                    "role": "user",
                    "parts": [
                        {
                            "functionResponse": {
                                "name": m.get("name", "tool"),
                                "response": {"result": m.get("content", "")},
                            }
                        }
                    ],
                }
            )

    payload: dict[str, Any] = {
        "contents": contents,
        "generationConfig": {"temperature": 0},
    }
    if system_parts:
        payload["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
    if tools:
        payload["tools"] = [
            {
                "functionDeclarations": [
                    {
                        "name": t["function"]["name"],
                        "description": t["function"]["description"],
                        "parameters": t["function"]["parameters"],
                    }
                    for t in tools
                ]
            }
        ]

    with httpx.Client(timeout=timeout) as client:
        resp = client.post(url, json=payload)
    if resp.status_code >= 400:
        raise LLMError(f"gemini HTTP {resp.status_code}: {resp.text[:300]}")

    data = resp.json()
    cand_parts = (((data.get("candidates") or [{}])[0]).get("content") or {}).get("parts") or []
    text_chunks: list[str] = []
    calls: list[dict[str, Any]] = []
    for idx, p in enumerate(cand_parts):
        if "text" in p:
            text_chunks.append(p["text"])
        elif "functionCall" in p:
            fc = p["functionCall"]
            calls.append({"id": f"gem-{idx}", "name": fc.get("name", ""), "args": fc.get("args") or {}})

    meta = data.get("usageMetadata") or {}
    return {
        "content": "\n".join(text_chunks).strip(),
        "tool_calls": calls,
        "usage": {
            "prompt_tokens": int(meta.get("promptTokenCount") or 0),
            "completion_tokens": int(meta.get("candidatesTokenCount") or 0),
        },
    }
