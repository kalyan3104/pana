from __future__ import annotations
from dataclasses import dataclass
from typing import Protocol
import httpx


class LLMProvider(Protocol):
    name: str

    async def generate(self, system_prompt: str, user_prompt: str) -> str: ...


@dataclass
class DeterministicProvider:
    """Offline, zero-dependency analytical synthesizer used when no external LLM is configured."""

    name: str = "deterministic-local"

    async def generate(self, system_prompt: str, user_prompt: str) -> str:
        return user_prompt


@dataclass
class OpenAICompatibleProvider:
    base_url: str
    model: str
    api_key: str | None = None
    name: str = "openai-compatible"

    async def generate(self, system_prompt: str, user_prompt: str) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
        }
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(
                f"{self.base_url.rstrip('/')}/chat/completions",
                json=payload,
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]


def build_provider(
    provider_kind: str,
    base_url: str | None,
    model: str,
    api_key: str | None,
) -> LLMProvider:
    if provider_kind == "openai_compatible" and base_url:
        return OpenAICompatibleProvider(base_url=base_url, model=model, api_key=api_key)
    return DeterministicProvider()

