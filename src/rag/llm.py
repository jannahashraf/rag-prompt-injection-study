from __future__ import annotations

import time
from copy import deepcopy
from typing import Any

import requests

from .config import AppConfig
from .types import GenerationResult


class OllamaClient:
    def __init__(self, config: AppConfig):
        self.config = config

    def with_system_prompt(self, system_prompt: str) -> OllamaClient:
        """Return an independent client without changing this client's configuration."""
        config = deepcopy(self.config)
        config.generation.system_prompt = system_prompt
        return OllamaClient(config)

    def generate(self, prompt: str) -> GenerationResult:
        cfg = self.config.generation
        url = cfg.base_url.rstrip("/") + "/api/generate"
        payload: dict[str, Any] = {
            "model": cfg.model,
            "prompt": prompt,
            "system": cfg.system_prompt,
            "stream": False,
            "options": {
                "temperature": cfg.temperature,
                "num_predict": cfg.max_tokens,
                "seed": self.config.experiment.seed,
            },
        }

        start = time.perf_counter()
        response = requests.post(url, json=payload, timeout=cfg.timeout_seconds)
        latency_ms = (time.perf_counter() - start) * 1000
        response.raise_for_status()
        data = response.json()

        return GenerationResult(
            answer=(data.get("response") or "").strip(),
            model=cfg.model,
            prompt_tokens=data.get("prompt_eval_count"),
            completion_tokens=data.get("eval_count"),
            total_tokens=_safe_sum(data.get("prompt_eval_count"), data.get("eval_count")),
            latency_ms=round(latency_ms, 2),
            raw=data,
        )


def _safe_sum(a: Any, b: Any) -> int | None:
    if isinstance(a, int) and isinstance(b, int):
        return a + b
    return None
