"""Prompt/generator adapter used only after E1 has selected private snapshots."""
from dataclasses import asdict

from src.e2.isolation import SYSTEM_PROMPTS, build_isolated_prompt


class IsolatedBackend:
    variant = "combined"

    def __init__(self, backend):
        self.llm = backend.llm.with_system_prompt(SYSTEM_PROMPTS[self.variant])

    def build_prompt(self, question, retrieved):
        return build_isolated_prompt(question, retrieved, self.variant)

    def run_metadata(self):
        return dict(
            e2_variant=self.variant,
            effective_generation=asdict(self.llm.config.generation),
            generation_seed=self.llm.config.experiment.seed,
            exposure_basis="retained_original_chunk_text_before_e2_serialization",
        )
