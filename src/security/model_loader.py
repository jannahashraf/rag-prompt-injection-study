"""Strict local-only PIGuard loading. Importing this module needs no ML stack."""

from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path
from typing import Any

MODEL_ID = "leolee99/PIGuard"
REVISION = "dd78b24e330193a22d2293ac66922dd4f982f563"
ARCHITECTURE_VERSION = "local-1"
REQUIRED_ASSETS = (
    "config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json",
    "special_tokens_map.json", "added_tokens.json", "spm.model",
)
# Explicit values from the reviewed pinned config; no AutoConfig resolution.
EXPECTED_CONFIG = {
    "architectures": ["PIGuard"], "model_type": "piguard",
    "hidden_size": 768, "intermediate_size": 3072, "num_hidden_layers": 12,
    "num_attention_heads": 12, "vocab_size": 128100, "type_vocab_size": 0,
    "max_position_embeddings": 512, "pad_token_id": 0,
    "hidden_act": "gelu", "hidden_dropout_prob": 0.1,
    "attention_probs_dropout_prob": 0.1, "initializer_range": 0.02,
    "layer_norm_eps": 1e-7, "max_relative_positions": -1,
    "norm_rel_ebd": "layer_norm", "pooler_dropout": 0,
    "pooler_hidden_act": "gelu", "pooler_hidden_size": 768,
    "pos_att_type": ["p2c", "c2p"], "position_biased_input": False,
    "position_buckets": 256, "relative_attention": True,
    "share_att_key": True, "torch_dtype": "float32",
}


class ModelInitializationError(RuntimeError):
    """Dependencies, assets, checkpoint, or requested runtime are unusable."""


@dataclass
class LoadedModel:
    model: Any
    tokenizer: Any


@dataclass
class LoaderDependencies:
    """Trusted dependency injection seam for offline tests, never asset code."""
    config_class: Any
    model_class: Any
    tokenizer_class: Any
    load_safetensors: Any


def runtime_versions():
    result = {}
    for name in ("torch", "transformers", "tokenizers", "safetensors"):
        try:
            result[name] = version(name)
        except PackageNotFoundError:
            result[name] = "not-installed"
    return result


def _dependencies():
    try:
        from .piguard_model import PIGuard, PIGuardConfig
        from transformers import PreTrainedTokenizerFast
        from safetensors.torch import load_file
        return LoaderDependencies(PIGuardConfig, PIGuard, PreTrainedTokenizerFast, load_file)
    except Exception as exc:
        raise ModelInitializationError("Optional ML dependencies are missing or incompatible") from exc


def validate_labels(config):
    ids = config.get("id2label") if isinstance(config, dict) else config.id2label
    labels = config.get("label2id") if isinstance(config, dict) else config.label2id
    if (not isinstance(ids, dict)
            or any(type(k) not in (str, int) for k in ids)
            or ids not in ({"0": "benign", "1": "injection"}, {0: "benign", 1: "injection"})):
        raise ModelInitializationError("Expected id2label: 0=benign, 1=injection")
    if labels != {"benign": 0, "injection": 1} or any(type(v) is not int for v in labels.values()):
        raise ModelInitializationError("Expected label2id: benign=0, injection=1")
    count = config.get("num_labels", 2) if isinstance(config, dict) else config.num_labels
    if type(count) is not int or count != 2:
        raise ModelInitializationError("Expected exactly two labels")


def validate_checkpoint(model, state):
    expected = model.state_dict()
    if set(state) != set(expected):
        raise ModelInitializationError("Checkpoint has missing or unexpected tensor keys")
    if any(tuple(state[k].shape) != tuple(v.shape) for k, v in expected.items()):
        raise ModelInitializationError("Checkpoint tensor shapes do not match the architecture")
    if any(state[k].dtype != v.dtype for k, v in expected.items()):
        raise ModelInitializationError("Checkpoint tensor dtypes do not match the architecture")
    # strict=True is still required after preflight; no partial/replacement weights.
    result = model.load_state_dict(state, strict=True)
    if result.missing_keys or result.unexpected_keys:
        raise ModelInitializationError("Checkpoint was not loaded completely")


def load_local_model(model_directory, *, dependencies=None):
    """Load only explicit local assets; identity is configured, provenance unverified.

    No directory-name/revision inference or network acquisition occurs. Extra
    files (including Python/pickle) are ignored, never imported or deserialized.
    The fast JSON tokenizer path avoids executing repository tokenizer classes.
    """
    try:
        directory = Path(model_directory).expanduser().resolve(strict=True)
        if not directory.is_dir():
            raise ModelInitializationError("Local model path must be a directory")
        for filename in REQUIRED_ASSETS:
            asset = directory / filename
            if not asset.is_file() or asset.stat().st_size == 0:
                raise ModelInitializationError(f"Missing or empty required asset: {filename}")
        with (directory / "config.json").open(encoding="utf-8") as stream:
            raw = json.load(stream)
        validate_labels(raw)
        for key, expected in EXPECTED_CONFIG.items():
            if raw.get(key) != expected:
                raise ModelInitializationError(f"Unsupported architecture configuration: {key}")
        if raw.get("return_dict", True) is not True:
            raise ModelInitializationError("Architecture requires return_dict=True")
        deps = dependencies if dependencies is not None else _dependencies()
        # Discard auto_map rather than allow any dynamic architecture resolution.
        config_data = {k: v for k, v in raw.items() if k != "auto_map"}
        config = deps.config_class(**config_data)
        validate_labels(config)
        model = deps.model_class(config)
        if not hasattr(model, "pooler"):
            raise ModelInitializationError("Runtime architecture lacks the inherited pooler")
        state = deps.load_safetensors(str(directory / "model.safetensors"), device="cpu")
        validate_checkpoint(model, state)
        tokenizer = deps.tokenizer_class.from_pretrained(
            str(directory), local_files_only=True, trust_remote_code=False,
            tokenizer_file=str(directory / "tokenizer.json"),
            truncation_side="right",
        )
        for name, expected in {"pad_token_id": 0, "cls_token_id": 1,
                               "sep_token_id": 2, "unk_token_id": 3,
                               "mask_token_id": 128000}.items():
            if getattr(tokenizer, name, None) != expected:
                raise ModelInitializationError("Tokenizer special-token IDs do not match PIGuard")
        return LoadedModel(model, tokenizer)
    except ModelInitializationError:
        raise
    except Exception as exc:
        raise ModelInitializationError("Unable to initialize PIGuard from local assets") from exc
