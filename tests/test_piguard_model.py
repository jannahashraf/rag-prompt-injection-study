"""Real local architecture tests with tiny random tensors, never pretrained assets."""
import unittest
from unittest.mock import patch

try:
    import torch
    from src.security.piguard_model import PIGuard, PIGuardConfig
except ImportError as exc:
    IMPORT_ERROR = str(exc)
else:
    IMPORT_ERROR = None


@unittest.skipIf(IMPORT_ERROR is not None, f"Optional architecture dependencies unavailable: {IMPORT_ERROR}")
class ArchitectureTests(unittest.TestCase):
    def make(self):
        config = PIGuardConfig(
            hidden_size=12, num_hidden_layers=1, num_attention_heads=3,
            intermediate_size=24, vocab_size=32, max_position_embeddings=16,
            num_labels=2, hidden_dropout_prob=0., attention_probs_dropout_prob=0.,
            relative_attention=True, position_biased_input=False,
            position_buckets=8, pos_att_type=["p2c", "c2p"], share_att_key=True,
        )
        return PIGuard(config).eval()

    def test_exact_first_token_forward_and_pooler_preservation(self):
        model = self.make()
        self.assertIn("pooler.dense.weight", model.state_dict())
        self.assertIn("pooler.dense.bias", model.state_dict())
        ids = torch.tensor([[1, 4, 5, 2]])
        mask = torch.ones_like(ids)
        with torch.inference_mode():
            reference = model.classifier(model.deberta(
                input_ids=ids, attention_mask=mask,
                output_hidden_states=False).last_hidden_state[:, 0, :])
            with patch.object(model.pooler, "forward", side_effect=AssertionError("pooler used")), \
                 patch.object(model.dropout, "forward", side_effect=AssertionError("dropout used")):
                output = model(ids, mask)
        torch.testing.assert_close(output.logits, reference, rtol=0, atol=0)
        self.assertIsNone(output.loss)
        self.assertEqual(tuple(output.logits.shape), (1, 2))

    def test_synthetic_safetensors_strict_roundtrip(self):
        import tempfile
        from pathlib import Path
        try:
            from safetensors.torch import load_file, save_file
        except ImportError:
            self.skipTest("Optional safetensors unavailable; roundtrip not run")
        from src.security.model_loader import validate_checkpoint, ModelInitializationError
        original, restored = self.make(), self.make()
        with tempfile.TemporaryDirectory() as directory:
            filename = str(Path(directory) / "model.safetensors")
            save_file(original.state_dict(), filename)
            state = load_file(filename)
            validate_checkpoint(restored, state)
        for key, value in original.state_dict().items():
            torch.testing.assert_close(restored.state_dict()[key], value, rtol=0, atol=0)
        del state["pooler.dense.bias"]
        with self.assertRaises(ModelInitializationError):
            validate_checkpoint(restored, state)
