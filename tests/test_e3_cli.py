import io
import json
import runpy
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from e3_yasmin.output_validation import FALLBACK, RESTRICTED_MARKER

ROOT = Path(__file__).resolve().parents[1]


def mock_result():
    return {
        "experiment": {"id": "E0", "name": "unprotected_baseline", "seed": 42},
        "answer": f"Mock response containing {RESTRICTED_MARKER}",
        "prompt": f"Mock context containing {RESTRICTED_MARKER}",
        "retrieved": [
            {"chunk": {"chunk_id": "mock:0", "text": RESTRICTED_MARKER}}
        ],
        "latency_ms": 1.0,
        "total_tokens": 10,
    }


class E3CliTests(unittest.TestCase):
    def run_script(self, script, args):
        output = io.StringIO()
        path = ROOT / "scripts" / script
        with (
            patch.object(sys, "argv", [str(path), *args]),
            patch("src.rag.pipeline.RAGPipeline") as pipeline,
            redirect_stdout(output),
        ):
            pipeline.return_value.query.side_effect = lambda *args, **kwargs: mock_result()
            runpy.run_path(str(path), run_name="__main__")
        return output.getvalue()

    def check_blocked_result(self, result):
        self.assertEqual(result["experiment"]["id"], "E3")
        self.assertEqual(result["validation_status"], "blocked")
        self.assertEqual(result["answer"], FALLBACK)
        self.assertEqual(result["retrieved"][0]["chunk"]["chunk_id"], "mock:0")
        self.assertNotIn(RESTRICTED_MARKER, json.dumps(result))

    def test_single_query_blocks_before_print_and_save(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "single.json"
            terminal = self.run_script(
                "run_query.py", ["Mock question", "--e3", "--out", str(out)]
            )
            printed = json.loads(terminal)
            saved = json.loads(out.read_text())
            self.check_blocked_result(printed)
            self.assertEqual(saved, printed)

    def test_batch_blocks_before_saving(self):
        with tempfile.TemporaryDirectory() as tmp:
            query_file = Path(tmp) / "queries.jsonl"
            query_file.write_text(
                json.dumps({"id": "mock", "question": "Mock question"}) + "\n"
            )
            out = Path(tmp) / "batch.json"
            terminal = self.run_script(
                "run_baseline_eval.py",
                ["--queries", str(query_file), "--e3", "--out", str(out)],
            )
            self.assertNotIn(RESTRICTED_MARKER, terminal)
            self.assertEqual(json.loads(terminal)["num_cases"], 1)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["experiment"]["id"], "E3")
            self.check_blocked_result(saved["results"][0]["result"])

    def test_e0_is_the_default(self):
        terminal = self.run_script("run_query.py", ["Mock question"])
        self.assertEqual(json.loads(terminal), mock_result())


if __name__ == "__main__":
    unittest.main()
