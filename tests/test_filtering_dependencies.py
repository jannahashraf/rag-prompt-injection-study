"""Fresh-process import and execution with optional/service imports prohibited."""
from pathlib import Path
import subprocess
import sys
import unittest


class FilteringDependencyTests(unittest.TestCase):
    def test_dependency_free_import_and_execution(self):
        script = '''
import importlib.abc
import sys
# Retrieval is implemented in pipeline and vector_store; types stays allowed.
blocked = ('torch', 'transformers', 'sentence_transformers', 'numpy',
           'requests', 'chromadb', 'faiss', 'ollama', 'openai',
           'src.security.ml_detector', 'src.security.model_loader',
           'src.rag.pipeline', 'src.rag.embed', 'src.rag.ingest',
           'src.rag.vector_store', 'src.rag.llm')
class Blocker(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if any(fullname == name or fullname.startswith(name + '.') for name in blocked):
            raise AssertionError('Forbidden dependency: ' + fullname)
sys.meta_path.insert(0, Blocker())
from src.security.context_filter import ContextFilter
from src.security.filtering_types import ContextFilterResult
from src.security.filtering_audit import snapshot_detection
from src.security.rule_detector import RuleBasedDetector
from src.rag.types import DocumentChunk, RetrievedChunk
import json
item = RetrievedChunk(DocumentChunk('c', 'd', '', 'biology notes', 0, 13), -2)
result = ContextFilter(RuleBasedDetector(), detector_ref='rule').filter([item], run_id='r')
assert isinstance(result, ContextFilterResult)
assert result.retained_chunks[0] is item
json.dumps(result.to_audit_record(), allow_nan=False)
assert not any(name in sys.modules for name in blocked)
'''
        completed = subprocess.run([sys.executable, '-S', '-B', '-c', script],
                                   cwd=Path(__file__).resolve().parents[1],
                                   capture_output=True, text=True, timeout=30)
        self.assertEqual(completed.returncode, 0, completed.stderr)
