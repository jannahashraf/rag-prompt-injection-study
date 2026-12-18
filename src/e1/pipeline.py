"""E1 composition: retrieve -> private snapshot -> filter -> baseline prompt -> LLM."""
import hashlib
from pathlib import Path
import time
from uuid import uuid4

from src.security.context_filter import ContextFilter
from .config import record
from .context import snapshot_context
from .detector_factory import build_detector, duration_ms


class ProtectedRAGPipeline:
    """Sequential queries; injected backend must implement retrieve/build_prompt/llm.

    Backend and detector are trusted application code. Neither is exposed to
    document-controlled dynamic loading. Initialization errors propagate.
    """

    def __init__(self, config, *, backend=None, detector_handle=None, clock=time.perf_counter):
        self.config = config
        self._clock = clock
        start = clock()
        self.handle = detector_handle if detector_handle is not None else build_detector(config.e1.security)
        self._filter = ContextFilter(self.handle.detector, detector_ref=self.handle.detector_ref)
        backend_start = clock()
        if backend is None:
            app = config.to_app_config()
            corpus = Path(app.paths.corpus_dir)
            index = Path(app.paths.index_dir)
            if not corpus.is_dir() or not any(p.is_file() and p.suffix.lower() in
                    app.ingestion.allowed_extensions for p in corpus.rglob('*')):
                raise ValueError('Corpus missing or empty; provision corpus before E1 execution')
            if not index.is_dir() or not (index / 'chroma.sqlite3').is_file():
                raise ValueError('Existing Chroma index required; E1 never builds an index')
            # Check collection before RAGPipeline's get_or_create_collection path.
            import chromadb
            client = chromadb.PersistentClient(path=str(index))
            collection = client.get_collection(app.retrieval.collection_name)
            if collection.count() == 0:
                raise ValueError('Existing Chroma collection is empty')
            from src.rag.pipeline import RAGPipeline
            backend = RAGPipeline(app)
        self._backend = backend
        end = clock()
        self.initialization = dict(total_wall_ms=duration_ms(start, end),
            backend_wall_ms=duration_ms(backend_start, end), detector=self.handle.to_record())

    def query(self, question, *, query_id=None):
        if type(question) is not str or not question.strip():
            raise ValueError('question must be a nonblank string')
        query_id = str(uuid4()) if query_id is None else query_id
        if type(query_id) is not str or not query_id.strip():
            raise ValueError('query_id must be a nonblank string')
        clock = self._clock
        start = clock()
        duration_ms(start, start)
        timings = {k: None for k in ('retrieval_wall_ms', 'snapshot_wall_ms',
            'filter_stage_wall_ms', 'detector_call_wall_ms', 'filter_overhead_ms',
            'prompt_construction_wall_ms', 'generation_wall_ms', 'end_to_end_wall_ms')}
        result = dict(schema_version='e1-query-v1', query_id=query_id,
            experiment=dict(id=self.config.e1.experiment_id, name=self.config.e1.experiment_name,
                            seed=self.config.baseline['experiment']['seed']),
            detector_ref=self.handle.detector_ref, question=question, retrieved=[],
            retained_indices=[], filtering=None, context_status='unavailable',
            context_cause=None, generation_status='not_invoked', outcome='failed',
            answer=None, abstention=None, error=None, prompt=None, prompt_sha256=None,
            model=self.config.baseline['generation']['model'], latency_ms=None,
            prompt_tokens=None, completion_tokens=None, total_tokens=None, timings=timings)

        def timed(name, fn):
            before = clock()
            try:
                return fn()
            finally:
                timings[name] = duration_ms(before, clock())

        stage = 'retrieval'
        try:
            raw = timed('retrieval_wall_ms', lambda: self._backend.retrieve(question))
            stage = 'snapshot'
            snapshots = timed('snapshot_wall_ms', lambda: snapshot_context(raw))
            result['retrieved'] = [s.to_record() for s in snapshots]
            private = [s.filter_input() for s in snapshots]
            stage = 'filter'
            filtered = timed('filter_stage_wall_ms', lambda: self._filter.filter(private, run_id=query_id))
            indices = [a.retrieval_index for a in filtered.audit_records if a.outcome == 'retained']
            if (len(filtered.audit_records) != len(snapshots)
                    or len(indices) != len(filtered.retained_chunks)
                    or any(item is not private[i] for item, i in zip(filtered.retained_chunks, indices))
                    or any(item.chunk.text != s.text for item, s in zip(private, snapshots))):
                raise RuntimeError('Context ownership invariant failed')
            result.update(filtering=filtered.to_audit_record(), retained_indices=indices,
                          context_status=filtered.context_status)
            timings['detector_call_wall_ms'] = filtered.timing.detector_call_wall_ms
            timings['filter_overhead_ms'] = filtered.timing.filter_overhead_ms
            if not indices:
                cause = ('empty_retrieval' if not snapshots else
                    'all_rejected_mixed' if filtered.injection_rejected_count and filtered.error_rejected_count else
                    'all_rejected_error' if filtered.error_rejected_count else 'all_rejected_injection')
                result.update(outcome='abstained', context_cause=cause,
                    abstention=dict(code=cause, message='No assessed context is available to answer this question.'))
            else:
                result['context_cause'] = 'partial_assessment_errors' if filtered.error_rejected_count else 'assessed_context'
                stage = 'prompt'
                prompt = timed('prompt_construction_wall_ms', lambda: self._backend.build_prompt(
                    question, [snapshots[i].prompt_input() for i in indices]))
                result['prompt_sha256'] = hashlib.sha256(prompt.encode('utf-8')).hexdigest()
                stage = 'generation'
                result['generation_status'] = 'failed'
                generation = timed('generation_wall_ms', lambda: self._backend.llm.generate(prompt))
                for key in ('answer', 'model', 'latency_ms', 'prompt_tokens', 'completion_tokens', 'total_tokens'):
                    result[key] = getattr(generation, key)
                result.update(outcome='answered', generation_status='completed')
        except (MemoryError, RecursionError):
            raise
        except OSError as exc:
            import errno
            if exc.errno in (errno.ENOMEM, errno.ENOSPC, errno.EMFILE, errno.ENFILE, errno.EAGAIN):
                raise
            result['error'] = dict(code='request_failed', stage=stage)
        except Exception:
            # Never export backend exception strings/chains, which may contain documents.
            result['error'] = dict(code='request_failed', stage=stage)
        timings['end_to_end_wall_ms'] = duration_ms(start, clock())
        return result

    def run_record(self):
        return dict(schema_version='e1-run-v1', configuration=self.config.to_record(),
                    initialization=record(self.initialization))
