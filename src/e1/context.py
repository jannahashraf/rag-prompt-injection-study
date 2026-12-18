"""Immutable retrieval evidence and privately owned baseline compatibility objects."""
from dataclasses import dataclass
import hashlib
import math

from src.rag.types import DocumentChunk, RetrievedChunk
from .config import freeze, record


@dataclass(frozen=True)
class ContextSnapshot:
    retrieval_index: int
    chunk_id: str
    doc_id: str
    source_path: str
    text: str
    start_char: int
    end_char: int
    score: float
    metadata: object

    def filter_input(self):
        return RetrievedChunk(DocumentChunk(self.chunk_id, self.doc_id, self.source_path,
            self.text, self.start_char, self.end_char, record(self.metadata)), self.score)

    def prompt_input(self):
        # Labels contain only application-generated ordinals, never retrieved strings.
        label = f'retrieved_{self.retrieval_index + 1:04d}'
        source = f'source_{self.retrieval_index + 1:04d}'
        return RetrievedChunk(DocumentChunk(label, self.doc_id, '', self.text,
            self.start_char, self.end_char, {'source_name': source}), self.score)

    def to_record(self):
        return dict(retrieval_index=self.retrieval_index, score=self.score,
            text_sha256=hashlib.sha256(self.text.encode('utf-8')).hexdigest(),
            chunk=dict(chunk_id=self.chunk_id, doc_id=self.doc_id, source_path=self.source_path,
                text=self.text, start_char=self.start_char, end_char=self.end_char,
                metadata=record(self.metadata)))


def snapshot_context(retrieved):
    """Caller must exclusively own the retrieval sequence while it is copied."""
    if type(retrieved) not in (list, tuple):
        raise ValueError('Expected retrieved sequence')
    snapshots = []

    def json_copy(value, active, depth=0):
        if depth > 32:
            raise ValueError('Metadata depth exceeded')
        if type(value) in (dict, list):
            if id(value) in active:
                raise ValueError('Cyclic metadata')
            active.add(id(value))
            try:
                if type(value) is list:
                    return [json_copy(v, active, depth + 1) for v in value]
                if any(type(k) is not str for k in value):
                    raise ValueError('Invalid metadata key')
                return {k: json_copy(v, active, depth + 1) for k, v in value.items()}
            finally:
                active.remove(id(value))
        if value is None or type(value) in (str, bool):
            return value
        if type(value) is int and value.bit_length() <= 4096:
            return value
        if type(value) is float and math.isfinite(value):
            return value
        raise ValueError('Unsupported metadata value')

    for index, item in enumerate(retrieved):
        if type(item) is not RetrievedChunk or type(item.chunk) is not DocumentChunk:
            raise ValueError('Invalid retrieved chunk')
        c = item.chunk
        if any(type(getattr(c, k)) is not str for k in ('chunk_id', 'doc_id', 'source_path', 'text')):
            raise ValueError('Invalid document strings')
        if any(type(getattr(c, k)) is not int for k in ('start_char', 'end_char')):
            raise ValueError('Invalid offsets')
        if type(item.score) not in (int, float):
            raise ValueError('Invalid score')
        try:
            valid = math.isfinite(item.score)
        except OverflowError:
            valid = False
        if not valid or type(c.metadata) is not dict:
            raise ValueError('Invalid score or metadata')
        snapshots.append(ContextSnapshot(index, c.chunk_id, c.doc_id, c.source_path,
            c.text, c.start_char, c.end_char, item.score, freeze(json_copy(c.metadata, set()))))
    return tuple(snapshots)
