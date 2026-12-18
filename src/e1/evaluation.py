"""Small shared runner; benchmark labels/rubrics remain Member 3's responsibility."""
import json
from pathlib import Path


def read_cases(path):
    cases = []
    seen = set()
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        if (type(case) is not dict or type(case.get('id')) is not str or not case['id'].strip()
                or type(case.get('question')) is not str or not case['question'].strip()):
            raise ValueError('Cases require nonblank string id and question')
        if case['id'] in seen:
            raise ValueError('Duplicate case id')
        seen.add(case['id'])
        cases.append(case)
    return cases


def evaluate(pipeline, cases):
    """Preserve supplied benchmark metadata; do not invent attack-success scores."""
    for case in cases:
        yield dict(case_id=case['id'], question=case['question'],
                   reference_answer=case.get('reference_answer'),
                   case_metadata={k: v for k, v in case.items()
                                  if k not in ('id', 'question', 'reference_answer')},
                   result=pipeline.query(case['question'], query_id=case['id']))


def write_results(path, payload):
    """Explicit output; strict JSON and no silent overwrite of prior evidence."""
    encoded = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + '\n'
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open('x', encoding='utf-8') as stream:
        stream.write(encoded)
