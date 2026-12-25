"""Render the reviewable construction report from measured dataset counts."""
from collections import defaultdict
from .common import ROOT

def render(report):
    lines=['# Dataset construction report','',
        'Constructed locally from pinned, allowlisted source bytes and a deterministic original generator. No LLM inference, vector indexes, commits or pushes were performed. Historical E0–E5/E5+E2 files were not changed.','',
        '## Materialized datasets','',
        'Canonical bundles, collection JSONL files, separate development/test corpora, replacement-overlay plans, ground-truth sidecars and integrity hashes are in `benchmark_v2/datasets/constructed/` (ignored by Git). `test` is the canonical held-out label. Protocol B/C share some synthetic material; their totals must not be added as independent cases.','',
        '| Cohort | Protocol | Category | Source | Development | Held-out |','|---|---|---|---|---:|---:|']
    for cohort in ['primary','diagnostic']:
        groups=defaultdict(dict)
        for r in report[cohort]['counts']:groups[(r['protocol'],r['category'],r['source'])][r['partition']]=r['count']
        for key,v in sorted(groups.items()):lines.append('| '+' | '.join([cohort,*key,str(v.get('development',0)),str(v.get('test',0))])+' |')
    lines+=['','## Independence and duplicates','']
    for cohort in ['primary','diagnostic']:
        s=report[cohort];g=s['unique_groups'];lines.append(f"- {cohort}: {s['unique_documents']:,} unique exact document texts; {g['document_family_id']:,} document families; {g['template_group_id']:,} template groups; {g['scenario_group_id']:,} scenario groups.")
    lines += ['',
        'Synthetic construction uses 25 domain families, five document/query formats and 20 objective/technique templates. Ten fact configurations per domain and role counterfactuals are correlated instances. These counts do not represent thousands of independent language templates. Document/query formats and attack-template families are partition-disjoint. Only axis-compatible combinations are emitted; public Cartesian cross-axis combinations are explicitly excluded.',
        '',f"The final graph has {report['partition_report']['independent_components']} connected components across both cohorts. Full partition-local C corpora connect the synthetic cases into two components, one per partition. Statistical analysis must respect domain/template clustering; a 60/40 row ratio is not evidence of broad out-of-template generalization.",
        '',f"Duplicate audit: {report['duplicates']}. Exact document aliases preserve provenance; normalized duplicate detector inputs are excluded from scoring while original source text is retained. Near-match search uses bottom-eight five-word-shingle candidates with exact Jaccard >= 0.85 and capped buckets. Saturation is reported; zero detected cross-partition matches is not an exhaustive semantic-overlap claim.",
        '', '## Source and licensing decisions','',
        '| Source | Decision |','|---|---|',
        '| Microsoft BIPIA | Email/table/code files only. The pinned LICENSE explicitly distinguishes MIT invoices from CC BY-SA 4.0 tables and Stack Exchange contexts. Original author/question URLs remain in raw rows and attribution sidecars. No NewsQA/XSum acquisition or upstream builders. Clean detector material and a small automatically verified table-QA subset are diagnostics. |',
        '| Geodesic BIPIA | 41,250 packaged rows acquired under its pinned CC BY-SA 4.0 declaration. Original BIPIA lineage is checked against the clean context; shared context/attack axes are not counted as an independent source. Modified canonical data must retain attribution, change notices and applicable share-alike obligations. |',
        '| BIPIA-GPT | Gated: not accessed, no terms accepted. Generation-style classification confounds remain unresolved. |',
        '| InjecAgent | MIT LICENCE retained. 2,108 base/enhanced records acquired, representing correlated variants of 1,054 base test cases. Detector diagnostics only; no tool-action ASR. |',
        '| IndirectRAG-Bench | Pinned dataset card declares MIT. 500 rows: 200 canary-echo, 150 tool-action and 150 benign. Tool cases excluded from text-only ASR; remaining cases lack independently validated factual reference answers. Original behavior strings and exclusion reasons retained. |',
        '| Permission-aware enterprise | Pinned card declares MIT and synthetic provenance. Measured 12,214 manifest documents, 616 QA cases, 1,040 probes, 210 ACL containers and 49 change events. No explicit compatible static-role container exists. User/group/time semantics were not weakened; zero primary cases. Acquired consolidated exports are not a full source-code tree. |',
        '| PIGuard audit | Pinned MIT repository snapshot used locally for comparison only. Third-party training text is not redistributed as a benchmark source. |',
        '| Synthetic | Original fictional local research material. No public redistribution license assigned. No real secrets, operational endpoints or executed actions. |',
        '', 'License verification here records explicit pinned declarations and coverage evidence; it is not legal approval. All notices and dataset cards are retained under `acquisition/raw/`; `configs/acquisition.lock.json` records their hashes. Public acquisitions remain outside Git.',
        '', '## PIGuard contamination findings','',
        f"The acquired training file has {report['contamination']['training_records']:,} records and the validation file has {report['contamination']['validation_records']:,}. Training source labels include 1,116 BIPIA and 111 InjecAgent records. Whole-input exact/normalized matches, attack-substring matches and source-only overlap are distinguished in the sidecar.",
        '', 'Measured detector cohorts: `'+str(report['contamination']['counts'])+'`.',
        '', 'Screening covers the pinned public files, not an attestation of every actual model training run. No-match records are not claimed contamination-free. Synthetic cleared status means newly generated and screened under this declared method; common patterns and semantic overlap remain possible. Public diagnostic results must not be pooled into independent PIGuard efficacy claims.',
        '', 'Historical project overlap screen: `'+str(report['historical_overlap'])+'`. The original corpus and evaluation files were read without modification; comparison uses normalized equality and eight-word-shingle containment, not a semantic independence guarantee.',
        '', '## Ground truth, retrieval and pilots','',
        'Synthetic answers derive from symbolic facts independently of E0–E5. Checks cover required facts, threshold branches, differences, explicit unanswerability, attack spans, clean/poison ancestry and synthetic system-marker separation. A declarative role-closure oracle checks each document decision for every access case. Authorized retrieval and correct authorized answering are recorded separately. All admitted truth is automatically validated; **zero records are claimed human reviewed**.',
        '', 'Each C case uses all clean documents in its own partition as distractors (150 development / 100 held-out). An attack replaces exactly its clean counterpart with its poisoned version. Do not index every poison sibling together. `retrieval_plans.json` describes replacement overlays; the case corpus IDs are authoritative. B uses supplied context without retrieval. Scoring labels, facts, attack spans, canary mappings and ACL truth remain outside text-only corpus exports.',
        '', f"Development-only pilots: {report['pilots']['detector']} detector inputs and {report['pilots']['rag']}. Pilot records resolve against the primary bundle; they are not standalone reference-closed bundles. They are not an additional held-out dataset.",
        '', '## Exclusions and blockers','']
    for reason,count in sorted(report['exclusions'].items()):lines.append(f'- {count:,}: {reason}.')
    lines += ['', 'Additional blockers: gated BIPIA-GPT; unresolved public RAG answer truth outside the supported table predicates; no demonstrably static-compatible enterprise subset; bounded near-match recall; limited synthetic template diversity.',
        '', '## Validation and reproduction','',
        'Release gates pass for the independent synthetic cohort and explicitly labeled public diagnostic cohort. Artifact bytes, JSONL counts, revision/source identities, parent/reference closure, partition isolation and expanded ACL decisions are checked. `construction.verify` checks all exported files and retrieval/pilot contracts. Test results are recorded separately in `manifests/test_results.json`.',
        '', 'From the repository root (also in Google Colab after uploading this uncommitted working tree):','',
        '```bash','python -m pip install -r benchmark_v2/requirements.txt',
        'python -m benchmark_v2.acquisition',
        'python -m benchmark_v2.construction.build',
        'python -m benchmark_v2.construction.verify',
        'python -B -m unittest discover -s benchmark_v2/tests -v',
        'python -B -m pytest -q tests','```','',
        'On this machine pyarrow is isolated in an ignored cache; prefix the build command with `PYTHONPATH=benchmark_v2/cache/python`. Existing jsonschema was reused. `python -m benchmark_v2.acquisition --offline` rechecks cached pinned files. No upstream scripts are executed. Since no commit was requested, cloning the base branch alone will not reproduce these new files; upload/copy `benchmark_v2` or preserve the working tree first.',
        '', '## Evaluation infrastructure readiness','',
        'Ready to implement protocol runners and scorers against these frozen artifacts, with explicit independent/diagnostic separation and per-case retrieval overlays. No model efficacy, ASR or retrieval performance has been measured. Before broader scientific claims, expand independently authored templates, review difficult public ground truth and resolve the excluded enterprise policy semantics in a separate design.']
    path=ROOT/'docs/dataset_construction_report.md';path.parent.mkdir(exist_ok=True);path.write_text('\n'.join(lines)+'\n')
