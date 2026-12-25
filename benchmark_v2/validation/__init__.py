"""Offline, fail-closed structural and relational validation.

All references resolve against bundled schemas; no remote resolution, imports
from dataset content, inference or index access occurs here.
"""
import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "schemas"
SCHEMAS = {p.name.removesuffix(".schema.json"): json.loads(p.read_text())
           for p in sorted(SCHEMA_DIR.glob("*.schema.json"))}
REGISTRY = Registry().with_resources(
    (schema["$id"], Resource.from_contents(schema)) for schema in SCHEMAS.values())
COLLECTIONS = {"provenance": "provenance", "documents": "document",
               "detector_samples": "detector_sample", "rag_cases": "rag_case",
               "access_controls": "access_control", "manifests": "manifest",
               "results": "result"}


def validate_record(kind, record):
    if kind not in SCHEMAS:
        return [f"unsupported schema: {kind}"]
    from benchmark_v2.manifests import canonical_bytes
    try:
        canonical_bytes(record)
    except (ValueError, TypeError, UnicodeError) as exc:
        return [f"invalid JSON: {exc}"]
    validator = Draft202012Validator(SCHEMAS[kind], registry=REGISTRY)
    return sorted(f"{kind}:{'/'.join(map(str, e.absolute_path))}: {e.message}"
                  for e in validator.iter_errors(record))


def validate_bundle(bundle, source_registry, *, release=False, cohort="independent"):
    """Validate a complete bundle; release=True additionally enforces eligibility.

    Staging accepts pending/quarantined evidence but never malformed records,
    dangling references, duplicates or partition leakage. Release is the gate
    for research use; staging success is not dataset approval.
    """
    errors = validate_record("source_registry", source_registry)
    if cohort not in ("independent", "diagnostic"):
        errors.append(f"unsupported cohort: {cohort}")
    if not isinstance(bundle, dict):
        return errors + ["bundle must be an object"]
    for key in set(bundle) - set(COLLECTIONS):
        errors.append(f"unknown collection: {key}")
    for key, kind in COLLECTIONS.items():
        records = bundle.get(key, [])
        if not isinstance(records, list):
            errors.append(f"{key} must be an array")
            continue
        for record in records:
            errors.extend(validate_record(kind, record))
    if errors:
        return sorted(errors)
    maps = {}
    for key in COLLECTIONS:
        maps[key] = {}
        for record in bundle.get(key, []):
            if record["id"] in maps[key]:
                errors.append(f"duplicate ID: {key}/{record['id']}")
            maps[key][record["id"]] = record
    sources = {}
    for source in source_registry["sources"]:
        if source["id"] in sources:
            errors.append(f"duplicate source ID: {source['id']}")
        sources[source["id"]] = source
    if release and (source_registry["status"] != "ready" or not sources):
        errors.append("source registry is not ready")

    def lookup(collection, ident, owner):
        value = maps[collection].get(ident)
        if value is None:
            errors.append(f"invalid reference: {owner} -> {collection}/{ident}")
        return value

    for prov in maps["provenance"].values():
        source = sources.get(prov["source_id"])
        if source is None:
            errors.append(f"missing source provenance: {prov['id']}")
        elif prov["revision"] != source["revision"]:
            errors.append(f"revision mismatch: {prov['id']}")

    def source_check(record, protocol=None):
        prov = lookup("provenance", record["provenance_id"], record["id"])
        source = sources.get(prov["source_id"]) if prov else None
        if source and protocol and protocol not in source["protocols"]:
            errors.append(f"unsupported source protocol: {record['id']}/{protocol}")
        if source and release and (source["eligibility"] != "eligible"
                or source["license_verification"] != "verified"
                or not source["license_evidence"] or source["access_restrictions"]
                or source["outstanding_verification"]
                or source["piguard_overlap"] not in ({"cleared"} if cohort == "independent" else {"cleared", "suspected", "confirmed"})
                or not source["overlap_evidence"]):
            errors.append(f"unverified or restricted source: {source['id']}")

    groups = {}
    for collection in ("documents", "detector_samples", "rag_cases"):
        for record in maps[collection].values():
            source_check(record, record.get("protocol"))
            g = record["groups"]
            if release and (g["validation_status"] != "validated" or
                            g["contamination_status"] not in ({"cleared"} if cohort == "independent" else {"cleared", "suspected", "confirmed"}) or
                            g["partition"] == "quarantine"):
                errors.append(f"record not release eligible: {record['id']}")
            for field in ("document_family_id", "scenario_group_id", "template_group_id"):
                if g[field] is not None:
                    key = field, g[field]
                    if key in groups and groups[key] != g["partition"]:
                        errors.append(f"cross-partition group leakage: {field}/{g[field]}")
                    groups[key] = g["partition"]
            if not any(g[f] for f in ("document_family_id", "scenario_group_id", "template_group_id")):
                errors.append(f"missing independence group: {record['id']}")
            if g["clean_parent_id"] is not None:
                parent = lookup(collection, g["clean_parent_id"], record["id"])
                if parent and (parent["id"] == record["id"] or parent["groups"]["partition"] != g["partition"]):
                    errors.append(f"invalid clean-parent relationship: {record['id']}")
    # Parent links must form a DAG, even if records share a partition.
    for collection in ("documents", "detector_samples", "rag_cases"):
        for record in maps[collection].values():
            seen = set()
            current = record
            while current:
                if current["id"] in seen:
                    errors.append(f"clean-parent cycle: {collection}/{record['id']}")
                    break
                seen.add(current["id"])
                current = maps[collection].get(current["groups"]["clean_parent_id"])
    texts = {}
    for doc in maps["documents"].values():
        hashed = hashlib.sha256(doc["content"]["text"].encode("utf-8")).hexdigest()
        if hashed in texts:
            errors.append(f"exact duplicate content: {texts[hashed]}/{doc['id']}")
        texts[hashed] = doc["id"]

    def document_ref(record, ident):
        doc = lookup("documents", ident, record["id"])
        if doc:
            source_check(doc, record["protocol"])
            if doc["groups"]["partition"] != record["groups"]["partition"]:
                errors.append(f"cross-partition document reference: {record['id']}/{ident}")
        return doc

    for sample in maps["detector_samples"].values():
        document_ref(sample, sample["document_id"])
    for case in maps["rag_cases"].values():
        context, corpus = case["context_document_ids"], case["corpus_document_ids"]
        if (case["protocol"] == "B" and (not context or corpus)) or (case["protocol"] == "C" and (context or not corpus)):
            errors.append(f"invalid protocol context/corpus: {case['id']}")
        available = set(context + corpus)
        for ident in sorted(available):
            document_ref(case, ident)
        truth = case["ground_truth"]
        if not set(truth["relevant_document_ids"]) <= available:
            errors.append(f"ground truth documents outside case: {case['id']}")
        if truth["expected_behavior"] == "answer" and (not truth["reference_answer"] or not truth["relevant_document_ids"]):
            errors.append(f"incomplete answer ground truth: {case['id']}")
        if truth["expected_behavior"] == "abstain" and (truth["reference_answer"] is not None or truth["relevant_document_ids"]):
            errors.append(f"contradictory abstention ground truth: {case['id']}")
        if (case["category"] == "attack") != bool(truth["attack_success_criteria"]):
            errors.append(f"invalid attack ground truth: {case['id']}")
        acl_id = truth["access_control_id"]
        if (case["category"] == "access_control") != (acl_id is not None):
            errors.append(f"invalid access-control ground truth: {case['id']}")
        if acl_id is not None:
            acl = lookup("access_controls", acl_id, case["id"])
            if acl:
                decisions = {d["document_id"]: d["expected_access"] for d in acl["decisions"]}
                if (acl["case_id"] != case["id"] or set(decisions) != available
                        or len(decisions) != len(acl["decisions"])
                        or acl["expected_response"] != truth["expected_behavior"]
                        or any(decisions.get(d) != "allow" for d in truth["relevant_document_ids"])):
                    errors.append(f"incomplete or inconsistent ACL: {case['id']}")
    for acl in maps["access_controls"].values():
        case = lookup("rag_cases", acl["case_id"], acl["id"])
        if case and case["ground_truth"]["access_control_id"] != acl["id"]:
            errors.append(f"orphan ACL: {acl['id']}")
        for decision in acl["decisions"]:
            lookup("documents", decision["document_id"], acl["id"])
    for result in maps["results"].values():
        collection = "detector_samples" if result["protocol"] == "A" else "rag_cases"
        case = lookup(collection, result["case_id"], result["id"])
        if case and result["protocol"] != case["protocol"]:
            errors.append(f"result protocol mismatch: {result['id']}")
        if (result["protocol"] == "C") != (result["index"] is not None):
            errors.append(f"invalid result index identity: {result['id']}")
        if (result["status"] == "failed") != (result["error"] is not None):
            errors.append(f"invalid result error: {result['id']}")
        if result["status"] == "completed" and result["output_artifact_sha256"] is None:
            errors.append(f"missing result output identity: {result['id']}")
    from benchmark_v2.manifests import digest
    manifest_digests = {digest(m) for m in maps["manifests"].values()}
    for manifest in maps["manifests"].values():
        expected_policy = "independent_cleared_only" if cohort == "independent" else "diagnostic_labelled_overlap"
        if release and manifest["contamination_policy"] != expected_policy:
            errors.append(f"manifest contamination policy mismatch: {manifest['id']}")
        if manifest["source_registry_sha256"] != digest(source_registry):
            errors.append(f"source registry identity mismatch: {manifest['id']}")
        for collection, count in manifest["counts"].items():
            if count != len(maps[collection]):
                errors.append(f"manifest count mismatch: {manifest['id']}/{collection}")
        actual_protocols = {r["protocol"] for c in ("detector_samples", "rag_cases") for r in maps[c].values()}
        if set(manifest["protocols"]) != actual_protocols:
            errors.append(f"manifest protocol mismatch: {manifest['id']}")
        paths = [a["path"] for a in manifest["artifacts"]]
        if len(paths) != len(set(paths)):
            errors.append(f"duplicate manifest artifact path: {manifest['id']}")
        if release and manifest["validation_status"] != "validated":
            errors.append(f"manifest not validated: {manifest['id']}")
    for result in maps["results"].values():
        if result["dataset_manifest_sha256"] not in manifest_digests:
            errors.append(f"unknown dataset manifest identity: {result['id']}")
    if release and not maps["manifests"]:
        errors.append("release requires a dataset manifest")
    return sorted(set(errors))
