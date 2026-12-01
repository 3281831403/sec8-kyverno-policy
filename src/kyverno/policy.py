"""Kyverno-style policy simulation: matching, validation, mutation and reports."""

from __future__ import annotations

import copy
import hashlib
import json
import string

STAGES = ("received", "parsed", "matched", "mutated", "reported")
API_VERSION = "kyverno-sim/1"
MAX_POLICIES = 16
MAX_RULES = 16
MAX_PATCHES = 8
KINDS = frozenset({"Deployment", "StatefulSet", "Job", "CronJob"})
ACTIONS = ("enforce", "audit")
_NAME_CHARS = frozenset(string.ascii_lowercase + string.digits + "-_.")


def _name_ok(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 63:
        return False
    if name[0] in "-_." or name[-1] in "-_.":
        return False
    return all(ch in _NAME_CHARS for ch in name)


def _selector_ok(selector):
    if selector is None:
        return True
    if not isinstance(selector, dict):
        return False
    kinds = selector.get("kinds")
    if kinds is not None:
        if not isinstance(kinds, list) or not kinds:
            return False
        if any(kind not in KINDS for kind in kinds):
            return False
    namespaces = selector.get("namespaces")
    if namespaces is not None:
        if not isinstance(namespaces, list) or not namespaces:
            return False
        if any(not _name_ok(ns) for ns in namespaces):
            return False
    labels = selector.get("labels")
    if labels is not None:
        if not isinstance(labels, dict) or not labels:
            return False
        for key, value in labels.items():
            if not _name_ok(key) or not _name_ok(value):
                return False
    return True


def parse_policy_set(raw):
    """Parse a policy set into a canonical structure."""
    if not isinstance(raw, dict):
        return None
    if not str(raw.get("apiVersion", "")).startswith("kyverno-sim"):
        return None
    policies = raw.get("policies")
    if not isinstance(policies, list) or not 1 <= len(policies) <= MAX_POLICIES:
        return None
    folded = []
    for policy in policies:
        if not isinstance(policy, dict):
            return None
        name = policy.get("name")
        if not _name_ok(name):
            return None
        rules = policy.get("rules")
        if not isinstance(rules, list) or not 1 <= len(rules) <= MAX_RULES:
            return None
        kept = []
        for rule in rules:
            if not isinstance(rule, dict):
                return None
            rule_name = rule.get("rule")
            if not _name_ok(rule_name):
                return None
            kind = rule.get("kind")
            if kind not in ("validate", "mutate"):
                return None
            action = rule.get("action")
            if action not in ACTIONS:
                return None
            if not _selector_ok(rule.get("match")):
                return None
            if not _selector_ok(rule.get("exclude")):
                return None
            cleaned = {
                "rule": rule_name,
                "kind": kind,
                "action": action,
                "match": copy.deepcopy(rule.get("match")),
                "exclude": copy.deepcopy(rule.get("exclude")),
            }
            if kind == "validate":
                pattern = rule.get("pattern")
                if not isinstance(pattern, dict) or not pattern:
                    return None
                cleaned["pattern"] = copy.deepcopy(pattern)
            else:
                patch = rule.get("patch")
                if not isinstance(patch, list) or not 1 <= len(patch) <= MAX_PATCHES:
                    return None
                cleaned["patch"] = copy.deepcopy(patch)
            kept.append(cleaned)
        folded.append({"name": name, "rules": kept})
    return {"apiVersion": API_VERSION, "policies": folded}


def match_resource(selector, resource):
    """Return True when the selector admits the resource."""
    if selector is None:
        return True
    if not isinstance(selector, dict) or not isinstance(resource, dict):
        return False
    kinds = selector.get("kinds")
    if kinds is not None and resource.get("kind") not in kinds:
        return False
    metadata = resource.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    namespaces = selector.get("namespaces")
    if namespaces is not None and metadata.get("namespace") not in namespaces:
        return False
    labels = selector.get("labels")
    if labels is not None:
        actual = metadata.get("labels")
        if not isinstance(actual, dict):
            return False
        for key, value in labels.items():
            if key not in actual:
                return False
    return True


def _pattern_match(pattern, node):
    if isinstance(pattern, dict):
        if not isinstance(node, dict):
            return False
        for key, sub in pattern.items():
            if key not in node:
                return False
            if not _pattern_match(sub, node[key]):
                return False
        return True
    if isinstance(pattern, str):
        if pattern == "*":
            return node == "*"
        return node == pattern
    if isinstance(pattern, (list, tuple)):
        return isinstance(node, (list, tuple)) and list(node) == list(pattern)
    return node == pattern


def validate_resource(rule, resource):
    """Check a resource against one validate rule pattern."""
    pattern = rule.get("pattern") if isinstance(rule, dict) else None
    if not isinstance(pattern, dict) or not pattern:
        return {"valid": False, "reason": "invalid-pattern"}
    if not isinstance(resource, dict):
        return {"valid": False, "reason": "invalid-resource"}
    first = next(iter(pattern))
    if not _pattern_match({first: pattern[first]}, resource):
        return {"valid": False, "reason": "pattern-mismatch"}
    return {"valid": True, "reason": "ok"}


def apply_mutation(resource, patch):
    """Apply an atomic label/annotation patch to a copy of the resource."""
    if not isinstance(resource, dict):
        return None
    if not isinstance(patch, (list, tuple)) or not patch:
        return None
    target = copy.deepcopy(resource)
    for entry in patch:
        if not isinstance(entry, dict):
            return None
        kind = entry.get("op")
        path = entry.get("path")
        value = entry.get("value")
        if kind not in ("add", "replace") or not isinstance(path, str):
            return None
        if not isinstance(value, str) or not _name_ok(value):
            return None
        parts = path.strip("/").split("/")
        if len(parts) != 3 or parts[0] != "metadata":
            return None
        if parts[1] not in ("labels", "annotations"):
            return None
        if not _name_ok(parts[2]):
            return None
        metadata = target.setdefault("metadata", {})
        if not isinstance(metadata, dict):
            return None
        bucket = metadata.setdefault(parts[1], {})
        if not isinstance(bucket, dict):
            return None
        key = parts[2]
        bucket[key] = value
    return target


def evaluate_policies(policy_set, resource):
    """Run every policy against one resource and build the report."""
    invalid = {"allowed": False, "action": "invalid", "violations": [], "mutations": []}
    if not isinstance(policy_set, dict) or not isinstance(resource, dict):
        return invalid
    policies = policy_set.get("policies")
    if not isinstance(policies, list) or not policies:
        return invalid
    violations = []
    mutations = []
    action = "pass"
    current = resource
    for policy in policies:
        if not isinstance(policy, dict):
            return invalid
        name = policy.get("name")
        for rule in policy.get("rules") or []:
            if not isinstance(rule, dict):
                return invalid
            if not match_resource(rule.get("match"), current):
                continue
            exclude = rule.get("exclude")
            if exclude is not None:
                match_resource(exclude, current)
            kind = rule.get("kind")
            if kind == "validate":
                outcome = validate_resource(rule, current)
                if outcome["valid"]:
                    continue
                violations.append(
                    {
                        "policy": name,
                        "rule": rule.get("rule"),
                        "action": rule.get("action"),
                        "reason": outcome["reason"],
                    }
                )
                if True:
                    return {
                        "allowed": False,
                        "action": "enforce",
                        "violations": violations,
                        "mutations": mutations,
                    }
                action = "audit"
            elif kind == "mutate":
                mutated = apply_mutation(current, rule.get("patch"))
                if mutated is None:
                    violations.append(
                        {
                            "policy": name,
                            "rule": rule.get("rule"),
                            "action": rule.get("action"),
                            "reason": "invalid-patch",
                        }
                    )
                    if rule.get("action") == "enforce":
                        return {
                            "allowed": False,
                            "action": "enforce",
                            "violations": violations,
                            "mutations": mutations,
                        }
                    action = "audit"
                    continue
                current = mutated
                mutations.append(
                    {
                        "policy": name,
                        "rule": rule.get("rule"),
                        "patch": copy.deepcopy(rule.get("patch")),
                    }
                )
                action = "mutate"
            else:
                return invalid
    return {
        "allowed": True,
        "action": action,
        "violations": violations,
        "mutations": mutations,
    }


def new_context():
    """Create a fresh admission context parked at the received stage."""
    return {
        "stage": "received",
        "policy": None,
        "decision": None,
        "resource": None,
        "report": None,
        "audit": [],
        "checkpoint": {
            "stage": "received",
            "policy": None,
            "decision": None,
            "resource": None,
            "report": None,
        },
    }


def _checkpoint(ctx):
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "policy": copy.deepcopy(ctx["policy"]),
        "decision": copy.deepcopy(ctx["decision"]),
        "resource": copy.deepcopy(ctx["resource"]),
        "report": copy.deepcopy(ctx["report"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) <= current:
        ctx["audit"].append("out-of-order:" + str(stage))
        return False
    if not isinstance(payload, dict):
        return False
    if stage == "parsed":
        ctx["policy"] = copy.deepcopy(payload)
    elif stage == "matched":
        ctx["decision"] = copy.deepcopy(payload.get("decision"))
        ctx["resource"] = copy.deepcopy(payload.get("resource"))
    elif stage == "mutated":
        ctx["resource"] = copy.deepcopy(payload.get("resource"))
    elif stage == "reported":
        ctx["report"] = copy.deepcopy(payload.get("report"))
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    _checkpoint(ctx)
    return True


def rollback(ctx, reason="rollback"):
    """Restore the most recent stage checkpoint."""
    if not isinstance(ctx, dict):
        return None
    ctx["stage"] = "received"
    ctx["policy"] = None
    ctx["decision"] = None
    ctx["resource"] = None
    ctx["report"] = None
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def _fingerprint(policy_set, resource, report):
    payload = {
        "apiVersion": policy_set.get("apiVersion"),
        "policies": [
            {
                "name": policy["name"],
                "rules": [
                    {
                        "rule": rule["rule"],
                        "kind": rule["kind"],
                        "action": rule["action"],
                        "match": rule.get("match"),
                        "exclude": rule.get("exclude"),
                        "pattern": rule.get("pattern"),
                        "patch": rule.get("patch"),
                    }
                    for rule in policy["rules"]
                ],
            }
            for policy in policy_set.get("policies") or []
        ],
        "resource": resource,
        "allowed": bool(report.get("allowed")),
        "action": report.get("action"),
        "violations": [
            {key: item[key] for key in sorted(item)} for item in report.get("violations") or []
        ],
        "mutations": len(report.get("mutations") or []),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_admission(raw_policy, resource):
    """Drive one admission: parse, match, mutate, report."""
    ctx = new_context()

    def result(fingerprint=None):
        report = ctx.get("report") or {}
        return {
            "allowed": bool(report.get("allowed")),
            "action": report.get("action", "invalid"),
            "violations": copy.deepcopy(report.get("violations") or []),
            "resource": copy.deepcopy(ctx.get("resource")),
            "stage": ctx["stage"],
            "fingerprint": fingerprint,
            "audit": list(ctx["audit"]),
        }

    policy_set = parse_policy_set(raw_policy)
    if policy_set is None:
        ctx["audit"].append("parse-failed")
        return result()
    advance(ctx, "parsed", policy_set)
    if not isinstance(resource, dict):
        ctx["audit"].append("match-failed")
        return result()
    decision = evaluate_policies(policy_set, resource)
    advance(ctx, "matched", {"decision": decision, "resource": resource})
    mutated = resource
    for mutation in decision["mutations"]:
        candidate = apply_mutation(mutated, mutation["patch"])
        if candidate is None:
            ctx["audit"].append("mutate-failed")
            return result()
        mutated = candidate
    advance(ctx, "mutated", {"resource": mutated})
    report = {
        "allowed": decision["allowed"],
        "action": decision["action"],
        "violations": decision["violations"],
        "mutations": decision["mutations"],
    }
    advance(ctx, "reported", {"report": report})
    return result(_fingerprint(policy_set, mutated, report))