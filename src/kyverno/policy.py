"""Kyverno-style policy simulation: matching, validation, mutation and reports.

Implements the TR-1142 contract:

* the manifest ``apiVersion`` must equal ``kyverno-sim/1`` as one whole string;
* policy and rule names are 1..63 chars from ``[a-z0-9-_.]`` with no
  separator (``-_.``) at either end; there are 1..16 policies and 1..16
  rules per policy;
* match/exclude selectors constrain only ``kinds`` (exactly Deployment,
  StatefulSet, Job, CronJob), ``namespaces`` and label key/value pairs;
  omitted dimensions are unrestricted and ``None``/``{}`` selectors always
  hit; label constraints require the key to exist and the value to be equal;
* pattern validation is layer-by-layer: pattern objects require every key
  to exist and recurse, string leaves compare exactly, a ``"*"`` leaf only
  requires the value to exist and be non-empty, and list leaves compare
  order and content;
* mutation patches only add/replace ``metadata.labels``/
  ``metadata.annotations`` through a strict three-segment absolute path;
  ``replace`` requires the key to already exist; each batch is applied
  atomically on a deep copy so any step failure voids the whole batch and
  the original resource is never modified;
* validation and mutation failures follow the rule action: ``enforce``
  denies immediately after recording the violation, ``audit`` records only
  and evaluation continues;
* the admission context moves received -> parsed -> matched -> mutated ->
  reported exactly one step at a time; skipped/replayed/backward stages are
  recorded as ``out-of-order`` and leave the context unchanged; rollback
  restores the most recent successful stage checkpoint and never rewrites
  an already generated report;
* the report fingerprint is determined only by the api version, the policy
  content ordered by policy name, the rewritten resource and the decision,
  so policy write order and repeated execution never change it.
"""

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
_SEPARATORS = "-_."


def _name_ok(name):
    """Return True for a contract name: lowercase alnum plus ``-_.``.

    Length is 1..63 and the first/last character must not be a separator.
    """
    if not isinstance(name, str) or not 1 <= len(name) <= 63:
        return False
    if name[0] in _SEPARATORS or name[-1] in _SEPARATORS:
        return False
    return all(ch in _NAME_CHARS for ch in name)


def _selector_ok(selector):
    """Validate the shape and enumerated dimensions of a selector.

    ``None`` means the selector object is absent entirely and is valid; an
    empty dict is a valid selector that matches everything.
    """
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
    """Parse and validate a raw policy manifest into a canonical structure.

    Returns the canonical policy set, or ``None`` when the manifest violates
    the TR-1142 contract.
    """
    if not isinstance(raw, dict):
        return None

    # The version must equal the agreed value as one whole string, never a
    # prefix or a looser match.
    if raw.get("apiVersion") != API_VERSION:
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
    """Return True when the selector admits the resource.

    Every dimension *given* in the selector must hold; dimensions omitted
    from the selector are unrestricted.  ``None`` and ``{}`` selectors are
    empty match objects and therefore always hit.  Label constraints require
    the key to exist *and* the value to be exactly equal.
    """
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
            # Key must be present and the value must compare exactly.
            if key not in actual or actual[key] != value:
                return False

    return True


def _star_leaf_holds(node):
    """A ``"*"`` pattern leaf only requires the value to exist and be non-empty.

    ``None`` and empty strings/collections fail.  Present scalars (including
    ``0`` and ``False``) are values and therefore hold.
    """
    if node is None:
        return False
    if isinstance(node, (str, list, tuple, dict, set, frozenset)):
        return len(node) > 0
    return True


def _pattern_match(pattern, node):
    """Layer-by-layer comparison of a pattern against a resource node."""
    if isinstance(pattern, dict):
        if not isinstance(node, dict):
            return False
        for key, sub_pattern in pattern.items():
            # Every pattern key must exist on the node and recurse.
            if key not in node:
                return False
            if not _pattern_match(sub_pattern, node[key]):
                return False
        return True

    if isinstance(pattern, str):
        if pattern == "*":
            return _star_leaf_holds(node)
        # String leaves are compared by exact equality.
        return node == pattern

    if isinstance(pattern, (list, tuple)):
        # List leaves are order- and content-sensitive.
        return isinstance(node, (list, tuple)) and list(node) == list(pattern)

    # Scalar leaves (numbers, booleans, None, ...) compare exactly.
    return node == pattern


def validate_resource(rule, resource):
    """Check a resource against one validate rule's pattern."""
    pattern = rule.get("pattern") if isinstance(rule, dict) else None
    if not isinstance(pattern, dict) or not pattern:
        return {"valid": False, "reason": "invalid-pattern"}
    if not isinstance(resource, dict):
        return {"valid": False, "reason": "invalid-resource"}

    # Compare the whole pattern recursively, not just its first key.
    if not _pattern_match(pattern, resource):
        return {"valid": False, "reason": "pattern-mismatch"}
    return {"valid": True, "reason": "ok"}


def _valid_patch_path(path):
    """Validate a strict three-segment path under metadata labels/annotations.

    Accepted shape: ``/metadata/<labels|annotations>/<name>`` -- the three
    logical segments are ``metadata``, the bucket and the key, with a
    leading slash.  A contract name is required as the final segment.
    Leading/double/empty segments are rejected rather than normalized away.

    Returns ``(bucket, key)`` or ``None`` when the path is invalid.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    parts = path.split("/")
    # ["", "metadata", bucket, key]
    if len(parts) != 4 or parts[0] != "":
        return None
    if parts[1] != "metadata":
        return None
    bucket = parts[2]
    if bucket not in ("labels", "annotations"):
        return None
    key = parts[3]
    if not _name_ok(key):
        return None
    return bucket, key


def apply_mutation(resource, patch):
    """Apply an atomic label/annotation patch batch to a copy of resource.

    Returns the mutated copy, or ``None`` if any entry is invalid or any
    step cannot be applied (e.g. ``replace`` on a missing key).  All work
    happens on a deep copy, so the input resource is never modified and a
    failed batch is entirely void.
    """
    if not isinstance(resource, dict):
        return None
    if not isinstance(patch, (list, tuple)) or not patch:
        return None

    target = copy.deepcopy(resource)

    for entry in patch:
        if not isinstance(entry, dict):
            return None

        op = entry.get("op")
        path = entry.get("path")
        value = entry.get("value")
        if op not in ("add", "replace"):
            return None
        # Label/annotation values are strings; annotation values may carry
        # arbitrary characters (URLs, punctuation, spaces).
        if not isinstance(value, str):
            return None

        parsed_path = _valid_patch_path(path)
        if parsed_path is None:
            return None
        bucket_name, key = parsed_path

        metadata = target.get("metadata")
        if not isinstance(metadata, dict):
            return None

        if op == "replace":
            # Replace only updates an existing key in an existing bucket.
            bucket = metadata.get(bucket_name)
            if not isinstance(bucket, dict) or key not in bucket:
                return None
        else:
            bucket = metadata.setdefault(bucket_name, {})
            if not isinstance(bucket, dict):
                return None

        bucket[key] = value

    return target


def _violation(policy_name, rule, reason):
    return {
        "policy": policy_name,
        "rule": rule.get("rule"),
        "action": rule.get("action"),
        "reason": reason,
    }


def evaluate_policies(policy_set, resource):
    """Run every matching rule against one resource and build the decision.

    Returns a report dict with ``allowed``, ``action``, ``violations`` and
    ``mutations``.  Enforcement failures return immediately after recording
    the violation; audit failures are recorded and evaluation continues.
    """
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
        policy_name = policy.get("name")

        for rule in policy.get("rules") or []:
            if not isinstance(rule, dict):
                return invalid

            # The match object decides whether the rule applies at all.
            if not match_resource(rule.get("match"), current):
                continue

            # Exclude is an independent match object: a hit skips the rule
            # entirely -- no validation and no mutation may run afterwards.
            exclude = rule.get("exclude")
            if exclude is not None and match_resource(exclude, current):
                continue

            kind = rule.get("kind")

            if kind == "validate":
                outcome = validate_resource(rule, current)
                if outcome["valid"]:
                    continue

                violations.append(_violation(policy_name, rule, outcome["reason"]))

                if rule.get("action") == "enforce":
                    # Enforce: reject immediately; the violation is recorded.
                    return {
                        "allowed": False,
                        "action": "enforce",
                        "violations": violations,
                        "mutations": mutations,
                    }
                # Audit: record only and keep evaluating later rules.
                action = "audit"

            elif kind == "mutate":
                mutated = apply_mutation(current, rule.get("patch"))
                if mutated is None:
                    violations.append(_violation(policy_name, rule, "invalid-patch"))

                    if rule.get("action") == "enforce":
                        # A rewrite failure follows the rule action too.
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
                        "policy": policy_name,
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
    """Snapshot the current stage state as the latest rollback checkpoint."""
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "policy": copy.deepcopy(ctx["policy"]),
        "decision": copy.deepcopy(ctx["decision"]),
        "resource": copy.deepcopy(ctx["resource"]),
        "report": copy.deepcopy(ctx["report"]),
    }


def advance(ctx, stage, payload=None):
    """Move the context exactly one stage forward.

    Only the immediate next stage is accepted.  Skipping ahead, replaying
    the current stage or moving backwards is recorded as an
    ``out-of-order:<stage>`` audit entry and the context state is left
    untouched.
    """
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False

    current_index = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) != current_index + 1:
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
    """Restore the most recent successful stage checkpoint.

    The checkpoint is refreshed after every accepted advance, so a rollback
    after the reported stage restores the generated report rather than
    wiping it; a late rollback can therefore never rewrite an existing
    report.  Returns the context, or ``None`` for a non-context argument.
    """
    if not isinstance(ctx, dict):
        return None

    checkpoint = ctx.get("checkpoint")
    if not isinstance(checkpoint, dict):
        return None

    ctx["stage"] = checkpoint.get("stage")
    ctx["policy"] = copy.deepcopy(checkpoint.get("policy"))
    ctx["decision"] = copy.deepcopy(checkpoint.get("decision"))
    ctx["resource"] = copy.deepcopy(checkpoint.get("resource"))
    ctx["report"] = copy.deepcopy(checkpoint.get("report"))
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sorted_records(items):
    """Order report records deterministically for fingerprinting."""
    return sorted(items or [], key=_canonical_json)


def _fingerprint(policy_set, resource, report):
    """Compute the report fingerprint.

    The fingerprint covers only the api version, the policy content ordered
    by policy name (so authoring order is irrelevant), the rewritten resource
    and the decision results.  Report lists are canonicalized so runtime
    evaluation order under a permuted manifest cannot change the hash.
    """
    policies = sorted(policy_set.get("policies") or [], key=lambda policy: policy["name"])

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
            for policy in policies
        ],
        "resource": resource,
        "allowed": bool(report.get("allowed")),
        "action": report.get("action"),
        "violations": [
            {key: item[key] for key in sorted(item)}
            for item in _sorted_records(report.get("violations"))
        ],
        "mutations": [
            {key: item[key] for key in sorted(item)}
            for item in _sorted_records(report.get("mutations"))
        ],
    }

    blob = _canonical_json(payload)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_admission(raw_policy, resource):
    """Drive one full admission: parse, match/evaluate, mutate, report."""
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

    # Match + validate + mutate according to the rules, producing the decision.
    decision = evaluate_policies(policy_set, resource)
    advance(ctx, "matched", {"decision": decision, "resource": resource})

    # Replay the recorded, already-validated batches onto a fresh chain
    # starting from the input to obtain the final rewritten resource.  Every
    # recorded batch is itself atomic and copies its input, so the original
    # resource is never modified.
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
