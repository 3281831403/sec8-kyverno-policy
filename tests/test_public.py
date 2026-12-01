"""Public smoke tests for the Kyverno-style policy simulator."""

from __future__ import annotations

from kyverno import (
    advance,
    apply_mutation,
    evaluate_policies,
    match_resource,
    new_context,
    parse_policy_set,
    validate_resource,
)


def _policy_set(rules=None, **over):
    raw = {
        "apiVersion": "kyverno-sim/1",
        "policies": [
            {
                "name": "guard",
                "rules": rules
                or [
                    {
                        "rule": "check-team",
                        "kind": "validate",
                        "action": "enforce",
                        "match": {"kinds": ["Deployment"]},
                        "pattern": {"metadata": {"labels": {"team": "*"}}},
                    }
                ],
            }
        ],
    }
    raw.update(over)
    return raw


def _resource(**over):
    raw = {
        "kind": "Deployment",
        "metadata": {
            "name": "web",
            "namespace": "prod",
            "labels": {"tier": "web", "team": "sre"},
        },
        "spec": {"replicas": 3},
    }
    raw.update(over)
    return raw


def test_public_api_version_must_match_exactly() -> None:
    assert parse_policy_set(_policy_set()) is not None
    assert parse_policy_set(_policy_set(apiVersion="kyverno-sim/1x")) is None


def test_public_selector_labels_compare_both_sides() -> None:
    resource = _resource(metadata={"name": "web", "namespace": "prod", "labels": {"tier": "db"}})
    assert match_resource({"labels": {"tier": "web"}}, resource) is False
    assert match_resource({"labels": {"tier": "db"}}, resource) is True


def test_public_star_pattern_accepts_any_present_value() -> None:
    rule = {"pattern": {"metadata": {"labels": {"team": "*"}}}}
    assert validate_resource(rule, _resource())["valid"] is True
    missing = _resource(metadata={"name": "web", "labels": {}})
    assert validate_resource(rule, missing)["valid"] is False


def test_public_replace_needs_an_existing_key() -> None:
    patch = [{"op": "replace", "path": "/metadata/labels/missing", "value": "x"}]
    assert apply_mutation(_resource(), patch) is None
    ok = [{"op": "add", "path": "/metadata/labels/owner", "value": "platform"}]
    mutated = apply_mutation(_resource(), ok)
    assert mutated["metadata"]["labels"]["owner"] == "platform"
    assert "owner" not in _resource()["metadata"]["labels"]


def test_public_audit_violation_does_not_deny() -> None:
    rules = [
        {
            "rule": "want-platform",
            "kind": "validate",
            "action": "audit",
            "match": {"kinds": ["Deployment"]},
            "pattern": {"metadata": {"labels": {"team": "platform"}}},
        }
    ]
    report = evaluate_policies(parse_policy_set(_policy_set(rules)), _resource())
    assert report["allowed"] is True
    assert report["action"] == "audit"
    assert len(report["violations"]) == 1