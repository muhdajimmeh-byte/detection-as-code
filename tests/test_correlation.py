"""Tests for Sigma v2 correlation rules.

A correlation rule is only as good as the base rules it references, so these
tests resolve those references by UUID and fail loudly on a dangling one. That
is a real failure mode: renaming or deleting a base rule silently turns its
correlation into dead logic, and nothing in a YAML linter would catch it.

Fixtures here are *sequences* rather than single events, because the thing under
test is behaviour over a time window.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from conftest import FIXTURES_DIR, RULES_DIR
from tools.sigma_eval import evaluate_correlation, load_rule, parse_timespan


def _all_rules() -> List[Dict[str, Any]]:
    return [load_rule(p) for p in sorted(RULES_DIR.rglob("*.yml"))]


def _correlation_paths() -> List[Path]:
    return [p for p in sorted(RULES_DIR.rglob("*.yml")) if "correlation" in load_rule(p)]


def _rule_id(path: Path) -> str:
    return path.relative_to(RULES_DIR).with_suffix("").as_posix()


def _rules_by_uuid() -> Dict[str, Dict[str, Any]]:
    return {str(rule["id"]).lower(): rule for rule in _all_rules() if "id" in rule}


def _base_rules_for(rule: Dict[str, Any]) -> List[Dict[str, Any]]:
    index = _rules_by_uuid()
    referenced = rule["correlation"].get("rules") or []
    if isinstance(referenced, str):
        referenced = [referenced]
    return [index[str(ref).lower()] for ref in referenced]


def _fixture_dir_for(path: Path) -> Path:
    return FIXTURES_DIR / path.relative_to(RULES_DIR).with_suffix("")


CORRELATION_PATHS = _correlation_paths()


def _sequence_cases(kind: str) -> List[Tuple[Path, Path]]:
    cases = []
    for rule_path in CORRELATION_PATHS:
        for fixture in sorted(_fixture_dir_for(rule_path).glob(f"{kind}*.json")):
            cases.append((rule_path, fixture))
    return cases


def _case_id(case: Tuple[Path, Path]) -> str:
    rule_path, fixture = case
    return f"{_rule_id(rule_path)}::{fixture.stem}"


# --------------------------------------------------------------------------

def test_at_least_one_correlation_rule_exists():
    assert CORRELATION_PATHS, (
        "no correlation rules found -- single-event rules cannot express "
        "burst or threshold behaviour"
    )


@pytest.mark.parametrize("path", CORRELATION_PATHS, ids=_rule_id)
def test_referenced_base_rules_resolve(path: Path):
    """Every referenced UUID must point at a rule that exists in this library."""
    rule = load_rule(path)
    index = _rules_by_uuid()
    referenced = rule["correlation"].get("rules") or []
    if isinstance(referenced, str):
        referenced = [referenced]

    assert referenced, f"{_rule_id(path)}: correlation references no base rules"
    for ref in referenced:
        assert str(ref).lower() in index, (
            f"{_rule_id(path)}: references base rule {ref}, which does not exist. "
            f"A dangling reference makes this correlation permanently dead."
        )


@pytest.mark.parametrize("path", CORRELATION_PATHS, ids=_rule_id)
def test_correlation_block_is_well_formed(path: Path):
    rule = load_rule(path)
    correlation = rule["correlation"]

    assert correlation.get("type") in ("event_count", "value_count"), (
        f"{_rule_id(path)}: unsupported correlation type {correlation.get('type')!r}"
    )
    assert correlation.get("group-by"), (
        f"{_rule_id(path)}: a correlation without group-by counts activity across "
        f"the whole estate and will fire on unrelated hosts"
    )
    parse_timespan(correlation.get("timespan", "5m"))
    assert isinstance(correlation.get("condition"), dict), (
        f"{_rule_id(path)}: correlation condition must be a mapping such as {{gte: 5}}"
    )


@pytest.mark.parametrize("path", CORRELATION_PATHS, ids=_rule_id)
def test_base_rules_are_not_noisy_alerts(path: Path):
    """A base rule feeding a correlation should not also page someone by itself.

    If the base rule already alerts at high severity, the correlation adds
    nothing but a duplicate ticket.
    """
    rule = load_rule(path)
    for base in _base_rules_for(rule):
        assert base.get("level") in ("informational", "low"), (
            f"{_rule_id(path)}: base rule {base['title']!r} is level "
            f"{base.get('level')!r}. Base rules for a correlation should be "
            f"informational or low, or every burst produces duplicate alerts."
        )


@pytest.mark.parametrize("case", _sequence_cases("positive_sequence"), ids=_case_id)
def test_positive_sequences_fire(case: Tuple[Path, Path]):
    rule_path, fixture = case
    rule = load_rule(rule_path)
    events = json.loads(fixture.read_text(encoding="utf-8"))
    assert evaluate_correlation(rule, _base_rules_for(rule), events), (
        f"{_rule_id(rule_path)} did NOT fire on {fixture.name} "
        f"({len(events)} events)"
    )


@pytest.mark.parametrize("case", _sequence_cases("negative_sequence"), ids=_case_id)
def test_negative_sequences_do_not_fire(case: Tuple[Path, Path]):
    rule_path, fixture = case
    rule = load_rule(rule_path)
    events = json.loads(fixture.read_text(encoding="utf-8"))
    assert not evaluate_correlation(rule, _base_rules_for(rule), events), (
        f"{_rule_id(rule_path)} FALSE POSITIVE on {fixture.name} "
        f"({len(events)} events)"
    )


@pytest.mark.parametrize("path", CORRELATION_PATHS, ids=_rule_id)
def test_group_by_prevents_cross_account_accumulation(path: Path):
    """Events from different group-by keys must not be counted together.

    Without this, a busy multi-user server trips every burst correlation as soon
    as enough unrelated people are logged in.
    """
    rule = load_rule(path)
    correlation = rule["correlation"]
    if correlation["type"] != "event_count":
        pytest.skip("only meaningful for event_count correlations")

    base_rules = _base_rules_for(rule)
    fixtures = sorted(_fixture_dir_for(path).glob("positive_sequence*.json"))
    if not fixtures:
        pytest.skip("no positive sequence to derive a split from")

    events = json.loads(fixtures[0].read_text(encoding="utf-8"))
    group_field = correlation["group-by"][-1]

    # Same events, same timing, but attributed to alternating principals.
    split = []
    for index, event in enumerate(events):
        clone = dict(event)
        clone[group_field] = f"{event.get(group_field, 'x')}-{index % 3}"
        split.append(clone)

    assert not evaluate_correlation(rule, base_rules, split), (
        f"{_rule_id(path)}: fired even after splitting the burst across three "
        f"values of {group_field!r}; the group-by is not being honoured"
    )
