"""Schema and behaviour tests for every rule in the library.

Two things are checked for each rule:

1. **Shape** -- it parses, it carries the metadata a SOC needs to triage an alert
   (a stable UUID, an ATT&CK mapping, a severity, documented false positives),
   and its condition references only search identifiers that actually exist.
2. **Behaviour** -- it fires on each of its true-positive fixtures and stays
   silent on each of its true-negative fixtures.

The second point is what separates this from a linting-only repository. A rule
can be flawless YAML and still match nothing.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from conftest import FIXTURES_DIR, RULES_DIR
from tools.sigma_eval import SigmaError, _ConditionParser, load_rule, matches

# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------

VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}

VALID_TACTICS = {
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
}

TECHNIQUE_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")

REQUIRED_KEYS = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "logsource",
    "level",
    "tags",
    "falsepositives",
)


def _rule_paths() -> List[Path]:
    return sorted(RULES_DIR.rglob("*.yml"))


def _detection_rule_paths() -> List[Path]:
    paths = []
    for path in _rule_paths():
        rule = load_rule(path)
        if "detection" in rule:
            paths.append(path)
    return paths


def _rule_id(path: Path) -> str:
    """A readable pytest node id, e.g. ``execution/powershell_encoded_command``."""
    return path.relative_to(RULES_DIR).with_suffix("").as_posix()


def fixture_dir_for(path: Path) -> Path:
    return FIXTURES_DIR / path.relative_to(RULES_DIR).with_suffix("")


def _load_events(path: Path) -> List[Dict[str, Any]]:
    """Read a fixture file as a list of events (a bare object counts as one)."""
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data if isinstance(data, list) else [data]


DETECTION_PATHS = _detection_rule_paths()
ALL_PATHS = _rule_paths()


def _fixture_cases(kind: str) -> List[Tuple[Path, Path]]:
    """Build (rule_path, fixture_path) pairs for every ``<kind>*.json`` fixture."""
    cases = []
    for rule_path in DETECTION_PATHS:
        for fixture in sorted(fixture_dir_for(rule_path).glob(f"{kind}*.json")):
            cases.append((rule_path, fixture))
    return cases


def _case_id(case: Tuple[Path, Path]) -> str:
    rule_path, fixture = case
    return f"{_rule_id(rule_path)}::{fixture.stem}"


# --------------------------------------------------------------------------
# Sanity
# --------------------------------------------------------------------------

def test_rule_library_is_not_empty():
    assert ALL_PATHS, "no rules found under rules/"


def test_rule_ids_are_unique():
    seen: Dict[str, str] = {}
    for path in ALL_PATHS:
        rule = load_rule(path)
        rule_id = str(rule.get("id", "")).lower()
        if rule_id in seen:
            pytest.fail(
                f"duplicate rule id {rule_id} in {_rule_id(path)} "
                f"and {seen[rule_id]} -- ids must be stable and unique so a SIEM "
                f"can track an alert back to one rule"
            )
        seen[rule_id] = _rule_id(path)


def test_rule_titles_are_unique():
    seen: Dict[str, str] = {}
    for path in ALL_PATHS:
        title = str(load_rule(path).get("title", "")).strip().lower()
        assert title not in seen, (
            f"duplicate title {title!r} in {_rule_id(path)} and {seen[title]}"
        )
        seen[title] = _rule_id(path)


# --------------------------------------------------------------------------
# Schema
# --------------------------------------------------------------------------

@pytest.mark.parametrize("path", ALL_PATHS, ids=_rule_id)
def test_rule_has_required_keys(path: Path):
    rule = load_rule(path)
    required = list(REQUIRED_KEYS)
    if "correlation" in rule:
        # A correlation rule inherits its log source from the base rules it
        # references, so it carries no logsource of its own.
        required.remove("logsource")
    missing = [key for key in required if key not in rule]
    assert not missing, f"{_rule_id(path)} is missing required keys: {missing}"


@pytest.mark.parametrize("path", ALL_PATHS, ids=_rule_id)
def test_rule_is_either_detection_or_correlation(path: Path):
    rule = load_rule(path)
    has_detection = "detection" in rule
    has_correlation = "correlation" in rule
    assert has_detection != has_correlation, (
        f"{_rule_id(path)}: a rule must have exactly one of 'detection' or "
        f"'correlation' (found detection={has_detection}, correlation={has_correlation})"
    )


@pytest.mark.parametrize("path", ALL_PATHS, ids=_rule_id)
def test_rule_id_is_a_uuid(path: Path):
    rule = load_rule(path)
    try:
        uuid.UUID(str(rule["id"]))
    except (ValueError, AttributeError, KeyError):
        pytest.fail(f"{_rule_id(path)}: id {rule.get('id')!r} is not a valid UUID")


@pytest.mark.parametrize("path", ALL_PATHS, ids=_rule_id)
def test_rule_level_and_status_are_valid(path: Path):
    rule = load_rule(path)
    assert rule["level"] in VALID_LEVELS, (
        f"{_rule_id(path)}: level {rule['level']!r} not one of {sorted(VALID_LEVELS)}"
    )
    assert rule["status"] in VALID_STATUS, (
        f"{_rule_id(path)}: status {rule['status']!r} not one of {sorted(VALID_STATUS)}"
    )


@pytest.mark.parametrize("path", ALL_PATHS, ids=_rule_id)
def test_rule_has_attack_mapping(path: Path):
    """Every rule maps to at least one tactic and one technique.

    Without both, an analyst cannot tell where in the kill chain an alert sits,
    and the coverage matrix in docs/ cannot be generated.
    """
    rule = load_rule(path)
    tags = [str(t).lower() for t in rule.get("tags", [])]

    tactics = [t for t in tags if t.startswith("attack.") and not TECHNIQUE_RE.match(t)]
    techniques = [t for t in tags if TECHNIQUE_RE.match(t)]

    assert tactics, f"{_rule_id(path)}: no ATT&CK tactic tag"
    assert techniques, f"{_rule_id(path)}: no ATT&CK technique tag (attack.tNNNN)"

    for tactic in tactics:
        name = tactic.split(".", 1)[1].replace("_", "-")
        assert name in VALID_TACTICS, (
            f"{_rule_id(path)}: {tactic!r} is not a recognised ATT&CK tactic"
        )


@pytest.mark.parametrize("path", ALL_PATHS, ids=_rule_id)
def test_rule_documents_false_positives(path: Path):
    """A rule with no documented false positives has not been tuned."""
    rule = load_rule(path)
    fps = rule.get("falsepositives")
    assert isinstance(fps, list) and fps, (
        f"{_rule_id(path)}: falsepositives must be a non-empty list"
    )
    assert not any(str(fp).strip().lower() in ("", "none", "unknown") for fp in fps), (
        f"{_rule_id(path)}: 'None'/'Unknown' is not a useful false-positive note"
    )


@pytest.mark.parametrize("path", ALL_PATHS, ids=_rule_id)
def test_rule_description_is_substantive(path: Path):
    rule = load_rule(path)
    description = str(rule.get("description", "")).strip()
    assert len(description) >= 40, (
        f"{_rule_id(path)}: description is too short to help a Tier 1 analyst "
        f"({len(description)} chars)"
    )


@pytest.mark.parametrize("path", DETECTION_PATHS, ids=_rule_id)
def test_condition_parses_and_resolves(path: Path):
    """The condition must reference only search identifiers that exist."""
    rule = load_rule(path)
    detection = rule["detection"]
    condition = detection.get("condition")
    if isinstance(condition, list):
        condition = " or ".join(f"({c})" for c in condition)
    identifiers = [key for key in detection if key != "condition"]

    try:
        _ConditionParser(str(condition), identifiers).parse()
    except SigmaError as exc:
        pytest.fail(f"{_rule_id(path)}: {exc}")


@pytest.mark.parametrize("path", DETECTION_PATHS, ids=_rule_id)
def test_every_search_identifier_is_used(path: Path):
    """An orphaned selection block is dead logic and usually a mistake."""
    rule = load_rule(path)
    detection = rule["detection"]
    condition = detection.get("condition")
    if isinstance(condition, list):
        condition = " or ".join(str(c) for c in condition)
    condition = str(condition)

    for name in detection:
        if name == "condition":
            continue
        referenced = re.search(rf"\b{re.escape(name)}\b", condition) is not None
        quantified = re.search(r"\b(1|all|any)\s+of\s+", condition) is not None
        assert referenced or quantified, (
            f"{_rule_id(path)}: search identifier {name!r} is never used in the condition"
        )


# --------------------------------------------------------------------------
# Behaviour
# --------------------------------------------------------------------------

@pytest.mark.parametrize("path", DETECTION_PATHS, ids=_rule_id)
def test_rule_has_both_fixture_kinds(path: Path):
    """Every rule ships proof that it fires, and proof that it discriminates."""
    directory = fixture_dir_for(path)
    positives = list(directory.glob("positive*.json"))
    negatives = list(directory.glob("negative*.json"))

    assert positives, (
        f"{_rule_id(path)}: no positive fixture. Expected at least one file at "
        f"{directory.relative_to(FIXTURES_DIR.parent)}/positive*.json"
    )
    assert negatives, (
        f"{_rule_id(path)}: no negative fixture. A rule without a true negative "
        f"has never been shown to discriminate."
    )


@pytest.mark.parametrize("case", _fixture_cases("positive"), ids=_case_id)
def test_positive_fixtures_match(case: Tuple[Path, Path]):
    rule_path, fixture = case
    rule = load_rule(rule_path)
    for index, event in enumerate(_load_events(fixture)):
        assert matches(rule, event), (
            f"{_rule_id(rule_path)} did NOT fire on {fixture.name} (event #{index}).\n"
            f"Event: {json.dumps(event, indent=2)[:1200]}"
        )


@pytest.mark.parametrize("case", _fixture_cases("negative"), ids=_case_id)
def test_negative_fixtures_do_not_match(case: Tuple[Path, Path]):
    rule_path, fixture = case
    rule = load_rule(rule_path)
    for index, event in enumerate(_load_events(fixture)):
        assert not matches(rule, event), (
            f"{_rule_id(rule_path)} FALSE POSITIVE on {fixture.name} (event #{index}).\n"
            f"Event: {json.dumps(event, indent=2)[:1200]}"
        )
