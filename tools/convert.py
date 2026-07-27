"""Convert the Sigma rule library into Splunk SPL and Microsoft Sentinel KQL.

Rules are written once in Sigma and compiled to whichever query language the
SIEM in front of you speaks. That is the whole point of detection-as-code: the
logic lives in version control and in review, not pasted into a search bar where
nobody can diff it.

Usage
-----
    python tools/convert.py --target splunk            # print to stdout
    python tools/convert.py --target kql --out build/  # write one file per rule
    python tools/convert.py --check                    # CI: every rule must compile

Field mapping
-------------
Sysmon field names are mapped to each platform's schema (Defender XDR's
`DeviceProcessEvents` for KQL). Where a field has no equivalent on a platform,
conversion fails loudly rather than emitting a query that silently drops a
condition -- a half-translated rule is worse than none, because it looks like
coverage.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.sigma_eval import (  # noqa: E402
    SigmaError,
    _ConditionParser,
    _regex_source,
    load_rule,
)

RULES_DIR = REPO_ROOT / "rules"

# Modifiers that cannot be expressed with Splunk's search-command syntax and
# force the whole query into `| where` form.
_WHERE_ONLY_MODS = {"re", "cidr", "lt", "lte", "gt", "gte"}


class ConversionError(RuntimeError):
    """Raised when a rule cannot be faithfully expressed on a target platform."""


# --------------------------------------------------------------------------
# Backends
# --------------------------------------------------------------------------

class Backend:
    name = "base"

    def header(self, rule: Dict[str, Any]) -> str:
        raise NotImplementedError

    def field(self, name: str) -> str:
        raise NotImplementedError

    def condition(self, field: str, mods: Sequence[str], value: Any) -> str:
        raise NotImplementedError

    def keyword(self, value: Any) -> str:
        raise NotImplementedError

    @staticmethod
    def _quote(value: Any) -> str:
        return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


class SplunkBackend(Backend):
    """Splunk SPL.

    Two output shapes are produced. Rules using only equality-style operators
    compile to search-command syntax, which is filtered at the index and is what
    a Splunk engineer would actually write. Rules using regex, CIDR or numeric
    comparison compile to `| where`, because those cannot be expressed as bare
    search terms.
    """

    name = "splunk"

    SOURCETYPE = "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"

    def __init__(self, where_form: bool) -> None:
        self.where_form = where_form

    def header(self, rule: Dict[str, Any]) -> str:
        return f'index=windows sourcetype="{self.SOURCETYPE}"'

    def field(self, name: str) -> str:
        return name  # Sysmon field names are used verbatim in Splunk.

    def condition(self, field: str, mods: Sequence[str], value: Any) -> str:
        f = self.field(field)

        if value is None:
            return f"isnull({f})" if self.where_form else f'NOT {f}="*"'

        if "re" in mods:
            return f"match({f}, {self._quote(value)})"
        if "cidr" in mods:
            return f"cidrmatch({self._quote(value)}, {f})"
        for op, sym in (("lt", "<"), ("lte", "<="), ("gt", ">"), ("gte", ">=")):
            if op in mods:
                return f"{f} {sym} {value}"

        text = str(value)
        if "contains" in mods:
            pattern = f"*{text}*"
        elif "startswith" in mods:
            pattern = f"{text}*"
        elif "endswith" in mods:
            pattern = f"*{text}"
        else:
            pattern = text

        if self.where_form:
            like = pattern.replace("%", "\\%").replace("*", "%").replace("?", "_")
            return f"like({f}, {self._quote(like)})"
        return f"{f}={self._quote(pattern)}"

    def keyword(self, value: Any) -> str:
        return self._quote(f"*{value}*")


class KqlBackend(Backend):
    """Microsoft Sentinel / Defender XDR KQL."""

    name = "kql"

    TABLES = {
        "process_creation": "DeviceProcessEvents",
        "registry_set": "DeviceRegistryEvents",
        "registry_add": "DeviceRegistryEvents",
        "registry_event": "DeviceRegistryEvents",
        "network_connection": "DeviceNetworkEvents",
        "dns_query": "DeviceNetworkEvents",
        "file_event": "DeviceFileEvents",
        "image_load": "DeviceImageLoadEvents",
        "process_access": "DeviceEvents",
    }

    FIELDS = {
        "Image": "FolderPath",
        "OriginalFileName": "ProcessVersionInfoOriginalFileName",
        "CommandLine": "ProcessCommandLine",
        "ParentImage": "InitiatingProcessFolderPath",
        "ParentCommandLine": "InitiatingProcessCommandLine",
        "SourceImage": "InitiatingProcessFolderPath",
        "TargetImage": "FolderPath",
        "User": "AccountName",
        "Computer": "DeviceName",
        "TargetObject": "RegistryKey",
        "Details": "RegistryValueData",
        "DestinationIp": "RemoteIP",
        "DestinationPort": "RemotePort",
        "DestinationHostname": "RemoteUrl",
        "QueryName": "RemoteUrl",
        "IntegrityLevel": "ProcessIntegrityLevel",
        "ProcessId": "ProcessId",
        "Hashes": "SHA256",
    }

    # Fields with no Defender XDR equivalent. Failing here is deliberate.
    UNMAPPABLE = {
        "GrantedAccess": (
            "Defender XDR does not expose the process-access mask. Keep this rule "
            "on the Sysmon pipeline, or rewrite it against DeviceEvents "
            "ActionType == 'OpenProcessApiCall' with the mask in AdditionalFields."
        ),
        "CallTrace": "Defender XDR does not expose Sysmon's CallTrace field.",
        "EventType": "Sysmon-specific; no direct Defender XDR equivalent.",
    }

    def header(self, rule: Dict[str, Any]) -> str:
        category = (rule.get("logsource") or {}).get("category", "")
        table = self.TABLES.get(category)
        if table is None:
            raise ConversionError(
                f"no KQL table mapping for logsource category {category!r}"
            )
        return table

    def field(self, name: str) -> str:
        if name in self.UNMAPPABLE:
            raise ConversionError(f"field {name!r}: {self.UNMAPPABLE[name]}")
        if name == "EventID":
            raise ConversionError(
                "EventID is implied by the KQL table and must not be emitted as a "
                "predicate; the table choice in the logsource already encodes it."
            )
        return self.FIELDS.get(name, name)

    def condition(self, field: str, mods: Sequence[str], value: Any) -> str:
        f = self.field(field)

        if value is None:
            return f'isempty({f})'

        if "re" in mods:
            return f"{f} matches regex {self._quote(value)}"
        if "cidr" in mods:
            return f"ipv4_is_in_range({f}, {self._quote(value)})"
        for op, sym in (("lt", "<"), ("lte", "<="), ("gt", ">"), ("gte", ">=")):
            if op in mods:
                return f"{f} {sym} {value}"

        text = str(value)
        has_wildcard = self._has_wildcard(text)

        if "contains" in mods:
            operator, operand = "contains", text
        elif "startswith" in mods:
            operator, operand = "startswith", text
        elif "endswith" in mods:
            operator, operand = "endswith", text
        else:
            operator, operand = "=~", text

        if has_wildcard:
            # KQL has no glob operator, so a value carrying wildcards is
            # translated to an anchored regex instead of being silently dropped.
            core = _regex_source(text)
            source = {
                "contains": f".*{core}.*",
                "startswith": f"{core}.*",
                "endswith": f".*{core}",
                "=~": core,
            }[operator]
            return f"{f} matches regex {self._quote('(?i)^' + source + '$')}"

        if operator == "=~":
            return f"{f} =~ {self._quote(operand)}"
        return f"{f} {operator} {self._quote(operand)}"

    def keyword(self, value: Any) -> str:
        return f"* contains {self._quote(value)}"

    @staticmethod
    def _has_wildcard(text: str) -> bool:
        i = 0
        while i < len(text):
            if text[i] == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
                i += 2
                continue
            if text[i] in "*?":
                return True
            i += 1
        return False


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

def _render_field(backend: Backend, spec: str, expected: Any) -> str:
    parts = spec.split("|")
    field, mods = parts[0], [m.lower() for m in parts[1:]]

    if isinstance(expected, list):
        if not expected:
            raise ConversionError(f"{spec}: empty value list")
        joiner = " and " if "all" in mods else " or "
        rendered = [backend.condition(field, mods, item) for item in expected]
        if len(rendered) == 1:
            return rendered[0]
        return "(" + joiner.join(rendered) + ")"

    return backend.condition(field, mods, expected)


def _render_selection(backend: Backend, selection: Any) -> str:
    if isinstance(selection, dict):
        if not selection:
            # Every predicate in this block was implied by the target's table
            # choice (see _drop_event_id), so the block is vacuously true.
            return "true"
        parts = [_render_field(backend, spec, val) for spec, val in selection.items()]
        if len(parts) == 1:
            return parts[0]
        return "(" + " and ".join(parts) + ")"

    if isinstance(selection, list):
        if all(isinstance(item, dict) for item in selection):
            parts = [_render_selection(backend, item) for item in selection]
            if len(parts) == 1:
                return parts[0]
            return "(" + " or ".join(parts) + ")"
        parts = [backend.keyword(item) for item in selection]
        return "(" + " or ".join(parts) + ")"

    return backend.keyword(selection)


def _render_node(backend: Backend, node: Any, detection: Dict[str, Any]) -> str:
    kind = node[0]
    if kind == "id":
        return _render_selection(backend, detection[node[1]])
    if kind == "and":
        return (
            f"({_render_node(backend, node[1], detection)} and "
            f"{_render_node(backend, node[2], detection)})"
        )
    if kind == "or":
        return (
            f"({_render_node(backend, node[1], detection)} or "
            f"{_render_node(backend, node[2], detection)})"
        )
    if kind == "not":
        return f"not ({_render_node(backend, node[1], detection)})"
    if kind in ("any", "all"):
        joiner = " or " if kind == "any" else " and "
        parts = [_render_selection(backend, detection[name]) for name in node[1]]
        return "(" + joiner.join(parts) + ")"
    raise ConversionError(f"unknown condition node {kind!r}")


def _uses_where_only_modifier(detection: Dict[str, Any]) -> bool:
    for name, selection in detection.items():
        if name == "condition":
            continue
        for spec in _iter_specs(selection):
            mods = {m.lower() for m in spec.split("|")[1:]}
            if mods & _WHERE_ONLY_MODS:
                return True
    return False


def _iter_specs(selection: Any):
    if isinstance(selection, dict):
        yield from selection.keys()
    elif isinstance(selection, list):
        for item in selection:
            if isinstance(item, dict):
                yield from item.keys()


def convert(rule: Dict[str, Any], target: str) -> str:
    """Compile one Sigma rule into a query for *target*."""
    if "correlation" in rule:
        return _convert_correlation(rule, target)

    detection = rule.get("detection")
    if not detection:
        raise ConversionError("rule has no detection block")

    condition = detection.get("condition")
    if isinstance(condition, list):
        condition = " or ".join(f"({c})" for c in condition)
    identifiers = [k for k in detection if k != "condition"]

    try:
        ast = _ConditionParser(str(condition), identifiers).parse()
    except SigmaError as exc:
        raise ConversionError(str(exc)) from exc

    if target == "splunk":
        where_form = _uses_where_only_modifier(detection)
        backend = SplunkBackend(where_form=where_form)
        expression = _render_node(backend, ast, detection)
        head = backend.header(rule)
        if where_form:
            return f"{head}\n| where {expression}"
        return f"{head} {expression}"

    if target == "kql":
        backend = KqlBackend()
        table = backend.header(rule)
        # EventID is encoded by the table choice, so drop it before rendering.
        pruned = _drop_event_id(detection)
        try:
            ast = _ConditionParser(str(condition), [k for k in pruned if k != "condition"]).parse()
        except SigmaError as exc:
            raise ConversionError(str(exc)) from exc
        expression = _render_node(backend, ast, pruned)
        projection = ", ".join(
            dict.fromkeys(
                ["TimeGenerated", "DeviceName"]
                + [backend.FIELDS.get(f, f) for f in rule.get("fields", []) if f not in backend.UNMAPPABLE]
            )
        )
        return f"{table}\n| where {expression}\n| project {projection}"

    raise ConversionError(f"unknown target {target!r}")


def _drop_event_id(detection: Dict[str, Any]) -> Dict[str, Any]:
    """Remove EventID predicates, which the KQL table already implies."""
    pruned: Dict[str, Any] = {}
    for name, selection in detection.items():
        if name == "condition":
            pruned[name] = selection
            continue
        if isinstance(selection, dict):
            pruned[name] = {
                k: v for k, v in selection.items() if k.split("|")[0] != "EventID"
            }
        else:
            pruned[name] = selection
    return pruned


def _convert_correlation(rule: Dict[str, Any], target: str) -> str:
    """Render a correlation rule as a windowed aggregation."""
    correlation = rule["correlation"]
    group_by = correlation.get("group-by") or []
    timespan = correlation.get("timespan", "5m")
    condition = correlation.get("condition") or {}
    threshold = next(iter(condition.values()))
    operator = {"gte": ">=", "gt": ">", "lte": "<=", "lt": "<", "eq": "=="}[
        next(iter(condition))
    ]

    if target == "splunk":
        by = ", ".join(group_by)
        return (
            f"<base search for rules {', '.join(correlation.get('rules', []))}>\n"
            f"| bin _time span={timespan}\n"
            f"| stats count as hits by _time, {by}\n"
            f"| where hits {operator} {threshold}"
        )

    if target == "kql":
        backend = KqlBackend()
        by = ", ".join(backend.FIELDS.get(f, f) for f in group_by)
        window = timespan.replace("m", "m").replace("h", "h")
        return (
            f"// base rules: {', '.join(correlation.get('rules', []))}\n"
            f"<base query>\n"
            f"| summarize hits = count() by bin(TimeGenerated, {window}), {by}\n"
            f"| where hits {operator} {threshold}"
        )

    raise ConversionError(f"unknown target {target!r}")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _iter_rules() -> List[Dict[str, Any]]:
    return [load_rule(p) for p in sorted(RULES_DIR.rglob("*.yml"))]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", choices=("splunk", "kql"), help="query language")
    parser.add_argument("--out", type=Path, help="write one file per rule into this directory")
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify every rule compiles for every target, then exit",
    )
    args = parser.parse_args(argv)

    rules = _iter_rules()
    if not rules:
        print("no rules found", file=sys.stderr)
        return 1

    if args.check:
        failures: List[tuple] = []
        expected_failures = 0
        for rule in rules:
            unsupported = {
                str(t).lower() for t in (rule.get("x-unsupported-backends") or [])
            }
            for target in ("splunk", "kql"):
                try:
                    convert(rule, target)
                except ConversionError as exc:
                    if target in unsupported:
                        expected_failures += 1
                    else:
                        failures.append((rule.get("title", "?"), target, str(exc)))
                else:
                    if target in unsupported:
                        # Keep the opt-out list honest: a rule that now compiles
                        # must not keep claiming it cannot.
                        failures.append((
                            rule.get("title", "?"),
                            target,
                            "listed in x-unsupported-backends but compiles fine; "
                            "remove the opt-out",
                        ))

        for title, target, message in failures:
            print(f"FAIL  [{target}] {title}\n      {message}", file=sys.stderr)

        total = len(rules) * 2
        compiled = total - len(failures) - expected_failures
        print(
            f"{compiled}/{total} rule-target pairs compiled "
            f"({expected_failures} documented opt-outs)"
        )
        return 1 if failures else 0

    if not args.target:
        parser.error("--target is required unless --check is given")

    written = 0
    for rule in rules:
        unsupported = {str(t).lower() for t in (rule.get("x-unsupported-backends") or [])}
        if args.target in unsupported:
            print(
                f"skip  {rule.get('title', 'untitled')!r}: opted out of "
                f"{args.target} (see x-unsupported-backends in the rule)",
                file=sys.stderr,
            )
            continue

        query = convert(rule, args.target)
        written += 1
        title = rule.get("title", "untitled")
        if args.out:
            suffix = "spl" if args.target == "splunk" else "kql"
            destination = args.out / args.target / (Path(rule["_path"]).stem + f".{suffix}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(
                f"// {title}\n// {rule.get('id')}\n{query}\n", encoding="utf-8"
            )
        else:
            print(f"### {title}\n{query}\n")

    if args.out:
        print(f"wrote {written} queries to {args.out / args.target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
