"""A dependency-light evaluator for the Sigma subset used by this rule library.

Why this exists
---------------
Most detection-rule repositories can only lint their rules: they check that the
YAML parses and that the required keys are present. That catches typos, not
logic errors. A rule can be perfectly well-formed and still match nothing.

This module executes a rule against a concrete event, so `tests/` can assert
that every rule fires on its true-positive fixture and stays silent on its
true-negative fixture. A rule whose logic drifts fails CI.

Supported subset
----------------
* Field modifiers: contains, startswith, endswith, re, all, cidr, lt/lte/gt/gte,
  windash, base64, base64offset, utf16/utf16le/utf16be/wide
* Value lists (OR), `|all` (AND), wildcards (``*`` / ``?``), null values.
  Matching is case-insensitive, per the Sigma specification.
* Conditions: and / or / not, parentheses, ``1 of <pattern>``, ``all of <pattern>``,
  ``1 of them``, ``all of them``
* Sigma v2 correlation rules of type ``event_count`` and ``value_count``

Deliberately unsupported: the legacy ``| count() > N`` aggregation pipe. Use a
v2 correlation rule instead -- see rules/correlation/.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

import yaml

__all__ = [
    "SigmaError",
    "load_rule",
    "load_rules",
    "matches",
    "evaluate_correlation",
    "parse_timespan",
]


class SigmaError(ValueError):
    """Raised when a rule cannot be parsed or evaluated."""


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

def load_rule(path: Path | str) -> Dict[str, Any]:
    """Load a single Sigma rule from a YAML file."""
    path = Path(path)
    with path.open("r", encoding="utf-8") as fh:
        try:
            docs = [d for d in yaml.safe_load_all(fh) if d is not None]
        except yaml.YAMLError as exc:  # pragma: no cover - surfaced by tests
            raise SigmaError(f"{path}: invalid YAML: {exc}") from exc

    if not docs:
        raise SigmaError(f"{path}: file is empty")
    if len(docs) > 1:
        raise SigmaError(
            f"{path}: multi-document rules are not supported; split them into separate files"
        )

    rule = docs[0]
    if not isinstance(rule, dict):
        raise SigmaError(f"{path}: top level of a rule must be a mapping")
    rule["_path"] = str(path)
    return rule


def load_rules(root: Path | str) -> List[Dict[str, Any]]:
    """Load every ``.yml`` rule beneath *root*, sorted by path for stable output."""
    root = Path(root)
    return [load_rule(p) for p in sorted(root.rglob("*.yml"))]


# --------------------------------------------------------------------------
# Field access
# --------------------------------------------------------------------------

def _get_field(event: Dict[str, Any], field: str) -> Any:
    """Look up *field* in *event*.

    Handles the three shapes real Windows telemetry arrives in: flat keys, keys
    nested under ``EventData`` (the raw Windows Event Log JSON rendering), and
    dotted paths.
    """
    if field in event:
        return event[field]

    nested = event.get("EventData")
    if isinstance(nested, dict) and field in nested:
        return nested[field]

    if "." in field:
        cursor: Any = event
        for part in field.split("."):
            if isinstance(cursor, dict) and part in cursor:
                cursor = cursor[part]
            else:
                return None
        return cursor

    # Field names are matched case-insensitively as a last resort, because
    # different forwarders capitalise Sysmon fields differently.
    lowered = field.lower()
    for key, value in event.items():
        if key.lower() == lowered:
            return value
    if isinstance(nested, dict):
        for key, value in nested.items():
            if key.lower() == lowered:
                return value
    return None


# --------------------------------------------------------------------------
# Value expansion (encoding modifiers)
# --------------------------------------------------------------------------

# Offsets used to trim the partial base64 characters at each shift position.
# These mirror pySigma's implementation of the `base64offset` modifier.
_B64_START = (0, 2, 3)
_B64_END = (None, -3, -2)


def _text_bytes(value: str, mods: Sequence[str]) -> bytes:
    if "utf16le" in mods or "wide" in mods:
        return value.encode("utf-16-le")
    if "utf16be" in mods:
        return value.encode("utf-16-be")
    if "utf16" in mods:
        return value.encode("utf-16")
    return value.encode("utf-8")


def _base64offset_variants(value: str, mods: Sequence[str]) -> List[str]:
    """Return the three base64 encodings of *value* at byte offsets 0, 1 and 2.

    An attacker's base64 blob rarely starts on a 3-byte boundary, so a literal
    ``base64(value)`` substring search misses two thirds of real cases. This
    produces the shifted encodings so a `contains` search finds the value
    wherever it lands in the blob.
    """
    raw = _text_bytes(value, mods)
    variants = []
    for i in range(3):
        encoded = base64.b64encode(b" " * i + raw).decode("ascii")
        end = _B64_END[(len(raw) + i) % 3]
        variants.append(encoded[_B64_START[i]: end])
    return variants


def _expand_expected(expected: Any, mods: Sequence[str]) -> List[str]:
    """Apply encoding modifiers, returning the candidate strings to compare against."""
    if expected is None:
        return []
    text = str(expected)

    if "base64offset" in mods:
        return _base64offset_variants(text, mods)
    if "base64" in mods:
        return [base64.b64encode(_text_bytes(text, mods)).decode("ascii")]
    return [text]


# --------------------------------------------------------------------------
# Wildcard matching
# --------------------------------------------------------------------------

# Windows accepts several characters as a command-line switch prefix; the
# `windash` modifier makes a rule resilient to `-enc` vs `/enc` vs en-dash
# homoglyph tricks.
_WINDASH_CLASS = "[-/–—―]"

_SOURCE_CACHE: Dict[tuple, str] = {}
_COMPILED_CACHE: Dict[str, re.Pattern] = {}


def _regex_source(pattern: str, windash: bool = False) -> str:
    """Translate one Sigma value into regex source.

    ``*`` matches any run of characters, ``?`` matches one, and ``\\*`` / ``\\?``
    / ``\\\\`` are literals.

    This deliberately returns *source* rather than a compiled pattern. The
    ``contains`` / ``startswith`` / ``endswith`` modifiers must wrap the result
    with ``.*`` at the regex level, not by concatenating a ``*`` onto the raw
    value: a value that legitimately ends in a backslash -- ``\\CurrentVersion\\Run\\``,
    which is most of the registry rules in this library -- would otherwise have
    its trailing backslash pair up with the appended asterisk and be read as an
    escaped literal ``*``, silently turning the rule into one that never fires.
    """
    cache_key = (pattern, windash)
    cached = _SOURCE_CACHE.get(cache_key)
    if cached is not None:
        return cached

    out: List[str] = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if char == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if char == "*":
            out.append(".*")
        elif char == "?":
            out.append(".")
        elif char == "-" and windash:
            out.append(_WINDASH_CLASS)
        else:
            out.append(re.escape(char))
        i += 1

    source = "".join(out)
    _SOURCE_CACHE[cache_key] = source
    return source


def _compile(source: str) -> re.Pattern:
    """Compile (and memoise) regex source with Sigma's default flags."""
    cached = _COMPILED_CACHE.get(source)
    if cached is None:
        cached = re.compile(source, re.IGNORECASE | re.DOTALL)
        _COMPILED_CACHE[source] = cached
    return cached


def _compare(actual: Any, expected: Any, mods: Sequence[str]) -> bool:
    """Compare one actual value against one expected value under *mods*."""
    if expected is None:
        return actual is None or actual == ""
    if actual is None:
        return False

    # A multi-valued field (for example a list of loaded modules) matches if any
    # of its members matches.
    if isinstance(actual, (list, tuple)):
        return any(_compare(item, expected, mods) for item in actual)

    actual_text = str(actual)

    if "re" in mods:
        try:
            return re.search(str(expected), actual_text, re.IGNORECASE) is not None
        except re.error as exc:
            raise SigmaError(f"invalid regex {expected!r}: {exc}") from exc

    if "cidr" in mods:
        try:
            return ipaddress.ip_address(actual_text) in ipaddress.ip_network(
                str(expected), strict=False
            )
        except ValueError:
            return False

    for op in ("lt", "lte", "gt", "gte"):
        if op in mods:
            try:
                left, right = float(actual_text), float(expected)
            except (TypeError, ValueError):
                return False
            return {
                "lt": left < right,
                "lte": left <= right,
                "gt": left > right,
                "gte": left >= right,
            }[op]

    windash = "windash" in mods

    for candidate in _expand_expected(expected, mods):
        core = _regex_source(candidate, windash)
        if "contains" in mods:
            source = f".*{core}.*"
        elif "startswith" in mods:
            source = f"{core}.*"
        elif "endswith" in mods:
            source = f".*{core}"
        else:
            source = core
        if _compile(source).fullmatch(actual_text):
            return True
    return False


# --------------------------------------------------------------------------
# Search identifiers
# --------------------------------------------------------------------------

def _match_field(event: Dict[str, Any], spec: str, expected: Any) -> bool:
    """Evaluate one ``field|modifier: value`` entry of a selection."""
    parts = spec.split("|")
    field, mods = parts[0], [m.lower() for m in parts[1:]]

    actual = _get_field(event, field)

    if isinstance(expected, list):
        if not expected:
            return False
        if "all" in mods:
            return all(_compare(actual, item, mods) for item in expected)
        return any(_compare(actual, item, mods) for item in expected)

    return _compare(actual, expected, mods)


def _match_keywords(event: Dict[str, Any], keywords: Iterable[Any]) -> bool:
    """A bare list of strings is a keyword search across every value in the event."""
    haystack = " ".join(
        str(v) for v in _iter_values(event) if v is not None
    )
    return any(
        _compile(f".*{_regex_source(str(keyword))}.*").fullmatch(haystack)
        for keyword in keywords
    )


def _iter_values(obj: Any) -> Iterable[Any]:
    if isinstance(obj, dict):
        for value in obj.values():
            yield from _iter_values(value)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            yield from _iter_values(value)
    else:
        yield obj


def _match_selection(event: Dict[str, Any], selection: Any) -> bool:
    """Evaluate a single named search identifier against an event."""
    if isinstance(selection, dict):
        # All keys within one map are ANDed.
        return all(
            _match_field(event, spec, expected) for spec, expected in selection.items()
        )

    if isinstance(selection, list):
        # A list of maps is ORed; a list of scalars is a keyword search.
        if all(isinstance(item, dict) for item in selection):
            return any(_match_selection(event, item) for item in selection)
        return _match_keywords(event, selection)

    return _match_keywords(event, [selection])


# --------------------------------------------------------------------------
# Condition parsing
# --------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_*?.\-]+")


class _ConditionParser:
    """Recursive-descent parser for Sigma condition expressions."""

    def __init__(self, condition: str, identifiers: Sequence[str]) -> None:
        if "|" in condition:
            raise SigmaError(
                f"aggregation pipes are not supported ({condition!r}); "
                "express this as a v2 correlation rule instead"
            )
        self.tokens = _TOKEN_RE.findall(condition)
        self.pos = 0
        self.identifiers = list(identifiers)
        self.condition = condition

    # -- token helpers ----------------------------------------------------
    def _peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> Optional[str]:
        token = self._peek()
        if token is not None:
            self.pos += 1
        return token

    def _accept(self, word: str) -> bool:
        token = self._peek()
        if token is not None and token.lower() == word:
            self.pos += 1
            return True
        return False

    # -- grammar ----------------------------------------------------------
    def parse(self) -> Any:
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise SigmaError(
                f"unexpected token {self._peek()!r} in condition {self.condition!r}"
            )
        return node

    def _parse_or(self) -> Any:
        node = self._parse_and()
        while self._accept("or"):
            node = ("or", node, self._parse_and())
        return node

    def _parse_and(self) -> Any:
        node = self._parse_not()
        while self._accept("and"):
            node = ("and", node, self._parse_not())
        return node

    def _parse_not(self) -> Any:
        if self._accept("not"):
            return ("not", self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> Any:
        token = self._next()
        if token is None:
            raise SigmaError(f"truncated condition {self.condition!r}")

        if token == "(":
            node = self._parse_or()
            if not self._accept(")"):
                raise SigmaError(f"unbalanced parentheses in {self.condition!r}")
            return node

        lowered = token.lower()
        if lowered in ("1", "any", "all") and self._peek() and self._peek().lower() == "of":
            self._next()  # consume "of"
            target = self._next()
            if target is None:
                raise SigmaError(f"truncated quantifier in {self.condition!r}")
            names = self._resolve(target)
            if not names:
                raise SigmaError(
                    f"quantifier {token} of {target} matches no search identifier"
                )
            return ("all" if lowered == "all" else "any", names)

        if token not in self.identifiers:
            raise SigmaError(
                f"condition references unknown search identifier {token!r}"
            )
        return ("id", token)

    def _resolve(self, pattern: str) -> List[str]:
        if pattern.lower() == "them":
            return list(self.identifiers)
        regex = _compile(_regex_source(pattern))
        return [name for name in self.identifiers if regex.fullmatch(name)]


def _evaluate_node(node: Any, resolved: Dict[str, bool]) -> bool:
    kind = node[0]
    if kind == "id":
        return resolved[node[1]]
    if kind == "and":
        return _evaluate_node(node[1], resolved) and _evaluate_node(node[2], resolved)
    if kind == "or":
        return _evaluate_node(node[1], resolved) or _evaluate_node(node[2], resolved)
    if kind == "not":
        return not _evaluate_node(node[1], resolved)
    if kind == "any":
        return any(resolved[name] for name in node[1])
    if kind == "all":
        return all(resolved[name] for name in node[1])
    raise SigmaError(f"unknown condition node {kind!r}")  # pragma: no cover


# --------------------------------------------------------------------------
# Public evaluation API
# --------------------------------------------------------------------------

def matches(rule: Dict[str, Any], event: Dict[str, Any]) -> bool:
    """Return True if *event* satisfies *rule*'s detection logic."""
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise SigmaError(f"{rule.get('title', '<untitled>')}: missing detection block")

    condition = detection.get("condition")
    if condition is None:
        raise SigmaError(f"{rule.get('title', '<untitled>')}: missing condition")
    if isinstance(condition, list):
        # A list of conditions is an implicit OR.
        condition = " or ".join(f"({c})" for c in condition)

    identifiers = [key for key in detection if key != "condition"]
    resolved = {
        name: _match_selection(event, detection[name]) for name in identifiers
    }

    ast = _ConditionParser(str(condition), identifiers).parse()
    return _evaluate_node(ast, resolved)


# --------------------------------------------------------------------------
# Correlation rules (Sigma v2)
# --------------------------------------------------------------------------

_TIMESPAN_RE = re.compile(r"^(\d+)([smhdw])$")
_TIMESPAN_UNITS = {
    "s": "seconds",
    "m": "minutes",
    "h": "hours",
    "d": "days",
    "w": "weeks",
}


def parse_timespan(value: str) -> timedelta:
    """Parse a Sigma timespan such as ``5m`` or ``1h`` into a timedelta."""
    match = _TIMESPAN_RE.match(str(value).strip())
    if not match:
        raise SigmaError(f"invalid timespan {value!r}; expected forms like '30s', '5m', '1h'")
    amount, unit = int(match.group(1)), match.group(2)
    return timedelta(**{_TIMESPAN_UNITS[unit]: amount})


def evaluate_correlation(
    correlation_rule: Dict[str, Any],
    base_rules: Sequence[Dict[str, Any]],
    events: Sequence[Dict[str, Any]],
    timestamp_field: str = "UtcTime",
) -> bool:
    """Evaluate a Sigma v2 correlation rule over an ordered sequence of events.

    Supports ``event_count`` (N matches of the base rules within a window) and
    ``value_count`` (N distinct values of a field within a window), grouped by
    the correlation's ``group-by`` fields.
    """
    correlation = correlation_rule.get("correlation")
    if not isinstance(correlation, dict):
        raise SigmaError("correlation rule is missing its 'correlation' block")

    corr_type = correlation.get("type")
    if corr_type not in ("event_count", "value_count"):
        raise SigmaError(f"unsupported correlation type {corr_type!r}")

    window = parse_timespan(correlation.get("timespan", "5m"))
    condition = correlation.get("condition") or {}
    group_by = correlation.get("group-by") or []
    if isinstance(group_by, str):
        group_by = [group_by]

    threshold, comparator = _correlation_threshold(condition)

    # Keep only events that one of the base rules fires on, preserving order.
    hits = [
        event
        for event in events
        if any(matches(rule, event) for rule in base_rules)
    ]
    if not hits:
        return False

    from datetime import datetime

    def _timestamp(event: Dict[str, Any]) -> Optional[datetime]:
        raw = _get_field(event, timestamp_field)
        if raw is None:
            return None
        text = str(raw).replace("Z", "+00:00")
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(str(raw), fmt)
            except ValueError:
                continue
        try:
            return datetime.fromisoformat(text)
        except ValueError:
            return None

    buckets: Dict[tuple, List[Dict[str, Any]]] = {}
    for event in hits:
        key = tuple(str(_get_field(event, field)) for field in group_by)
        buckets.setdefault(key, []).append(event)

    value_field = correlation.get("field")

    for bucket in buckets.values():
        stamped = [(_timestamp(e), e) for e in bucket]
        if any(ts is None for ts, _ in stamped):
            raise SigmaError(
                f"correlation requires a parseable {timestamp_field} on every event"
            )
        stamped.sort(key=lambda pair: pair[0])

        # Sliding window over the sorted events.
        start = 0
        for end in range(len(stamped)):
            while stamped[end][0] - stamped[start][0] > window:
                start += 1
            span = stamped[start: end + 1]
            if corr_type == "event_count":
                observed = len(span)
            else:
                if not value_field:
                    raise SigmaError("value_count correlation requires a 'field'")
                observed = len({str(_get_field(e, value_field)) for _, e in span})
            if comparator(observed, threshold):
                return True

    return False


def _correlation_threshold(condition: Dict[str, Any]):
    """Translate a correlation condition mapping into (threshold, comparator)."""
    operators = {
        "gte": lambda observed, want: observed >= want,
        "gt": lambda observed, want: observed > want,
        "lte": lambda observed, want: observed <= want,
        "lt": lambda observed, want: observed < want,
        "eq": lambda observed, want: observed == want,
    }
    for key, comparator in operators.items():
        if key in condition:
            return int(condition[key]), comparator
    raise SigmaError(
        f"correlation condition must specify one of {sorted(operators)}; got {condition!r}"
    )
