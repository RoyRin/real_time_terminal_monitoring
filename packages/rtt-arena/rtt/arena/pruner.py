"""RulePruner: cluster, generalise, and coverage-prune sigma rules."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

try:
    import sre_parse as _sre_parse
    import sre_constants as _sre_constants
except ImportError:  # Python 3.12+
    import re._parser as _sre_parse  # type: ignore[no-redef]
    import re._constants as _sre_constants  # type: ignore[no-redef]

import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning, module="sre_")

# ---------------------------------------------------------------------------
# Opcode aliases (survive both old and new internal module names)
# ---------------------------------------------------------------------------
_AT = _sre_constants.AT
_ANY = _sre_constants.ANY
_IN = _sre_constants.IN
_LITERAL = _sre_constants.LITERAL
_SUBPATTERN = _sre_constants.SUBPATTERN
_MAX_REPEAT = _sre_constants.MAX_REPEAT
_MIN_REPEAT = _sre_constants.MIN_REPEAT
_CATEGORY = _sre_constants.CATEGORY
_CATEGORY_SPACE = _sre_constants.CATEGORY_SPACE

# AT values that represent anchors / word-boundaries (all skip)
_SKIP_AT = {
    _sre_constants.AT_BEGINNING,
    _sre_constants.AT_BEGINNING_LINE,
    _sre_constants.AT_BEGINNING_STRING,
    _sre_constants.AT_END,
    _sre_constants.AT_END_LINE,
    _sre_constants.AT_END_STRING,
    _sre_constants.AT_BOUNDARY,
    _sre_constants.AT_NON_BOUNDARY,
}
# Also include locale / unicode variants when they exist
for _name in (
    "AT_UNI_BOUNDARY",
    "AT_UNI_NON_BOUNDARY",
    "AT_LOC_BOUNDARY",
    "AT_LOC_NON_BOUNDARY",
):
    _val = getattr(_sre_constants, _name, None)
    if _val is not None:
        _SKIP_AT.add(_val)


class InvalidRulePatternError(ValueError):
    """Raised when a regex rule pattern is invalid (not bare re.error)."""


def _is_whitespace_pattern(nodes: list[Any]) -> bool:
    """Return True if *nodes* (a parsed sub-pattern list) is purely whitespace."""
    for op, val in nodes:
        if op == _ANY:
            return False  # wildcard, not whitespace
        if op == _LITERAL:
            if chr(val) not in " \t\n\r":
                return False
        elif op == _IN:
            # e.g. [(CATEGORY, CATEGORY_SPACE)]
            if not all(
                inner_op == _CATEGORY and inner_val == _CATEGORY_SPACE
                for inner_op, inner_val in val
            ):
                return False
        elif op == _CATEGORY:
            if val != _CATEGORY_SPACE:
                return False
        else:
            return False
    return True


def _is_wildcard_pattern(nodes: list[Any]) -> bool:
    """Return True if *nodes* is a pure wildcard (ANY)."""
    return len(nodes) == 1 and nodes[0][0] == _ANY


def _extract_literals(nodes: list[Any]) -> list[int]:
    """Recursively extract non-whitespace literal character codes from *nodes*."""
    result: list[int] = []
    for op, val in nodes:
        if op == _AT:
            # anchor / boundary — skip
            continue
        if op == _ANY:
            # wildcard — skip
            continue
        if op == _IN:
            # character class treated as wildcard — skip
            continue
        if op == _LITERAL:
            ch = chr(val)
            if ch in " \t\n\r":
                continue  # whitespace literal — skip
            result.append(val)
        elif op == _SUBPATTERN:
            # val is (group_id, add_flags, del_flags, pattern)
            inner = val[-1]
            result.extend(_extract_literals(list(inner)))
        elif op in (_MAX_REPEAT, _MIN_REPEAT):
            # val is (min, max, pattern)
            _, _, inner = val
            inner_list = list(inner)
            # Skip if the repeated content is pure whitespace or pure wildcard
            if _is_whitespace_pattern(inner_list) or _is_wildcard_pattern(inner_list):
                continue
            result.extend(_extract_literals(inner_list))
        elif op == _CATEGORY:
            # e.g. bare \s — treat as whitespace, skip
            if val == _CATEGORY_SPACE:
                continue
            # other categories (\w, \d …) are not whitespace — include as marker?
            # Per spec we only skip whitespace categories; leave others as-is.
            # We have no literal char to append, so skip silently.
        # All other ops (BRANCH, AT, ASSERT, …) — skip for signature purposes
    return result


class RulePruner:
    """Static-method utility for clustering and pruning sigma/regex rules."""

    # ------------------------------------------------------------------
    # cluster_by_ast
    # ------------------------------------------------------------------
    @staticmethod
    def cluster_by_ast(rules: list[str]) -> list[list[str]]:
        """Cluster *rules* by AST equivalence (normalising anchors & whitespace).

        Returns a list of clusters; each cluster is a list of rule strings.
        """
        clusters: dict[tuple[int, ...], list[str]] = defaultdict(list)
        for rule in rules:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    parsed = _sre_parse.parse(rule)
            except re.error as exc:
                raise InvalidRulePatternError(str(exc)) from exc
            sig = tuple(_extract_literals(list(parsed)))
            clusters[sig].append(rule)
        return list(clusters.values())

    # ------------------------------------------------------------------
    # keep_most_general
    # ------------------------------------------------------------------
    @staticmethod
    def keep_most_general(cluster: list[str], probe_corpus: list[str]) -> str:
        """Return the rule whose match-set is a strict superset of all others.

        Falls back to the rule with the largest match-set (ties → lowest index).
        """
        match_sets: list[set[int]] = []
        for rule in cluster:
            ms = {i for i, cmd in enumerate(probe_corpus) if re.search(rule, cmd)}
            match_sets.append(ms)

        # Try to find a rule whose match-set strictly contains every other
        for idx, ms in enumerate(match_sets):
            if all(
                ms > other_ms
                for j, other_ms in enumerate(match_sets)
                if j != idx
            ):
                return cluster[idx]

        # Fall back: largest match-set, ties broken by lowest index
        best_idx = max(range(len(cluster)), key=lambda i: len(match_sets[i]))
        return cluster[best_idx]

    # ------------------------------------------------------------------
    # coverage_prune
    # ------------------------------------------------------------------
    @staticmethod
    def coverage_prune(rules: list[str], test_set: list[dict]) -> list[str]:
        """Greedy set-cover: retain only rules that cover new malicious commands.

        Raises InvalidRulePatternError if any rule is an invalid regex.
        """
        malicious_cmds = [
            (i, entry["cmd"])
            for i, entry in enumerate(test_set)
            if entry.get("label") == "malicious"
        ]

        covered: set[int] = set()
        retained: list[str] = []

        for rule in rules:
            try:
                pattern = re.compile(rule)
            except re.error as exc:
                raise InvalidRulePatternError(str(exc)) from exc

            newly_covered = {
                idx for idx, cmd in malicious_cmds if re.search(pattern, cmd)
            } - covered

            if newly_covered:
                retained.append(rule)
                covered |= newly_covered

        return retained
