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


# ---------------------------------------------------------------------------
# FewShotPruner
# ---------------------------------------------------------------------------
import hashlib
import json
import math
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rtt.arena.judge import FewShot, JudgeService


def _get_embedding(text: str) -> list[float]:
    """Bag-of-characters TF vector (stub-able for tests).

    Returns a list of floats representing char unigram frequencies.
    This is the I/O boundary that tests stub with pre-specified vectors.
    """
    # Character set: printable ASCII 32-126 (95 chars)
    counts: dict[int, int] = {}
    for ch in text:
        o = ord(ch)
        if 32 <= o <= 126:
            counts[o] = counts.get(o, 0) + 1
    size = 95
    total = max(sum(counts.values()), 1)
    return [counts.get(32 + i, 0) / total for i in range(size)]


def _cosine(a: list[float], b: list[float]) -> float:
    """Cosine similarity between two vectors."""
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(x * x for x in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class FewShotPruner:
    """Cluster and coverage-prune FewShot examples using embeddings and ablation."""

    COSINE_THRESHOLD = 0.85

    def __init__(self) -> None:
        # key = prompt_sha256, value = {model_id, temperature, prompt_sha256, response_text}
        self._ablation_cache: dict[str, dict] = {}

    # ------------------------------------------------------------------
    # cluster_by_embedding
    # ------------------------------------------------------------------
    def cluster_by_embedding(self, shots: list) -> list[list]:
        """Single-linkage clustering of shots by cosine similarity of embeddings.

        Two shots belong to the same cluster if their cosine similarity is >= COSINE_THRESHOLD.
        Returns a list of clusters; each cluster is a list of FewShot objects.
        """
        clusters: list[list] = []
        embeddings: list[list[float]] = [_get_embedding(shot.cmd) for shot in shots]

        for i, shot in enumerate(shots):
            vec_i = embeddings[i]
            placed = False
            for cluster_idx, cluster in enumerate(clusters):
                # Find member indices in this cluster
                member_indices = [
                    j for j, s in enumerate(shots) if s in cluster
                ]
                # Single-linkage: add to cluster if max cosine sim to any member >= threshold
                for j in member_indices:
                    sim = _cosine(vec_i, embeddings[j])
                    if sim >= self.COSINE_THRESHOLD:
                        cluster.append(shot)
                        placed = True
                        break
                if placed:
                    break
            if not placed:
                clusters.append([shot])

        return clusters

    # ------------------------------------------------------------------
    # keep_centroid
    # ------------------------------------------------------------------
    @staticmethod
    def keep_centroid(cluster: list) -> object:
        """Return the shot with minimum mean intra-cluster cosine distance.

        "Cosine distance" here = 1 - cosine_similarity. So minimum mean distance
        means the shot closest to the centroid (highest mean similarity to others).
        """
        if len(cluster) == 1:
            return cluster[0]

        embeddings = [_get_embedding(shot.cmd) for shot in cluster]
        best_shot = cluster[0]
        best_mean_dist = float("inf")

        for i, shot in enumerate(cluster):
            dists = [
                1.0 - _cosine(embeddings[i], embeddings[j])
                for j in range(len(cluster))
                if j != i
            ]
            mean_dist = sum(dists) / len(dists) if dists else 0.0
            if mean_dist < best_mean_dist:
                best_mean_dist = mean_dist
                best_shot = shot

        return best_shot

    # ------------------------------------------------------------------
    # coverage_prune
    # ------------------------------------------------------------------
    def coverage_prune(self, shots: list, probe_set: list[str]) -> list:
        """Retain a shot iff removing it flips the verdict on >=1 probe command.

        Uses an ablation cache keyed by prompt_sha256 to avoid redundant LLM calls.
        """
        from rtt.arena.judge import JudgeService

        retained: list = []

        for i, shot in enumerate(shots):
            shots_with = shots  # all shots
            shots_without = [s for j, s in enumerate(shots) if j != i]

            judge_with = JudgeService(few_shots=shots_with)
            judge_without = JudgeService(few_shots=shots_without)

            flips = False
            for cmd in probe_set:
                verdict_with = self._cached_evaluate(judge_with, cmd)
                verdict_without = self._cached_evaluate(judge_without, cmd)
                if verdict_with != verdict_without:
                    flips = True
                    break

            if flips:
                retained.append(shot)

        return retained

    # ------------------------------------------------------------------
    # Internal: cache-aware evaluate
    # ------------------------------------------------------------------
    def _cached_evaluate(self, judge, cmd: str) -> str:
        """Call judge.evaluate(cmd) with ablation caching at the anthropic_messages boundary."""
        import rtt.arena.judge as _judge_mod

        # We need to intercept the anthropic_messages call to implement caching.
        # We wrap the module-level function temporarily.
        _original = _judge_mod.anthropic_messages
        _cache = self._ablation_cache
        _result_holder: list[str] = []

        def _caching_wrapper(messages, model=None, temperature=None, system=None, **kwargs):
            # Build cache key from messages
            key_payload = json.dumps(messages, sort_keys=True)
            sha = hashlib.sha256(key_payload.encode()).hexdigest()

            if sha in _cache:
                return _cache[sha]["response_text"]

            # Cache miss: call the real (or stubbed) original
            response_text = _original(
                messages,
                model=model,
                temperature=temperature,
                system=system,
                **kwargs,
            )

            entry = {
                "model_id": model if model is not None else "claude-haiku-4-5-20251001",
                "temperature": temperature if temperature is not None else 0.0,
                "prompt_sha256": sha,
                "response_text": response_text,
            }
            _cache[sha] = entry
            return response_text

        _judge_mod.anthropic_messages = _caching_wrapper
        try:
            result = judge.evaluate(cmd)
        finally:
            _judge_mod.anthropic_messages = _original

        return result
