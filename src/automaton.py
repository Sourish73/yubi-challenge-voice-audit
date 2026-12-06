from __future__ import annotations

from collections import deque
from dataclasses import dataclass


@dataclass(slots=True, frozen=True)
class PatternPayload:
    rule_id: str
    category: str
    severity: str
    role: str
    phrase: str


@dataclass(slots=True, frozen=True)
class AutomatonMatch:
    start: int
    end: int
    payload: PatternPayload


class _Node:
    __slots__ = ("children", "fail", "outputs")

    def __init__(self) -> None:
        self.children: dict[str, _Node] = {}
        self.fail: _Node | None = None
        self.outputs: list[PatternPayload] = []


class AhoCorasickMatcher:
    """Single-pass O(n + z) multi-pattern finite automaton with word-boundary checks."""

    def __init__(self, patterns: list[PatternPayload]) -> None:
        self._root = _Node()
        self.pattern_count = len(patterns)
        for p in patterns:
            key = p.phrase.lower()
            node = self._root
            for ch in key:
                nxt = node.children.get(ch)
                if nxt is None:
                    nxt = _Node()
                    node.children[ch] = nxt
                node = nxt
            node.outputs.append(p)
        self._build_failure_links()

    def _build_failure_links(self) -> None:
        q: deque[_Node] = deque()
        for child in self._root.children.values():
            child.fail = self._root
            q.append(child)

        while q:
            curr = q.popleft()
            for ch, nxt in curr.children.items():
                fail = curr.fail
                while fail is not None and ch not in fail.children:
                    fail = fail.fail
                nxt.fail = fail.children[ch] if fail is not None else self._root
                if nxt.fail.outputs:
                    nxt.outputs.extend(nxt.fail.outputs)
                q.append(nxt)

    def search(self, text_lower: str, role: str) -> list[AutomatonMatch]:
        """Scan pre-lowercased text once and emit boundary-aligned matches for role."""
        if not text_lower:
            return []
        matches: list[AutomatonMatch] = []
        node = self._root
        n = len(text_lower)

        for idx, ch in enumerate(text_lower):
            while node is not self._root and ch not in node.children:
                assert node.fail is not None
                node = node.fail
            if ch in node.children:
                node = node.children[ch]
            if node.outputs:
                end = idx + 1
                if end < n and text_lower[end].isalnum():
                    continue
                for payload in node.outputs:
                    if payload.role != role:
                        continue
                    start = end - len(payload.phrase)
                    if start > 0 and text_lower[start - 1].isalnum():
                        continue
                    matches.append(AutomatonMatch(start=start, end=end, payload=payload))
        return matches
