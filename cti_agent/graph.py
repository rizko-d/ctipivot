from __future__ import annotations


class GraphStore:
    def __init__(self) -> None:
        self._adj: dict[str, set[str]] = {}

    def add_node(self, node: str) -> None:
        self._adj.setdefault(node, set())

    def add_edge(self, a: str, b: str) -> None:
        self.add_node(a)
        self.add_node(b)
        self._adj[a].add(b)
        self._adj[b].add(a)

    def neighbors(self, node: str) -> set[str]:
        return set(self._adj.get(node, set()))

    def nodes(self) -> list[str]:
        return sorted(self._adj)

    def edges(self) -> list[tuple[str, str]]:
        pairs: set[tuple[str, str]] = set()
        for src, dsts in self._adj.items():
            for dst in dsts:
                pairs.add((src, dst) if src <= dst else (dst, src))
        return sorted(pairs)

    def components(self) -> list[list[str]]:
        seen: set[str] = set()
        clusters: list[list[str]] = []
        for node in self._adj:
            if node in seen:
                continue
            seen.add(node)
            stack, cluster = [node], []
            while stack:
                current = stack.pop()
                cluster.append(current)
                for nxt in self._adj[current]:
                    if nxt not in seen:
                        seen.add(nxt)
                        stack.append(nxt)
            clusters.append(sorted(cluster))
        return clusters
