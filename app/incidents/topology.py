"""Service dependency graph helpers. Edge `a -> b` means "a depends on (calls) b"."""

from collections import defaultdict, deque
from datetime import datetime
from typing import Dict, Iterable, Optional, Set

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ServiceDependency

Graph = Dict[str, Set[str]]


def load_graph(db: Session) -> Graph:
    graph: Graph = defaultdict(set)
    for service, depends_on in db.execute(select(ServiceDependency.service, ServiceDependency.depends_on)):
        graph[service].add(depends_on)
    return graph


def reachable(graph: Graph, start: str, max_depth: int = 5) -> Set[str]:
    """All services `start` transitively depends on (excluding itself)."""
    seen: Set[str] = set()
    queue = deque([(start, 0)])
    while queue:
        node, depth = queue.popleft()
        if depth >= max_depth:
            continue
        for nxt in graph.get(node, ()):
            if nxt not in seen and nxt != start:
                seen.add(nxt)
                queue.append((nxt, depth + 1))
    return seen


def dependents(graph: Graph, target: str, max_depth: int = 5) -> Set[str]:
    """All services that transitively depend on `target`."""
    return {svc for svc in list(graph) if target in reachable(graph, svc, max_depth)}


def most_upstream(graph: Graph, services: Iterable[str], first_seen: Dict[str, datetime]) -> Optional[str]:
    """Pick the root-cause candidate: an implicated service that depends on no other implicated
    service; ties broken by earliest signal, then name."""
    implicated = set(services)
    if not implicated:
        return None
    candidates = [s for s in implicated if not (reachable(graph, s) & (implicated - {s}))] or list(implicated)
    return min(candidates, key=lambda s: (first_seen.get(s, datetime.max), s))
