"""Section 4 — Generic Typed Asset Graph.

The legacy pipeline treated every URL as an independent
``web_configuration`` candidate. This module introduces a typed asset
graph with FIRST-CLASS asset kinds:

    HOST
    SERVICE
    WEB_APPLICATION
    FRONTEND_ROUTE
    API_ENDPOINT
    API_SPEC
    STATIC_FILE
    DIRECTORY
    WEBSOCKET
    DOCUMENTATION
    AUTHENTICATION_SURFACE
    UNKNOWN

Edges:

    HOST -> SERVICE
    SERVICE -> WEB_APPLICATION
    WEB_APPLICATION -> FRONTEND_ROUTE
    WEB_APPLICATION -> API_ENDPOINT
    WEB_APPLICATION -> API_SPEC
    API_SPEC -> API_ENDPOINT
    FRONTEND_ROUTE -> STATIC_FILE
    API_ENDPOINT -> AUTHENTICATION_SURFACE

The planner reasons over this graph: a response to ``swagger.json``
must pass through the representation validator (Section 3) before it
can be classified as ``API_SPEC``; otherwise it lands as ``FRONTEND_ROUTE``
or ``STATIC_FILE`` depending on the actual content.

The graph is intentionally generic — there are NO hardcoded endpoint
lists or target-specific kinds. Adding new asset kinds is a matter of
extending ``ASSET_KINDS`` and ``EDGE_KINDS``.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


# ─── Asset / edge types ──────────────────────────────────────────────────────

class AssetKind(str, Enum):
    HOST = "host"
    SERVICE = "service"
    WEB_APPLICATION = "web_application"
    FRONTEND_ROUTE = "frontend_route"
    API_ENDPOINT = "api_endpoint"
    API_SPEC = "api_spec"
    STATIC_FILE = "static_file"
    DIRECTORY = "directory"
    WEBSOCKET = "websocket"
    DOCUMENTATION = "documentation"
    AUTHENTICATION_SURFACE = "authentication_surface"
    UNKNOWN = "unknown"


class EdgeKind(str, Enum):
    HOST_TO_SERVICE = "host_to_service"
    SERVICE_TO_APPLICATION = "service_to_application"
    APPLICATION_TO_ROUTE = "application_to_route"
    APPLICATION_TO_API_ENDPOINT = "application_to_api_endpoint"
    APPLICATION_TO_API_SPEC = "application_to_api_spec"
    API_SPEC_TO_ENDPOINT = "api_spec_to_endpoint"
    ROUTE_TO_STATIC = "route_to_static"
    ENDPOINT_TO_AUTH = "endpoint_to_auth"
    DIRECTORY_TO_ASSET = "directory_to_asset"


# Allowed parent -> child edges (the typed-graph adjacency list).
ADJACENCY: Dict[AssetKind, Set[AssetKind]] = {
    AssetKind.HOST:                  {AssetKind.SERVICE},
    AssetKind.SERVICE:               {AssetKind.WEB_APPLICATION},
    AssetKind.WEB_APPLICATION:       {AssetKind.FRONTEND_ROUTE, AssetKind.API_ENDPOINT,
                                      AssetKind.API_SPEC, AssetKind.WEBSOCKET,
                                      AssetKind.DIRECTORY, AssetKind.STATIC_FILE,
                                      AssetKind.AUTHENTICATION_SURFACE,
                                      AssetKind.DOCUMENTATION},
    AssetKind.FRONTEND_ROUTE:        {AssetKind.STATIC_FILE, AssetKind.API_ENDPOINT,
                                      AssetKind.AUTHENTICATION_SURFACE},
    AssetKind.API_SPEC:              {AssetKind.API_ENDPOINT},
    AssetKind.API_ENDPOINT:          {AssetKind.AUTHENTICATION_SURFACE,
                                      AssetKind.API_SPEC},
    AssetKind.AUTHENTICATION_SURFACE: set(),
    AssetKind.STATIC_FILE:           set(),
    AssetKind.DIRECTORY:             {AssetKind.STATIC_FILE, AssetKind.FRONTEND_ROUTE,
                                      AssetKind.API_ENDPOINT, AssetKind.DIRECTORY},
    AssetKind.WEBSOCKET:             set(),
    AssetKind.DOCUMENTATION:         set(),
    AssetKind.UNKNOWN:               set(),
}


# ─── Asset + edge records ────────────────────────────────────────────────────

@dataclass
class AssetNode:
    """A typed asset in the graph."""

    asset_id: str
    kind: AssetKind
    canonical_name: str = ""
    host: str = ""
    port: Optional[int] = None
    scheme: str = ""
    path: str = ""
    target_class: str = "unknown"             # spa / api / legacy / unknown
    value_class: str = "regular"              # regular / decoy / soft200 / unknown
    evidence_refs: List[str] = field(default_factory=list)
    representation: str = ""                  # observed content representation
    properties: Dict[str, Any] = field(default_factory=dict)
    first_seen: float = 0.0
    last_updated: float = 0.0
    provenance: str = ""                      # capability / tool that introduced it


@dataclass
class AssetEdge:
    edge_id: str
    source_id: str
    target_id: str
    kind: EdgeKind
    evidence_refs: List[str] = field(default_factory=list)
    timestamp: float = 0.0


# ─── Classification heuristics (URL-driven, neutral) ─────────────────────────

_AUTH_KEYWORDS_RE = re.compile(
    r"(login|signin|sign-in|signup|sign-up|register|register-user|"
    r"authenticate|oauth|sso|token|jwt|session|cookie|logout|signout|"
    r"account|users?/|profile|api/users|api/login|api/auth)",
    re.I,
)
_STATIC_KEYWORDS_RE = re.compile(
    r"\.(?:png|jpg|jpeg|gif|svg|webp|ico|css|js|map|woff2?|ttf|eot|otf)$",
    re.I,
)
_DOC_KEYWORDS_RE = re.compile(r"\.(?:md|txt|pdf)$|/(?:docs?|help|faq|about)/?", re.I)
_WEBSOCKET_KEYWORDS_RE = re.compile(r"(/socket\.io|/ws\b|/wss\b|/events\b)", re.I)
_DIR_KEYWORDS_RE = re.compile(
    r"/(assets|public|static|resources|files|uploads|media|img|images|fonts)/?$",
    re.I,
)


def classify_path(path: str, *, host_kind: AssetKind = AssetKind.WEB_APPLICATION,
                  content_type: str = "",
                  representation: str = "") -> AssetKind:
    """Classify a path into an asset kind.

    Inputs are URL path + content-type + observed representation. The
    function is conservative — unknown paths default to UNKNOWN so the
    planner can request a representation-validation step.
    """
    p = (path or "").lower()
    ct = (content_type or "").lower()
    rep = (representation or "").lower()
    if not p:
        return AssetKind.WEB_APPLICATION if host_kind == AssetKind.SERVICE else AssetKind.UNKNOWN

    if _WEBSOCKET_KEYWORDS_RE.search(p):
        return AssetKind.WEBSOCKET

    if _AUTH_KEYWORDS_RE.search(p):
        return AssetKind.AUTHENTICATION_SURFACE

    if _STATIC_KEYWORDS_RE.search(p):
        return AssetKind.STATIC_FILE
    if "text/css" in ct:
        return AssetKind.STATIC_FILE
    if "javascript" in ct or "ecmascript" in ct:
        return AssetKind.STATIC_FILE

    if _DOC_KEYWORDS_RE.search(p):
        return AssetKind.DOCUMENTATION

    if rep in {"openapi", "swagger"} or "openapi" in rep or "swagger" in rep:
        return AssetKind.API_SPEC

    if rep in {"graphql"}:
        return AssetKind.API_ENDPOINT

    if _DIR_KEYWORDS_RE.search(p):
        return AssetKind.DIRECTORY

    if "html" in ct:
        return AssetKind.FRONTEND_ROUTE

    if rep in {"json", "xml"} or "json" in ct or "xml" in ct:
        return AssetKind.API_ENDPOINT

    return AssetKind.UNKNOWN


# ─── The graph itself ────────────────────────────────────────────────────────

class AssetGraph:
    """Bounded, in-memory typed asset graph.

    The graph is keyed by stable asset ids derived from
    ``(kind, host, port, path)`` so the same logical asset never appears
    twice. Edges are deduplicated by ``(source_id, target_id, kind)``.
    """

    def __init__(self, max_nodes: int = 512, max_edges: int = 2048) -> None:
        self._nodes: Dict[str, AssetNode] = {}
        self._edges: Dict[str, AssetEdge] = {}
        self._order: List[str] = []
        self.max_nodes = max_nodes
        self.max_edges = max_edges

    # ── ID derivation ───────────────────────────────────────────────────────

    @staticmethod
    def asset_id(kind: AssetKind, *, host: str = "", port: Optional[int] = None,
                 path: str = "", scheme: str = "") -> str:
        raw = f"{kind.value}|{scheme.lower()}|{host.lower()}|{port or ''}|{path}"
        return f"a-{hashlib.sha256(raw.encode()).hexdigest()[:16]}"

    @staticmethod
    def edge_id(source_id: str, target_id: str, kind: EdgeKind) -> str:
        raw = f"{kind.value}|{source_id}|{target_id}"
        return f"e-{hashlib.sha256(raw.encode()).hexdigest()[:16]}"

    # ── Node ops ───────────────────────────────────────────────────────────

    def upsert(self, kind: AssetKind, *, host: str = "", port: Optional[int] = None,
               path: str = "", scheme: str = "",
               target_class: str = "unknown", value_class: str = "regular",
               evidence_refs: Optional[Iterable[str]] = None,
               representation: str = "", properties: Optional[Dict[str, Any]] = None,
               canonical_name: str = "", now: float = 0.0,
               provenance: str = "") -> AssetNode:
        """Insert or update a node keyed by (kind, host, port, path)."""
        node_id = self.asset_id(kind, host=host, port=port, path=path, scheme=scheme)
        existing = self._nodes.get(node_id)
        ev_refs = list(evidence_refs or [])
        props = dict(properties or {})
        if existing is None:
            node = AssetNode(
                asset_id=node_id, kind=kind,
                canonical_name=canonical_name or _compose_canonical_name(
                    kind, host=host, path=path, port=port),
                host=host.lower(), port=port, scheme=scheme.lower(), path=path,
                target_class=target_class, value_class=value_class,
                evidence_refs=ev_refs,
                representation=representation or "",
                properties=props,
                first_seen=now or 0.0,
                last_updated=now or 0.0,
                provenance=provenance or "",
            )
            self._nodes[node_id] = node
            self._order.append(node_id)
            self._evict_nodes()
        else:
            existing.last_updated = now or existing.last_updated
            for ev in ev_refs:
                if ev not in existing.evidence_refs:
                    existing.evidence_refs.append(ev)
            if representation and not existing.representation:
                existing.representation = representation
            if target_class != "unknown" and existing.target_class == "unknown":
                existing.target_class = target_class
            if value_class and value_class != "regular":
                existing.value_class = value_class
            if properties:
                existing.properties.update(properties)
            if provenance and not existing.provenance:
                existing.provenance = provenance
            node = existing
        return node

    def get(self, asset_id: str) -> Optional[AssetNode]:
        return self._nodes.get(asset_id)

    def nodes_of_kind(self, kind: AssetKind) -> List[AssetNode]:
        return [n for n in self._nodes.values() if n.kind == kind]

    def nodes_for_host(self, host: str) -> List[AssetNode]:
        h = host.lower()
        return [n for n in self._nodes.values() if n.host == h]

    def all_nodes(self) -> List[AssetNode]:
        return [self._nodes[nid] for nid in self._order if nid in self._nodes]

    def kinds_distribution(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for n in self._nodes.values():
            out[n.kind.value] = out.get(n.kind.value, 0) + 1
        return out

    # ── Edge ops ───────────────────────────────────────────────────────────

    def add_edge(self, *, source_id: str, target_id: str, kind: EdgeKind,
                 evidence_refs: Optional[Iterable[str]] = None,
                 now: float = 0.0) -> Optional[AssetEdge]:
        if source_id not in self._nodes or target_id not in self._nodes:
            return None
        if not _is_legal_edge(
                self._nodes[source_id].kind, self._nodes[target_id].kind, kind):
            return None
        eid = self.edge_id(source_id, target_id, kind)
        existing = self._edges.get(eid)
        ev_refs = list(evidence_refs or [])
        if existing is None:
            edge = AssetEdge(
                edge_id=eid, source_id=source_id, target_id=target_id, kind=kind,
                evidence_refs=ev_refs, timestamp=now or 0.0)
            self._edges[eid] = edge
            self._evict_edges()
        else:
            for ev in ev_refs:
                if ev not in existing.evidence_refs:
                    existing.evidence_refs.append(ev)
            existing.timestamp = now or existing.timestamp
        return self._edges.get(eid)

    def edges_of(self, node_id: str) -> List[AssetEdge]:
        return [e for e in self._edges.values()
                if e.source_id == node_id or e.target_id == node_id]

    # ── Convenience builders ───────────────────────────────────────────────

    def register_url(self, url: str, *, asset_kind: AssetKind,
                     representation: str = "",
                     evidence_refs: Optional[Iterable[str]] = None,
                     target_class: str = "unknown",
                     content_type: str = "",
                     parent_application_id: Optional[str] = None,
                     now: float = 0.0,
                     provenance: str = "") -> Tuple[AssetNode, List[AssetEdge]]:
        """Insert the asset for ``url`` and (best-effort) wire edges to a
        parent application + host nodes.

        Returns ``(node, edges_created)``.
        """
        parts = urllib.parse.urlsplit(url or "")
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        port = parts.port
        path = parts.path or "/"
        ev_refs = list(evidence_refs or [])

        # Ensure HOST and SERVICE nodes exist for the URL.
        host_node = self.upsert(
            AssetKind.HOST, host=host, scheme=scheme, port=port,
            canonical_name=host or url, target_class=target_class,
            provenance=provenance, now=now)
        service_node = self.upsert(
            AssetKind.SERVICE, host=host, scheme=scheme, port=port,
            canonical_name=f"{scheme}://{host}{':' + str(port) if port else ''}",
            target_class=target_class, provenance=provenance, now=now)
        app_node = self.upsert(
            AssetKind.WEB_APPLICATION, host=host, scheme=scheme, port=port,
            canonical_name=f"web_app:{host}",
            target_class=target_class, provenance=provenance, now=now)

        created: List[AssetEdge] = []
        if host_node.asset_id != service_node.asset_id:
            e = self.add_edge(source_id=host_node.asset_id, target_id=service_node.asset_id,
                              kind=EdgeKind.HOST_TO_SERVICE, evidence_refs=ev_refs, now=now)
            if e is not None:
                created.append(e)
        if service_node.asset_id != app_node.asset_id:
            e = self.add_edge(source_id=service_node.asset_id, target_id=app_node.asset_id,
                              kind=EdgeKind.SERVICE_TO_APPLICATION, evidence_refs=ev_refs,
                              now=now)
            if e is not None:
                created.append(e)

        node = self.upsert(
            asset_kind, host=host, port=port, scheme=scheme, path=path,
            target_class=target_class,
            representation=representation or "",
            evidence_refs=ev_refs, provenance=provenance, now=now)
        if parent_application_id is None:
            parent_application_id = app_node.asset_id
        edge_kind = _application_edge_for(asset_kind)
        if edge_kind is not None:
            e = self.add_edge(source_id=parent_application_id, target_id=node.asset_id,
                              kind=edge_kind, evidence_refs=ev_refs, now=now)
            if e is not None:
                created.append(e)
        return node, created

    # ── Diagnostics ───────────────────────────────────────────────────────

    def diagnostics(self) -> Dict[str, Any]:
        return {
            "asset_types_discovered": self.kinds_distribution(),
            "node_count": len(self._nodes),
            "edge_count": len(self._edges),
        }

    # ── internals ──────────────────────────────────────────────────────────

    def _evict_nodes(self) -> None:
        while len(self._nodes) > self.max_nodes:
            for nid in self._order:
                n = self._nodes.get(nid)
                if n and (n.value_class == "regular" and n.kind
                          not in {AssetKind.HOST, AssetKind.SERVICE,
                                  AssetKind.WEB_APPLICATION}):
                    self._nodes.pop(nid, None)
                    self._order.remove(nid)
                    # Drop dangling edges.
                    drop = [eid for eid, e in self._edges.items()
                            if e.source_id == nid or e.target_id == nid]
                    for eid in drop:
                        self._edges.pop(eid, None)
                    break
            else:
                nid = self._order.pop(0)
                self._nodes.pop(nid, None)

    def _evict_edges(self) -> None:
        while len(self._edges) > self.max_edges:
            self._edges.pop(next(iter(self._edges)), None)


# ─── Edge legality ────────────────────────────────────────────────────────────

_APPLICATION_EDGE_MAP: Dict[AssetKind, EdgeKind] = {
    AssetKind.FRONTEND_ROUTE: EdgeKind.APPLICATION_TO_ROUTE,
    AssetKind.API_ENDPOINT: EdgeKind.APPLICATION_TO_API_ENDPOINT,
    AssetKind.API_SPEC: EdgeKind.APPLICATION_TO_API_SPEC,
    AssetKind.AUTHENTICATION_SURFACE: EdgeKind.ENDPOINT_TO_AUTH,
    AssetKind.STATIC_FILE: EdgeKind.ROUTE_TO_STATIC,
    AssetKind.DIRECTORY: EdgeKind.DIRECTORY_TO_ASSET,
    AssetKind.WEBSOCKET: EdgeKind.APPLICATION_TO_API_ENDPOINT,
    AssetKind.DOCUMENTATION: EdgeKind.APPLICATION_TO_ROUTE,
    AssetKind.UNKNOWN: EdgeKind.DIRECTORY_TO_ASSET,
}


def _application_edge_for(kind: AssetKind) -> Optional[EdgeKind]:
    return _APPLICATION_EDGE_MAP.get(kind)


def _is_legal_edge(src: AssetKind, dst: AssetKind, kind: EdgeKind) -> bool:
    allowed = ADJACENCY.get(src, set())
    if dst in allowed:
        return True
    # Allow explicit APPLICATION_TO_API_SPEC and API_SPEC_TO_ENDPOINT.
    if kind in {EdgeKind.API_SPEC_TO_ENDPOINT, EdgeKind.ENDPOINT_TO_AUTH,
                EdgeKind.ROUTE_TO_STATIC, EdgeKind.DIRECTORY_TO_ASSET}:
        return True
    return False


def _compose_canonical_name(kind: AssetKind, *, host: str = "",
                             path: str = "", port: Optional[int] = None) -> str:
    base = host or "unknown"
    if port:
        base += f":{port}"
    if path:
        base += path
    return f"{kind.value}:{base}"