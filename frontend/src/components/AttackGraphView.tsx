"use client";

import React, { useMemo, useState } from "react";
import { AttackGraphResult, AttackPath, GraphNode } from "@/lib/api";

const COLUMN_ORDER: Record<GraphNode["node_type"], number> = {
  identity: 0,
  network: 0,
  federation: 1,
  role: 2,
  policy: 3,
  kms: 4,
  asset: 5,
};

const COLUMN_TITLES = [
  "Entry / Principals",
  "Federation",
  "IAM Roles",
  "Policies",
  "KMS Keys",
  "Crown Jewels",
];

const RISK_COLORS: Record<string, { border: string; bg: string; badge: string }> = {
  CRITICAL: {
    border: "#f43f5e",
    bg: "rgba(244, 63, 94, 0.16)",
    badge: "#fb7185",
  },
  HIGH: {
    border: "#f97316",
    bg: "rgba(249, 115, 22, 0.15)",
    badge: "#fdba74",
  },
  MEDIUM: {
    border: "#eab308",
    bg: "rgba(234, 179, 8, 0.14)",
    badge: "#fde047",
  },
  LOW: {
    border: "#10b981",
    bg: "rgba(16, 185, 129, 0.14)",
    badge: "#6ee7b7",
  },
};

export function AttackGraphView({ graph }: { graph: AttackGraphResult }) {
  const [selectedPathId, setSelectedPathId] = useState<string | null>(
    graph.attack_paths[0]?.path_id ?? null
  );
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);

  const activePath: AttackPath | undefined = useMemo(
    () => graph.attack_paths.find((p) => p.path_id === selectedPathId) ?? graph.attack_paths[0],
    [graph.attack_paths, selectedPathId]
  );

  const layout = useMemo(() => {
    const columns: GraphNode[][] = [[], [], [], [], [], []];
    for (const node of graph.nodes) {
      const col = COLUMN_ORDER[node.node_type] ?? 0;
      columns[col].push(node);
    }
    const width = 1040;
    const colWidth = width / 6;
    const maxRows = Math.max(1, ...columns.map((c) => c.length));
    const height = Math.max(360, maxRows * 92 + 64);

    const positions = new Map<string, { x: number; y: number }>();
    columns.forEach((colNodes, cIdx) => {
      const spacing = (height - 60) / Math.max(1, colNodes.length);
      colNodes.forEach((node, rIdx) => {
        positions.set(node.id, {
          x: cIdx * colWidth + colWidth / 2,
          y: 48 + spacing * rIdx + spacing / 2,
        });
      });
    });

    return { width, height, colWidth, positions };
  }, [graph.nodes]);

  const activeHops = useMemo(() => new Set(activePath?.hops ?? []), [activePath]);
  const activeEdgeSet = useMemo(() => {
    const set = new Set<string>();
    if (!activePath) return set;
    for (let i = 0; i < activePath.hops.length - 1; i++) {
      set.add(`${activePath.hops[i]}->${activePath.hops[i + 1]}`);
    }
    return set;
  }, [activePath]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Interactive IAM & Network Blast-Radius Graph
          </h3>
          <p className="text-xs text-slate-400">
            Click an attack path below to trace transitive privilege escalation from entry points to crown jewels.
          </p>
        </div>
        <div className="rounded-full border border-rose-500/30 bg-rose-500/10 px-3 py-1 text-xs font-medium text-rose-300">
          Crown-Jewel Blast Radius: {graph.blast_radius_percentage}%
        </div>
      </div>

      {graph.attack_paths.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {graph.attack_paths.map((path) => {
            const isActive = path.path_id === activePath?.path_id;
            return (
              <button
                key={path.path_id}
                onClick={() => setSelectedPathId(path.path_id)}
                className={`rounded-lg border px-3 py-1.5 text-left text-xs transition ${
                  isActive
                    ? "border-rose-400 bg-rose-500/20 text-rose-100 shadow-sm shadow-rose-500/20"
                    : "border-slate-700/80 bg-slate-900/70 text-slate-300 hover:border-slate-500"
                }`}
              >
                <span className="font-semibold text-rose-300">{path.path_id}</span>{" "}
                <span className="text-slate-400">(Risk {path.risk_score}/100)</span>
              </button>
            );
          })}
        </div>
      )}

      {activePath && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-950/25 px-3 py-2 text-xs text-rose-200">
          <span className="font-semibold text-rose-300">Active Trace:</span> {activePath.summary}
        </div>
      )}

      <div className="overflow-x-auto rounded-xl border border-slate-800 bg-[#0b1120] p-3">
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="h-auto min-w-[820px] w-full select-none"
        >
          <defs>
            <marker
              id="arrow-risky"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#fb7185" />
            </marker>
            <marker
              id="arrow-safe"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
            </marker>
          </defs>

          {COLUMN_TITLES.map((title, idx) => (
            <text
              key={title}
              x={idx * layout.colWidth + layout.colWidth / 2}
              y={22}
              textAnchor="middle"
              fill="#64748b"
              fontSize="11"
              fontWeight="600"
            >
              {title}
            </text>
          ))}

          {graph.edges.map((edge, idx) => {
            const from = layout.positions.get(edge.source);
            const to = layout.positions.get(edge.target);
            if (!from || !to) return null;
            const inActivePath = activeEdgeSet.has(`${edge.source}->${edge.target}`);
            const stroke = inActivePath
              ? "#fb7185"
              : edge.risky
              ? "rgba(249, 115, 22, 0.55)"
              : "#334155";
            const midX = (from.x + to.x) / 2;
            const d = `M ${from.x + 62} ${from.y} C ${midX} ${from.y}, ${midX} ${to.y}, ${to.x - 66} ${to.y}`;
            return (
              <g key={`${edge.source}-${edge.target}-${idx}`}>
                <path
                  d={d}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={inActivePath ? 2.8 : 1.5}
                  strokeDasharray={inActivePath ? "6 4" : undefined}
                  markerEnd={inActivePath || edge.risky ? "url(#arrow-risky)" : "url(#arrow-safe)"}
                />
                {inActivePath && (
                  <text
                    x={midX}
                    y={(from.y + to.y) / 2 - 6}
                    textAnchor="middle"
                    fill="#fda4af"
                    fontSize="9.5"
                    fontWeight="600"
                  >
                    {edge.relation}
                  </text>
                )}
              </g>
            );
          })}

          {graph.nodes.map((node) => {
            const pos = layout.positions.get(node.id);
            if (!pos) return null;
            const style = RISK_COLORS[node.risk_level] || RISK_COLORS.LOW;
            const highlighted = activeHops.has(node.id);
            const shortLabel =
              node.label.length > 21 ? `${node.label.slice(0, 19)}..` : node.label;

            return (
              <g
                key={node.id}
                transform={`translate(${pos.x - 64}, ${pos.y - 24})`}
                onClick={() => setSelectedNode(node)}
                className="cursor-pointer"
              >
                <rect
                  width="128"
                  height="48"
                  rx="8"
                  fill={style.bg}
                  stroke={highlighted ? "#fda4af" : style.border}
                  strokeWidth={highlighted ? 2.5 : 1.4}
                />
                <text
                  x="64"
                  y="19"
                  textAnchor="middle"
                  fill="#f8fafc"
                  fontSize="10.5"
                  fontWeight="600"
                >
                  {shortLabel}
                </text>
                <text
                  x="64"
                  y="35"
                  textAnchor="middle"
                  fill={style.badge}
                  fontSize="9"
                  fontWeight="500"
                >
                  {node.provider} · {node.risk_level}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {selectedNode && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-700 bg-slate-900/90 px-4 py-2.5 text-xs">
          <div>
            <span className="font-semibold text-cyan-300">{selectedNode.label}</span>{" "}
            <span className="text-slate-400">
              ({selectedNode.node_type} · {selectedNode.provider})
            </span>
            <div className="mt-1 font-mono text-[11px] text-slate-400">
              {JSON.stringify(selectedNode.metadata)}
            </div>
          </div>
          <button
            onClick={() => setSelectedNode(null)}
            className="rounded border border-slate-700 px-2 py-1 text-slate-300 hover:bg-slate-800"
          >
            Dismiss
          </button>
        </div>
      )}
    </div>
  );
}
