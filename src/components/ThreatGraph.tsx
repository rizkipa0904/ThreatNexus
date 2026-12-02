import React, { useMemo, useState } from 'react';
import { ZoomIn, ZoomOut, RotateCcw, Crosshair, ExternalLink } from 'lucide-react';
import { GraphEdge, GraphNode } from '../../shared/types';
import { useI18n } from '../i18n';

interface ThreatGraphProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  onPivot: (ioc: string) => void;
}

interface PositionedNode extends GraphNode {
  x: number;
  y: number;
}

const NODE_COLORS: Record<
  GraphNode['risk'],
  { fill: string; stroke: string; text: string }
> = {
  critical: { fill: '#2D0A12', stroke: '#EF4444', text: '#FCA5A5' },
  high: { fill: '#2A0E13', stroke: '#F43F5E', text: '#FDA4AF' },
  medium: { fill: '#291805', stroke: '#F59E0B', text: '#FCD34D' },
  low: { fill: '#06281E', stroke: '#10B981', text: '#6EE7B7' },
  benign: { fill: '#072232', stroke: '#0EA5E9', text: '#7DD3FC' },
  info: { fill: '#0D131F', stroke: '#475569', text: '#CBD5E1' },
};

const TYPE_BADGE: Record<GraphNode['type'], string> = {
  ioc: 'TARGET',
  ip: 'IP ADDR',
  domain: 'HOST/CT',
  asn: 'ASN/BGP',
  port: 'PORT',
  cve: 'CVE/KEV',
  malware: 'MALWARE',
  pulse: 'ACTOR',
  mitre: 'ATT&CK',
};

export const ThreatGraph: React.FC<ThreatGraphProps> = ({ nodes, edges, onPivot }) => {
  const { t } = useI18n();
  const [zoom, setZoom] = useState(1);
  const [selectedId, setSelectedId] = useState<string>('root-ioc');

  const width = 1080;
  const height = 640;
  const cx = width / 2;
  const cy = height / 2;

  const positionedNodes = useMemo<PositionedNode[]>(() => {
    if (nodes.length === 0) return [];
    const root = nodes.find((n) => n.id === 'root-ioc') || nodes[0];
    const others = nodes.filter((n) => n.id !== root.id);

    const out: PositionedNode[] = [{ ...root, x: cx, y: cy }];
    const count = others.length;
    if (count === 0) return out;

    const innerRingCount = Math.min(6, count);
    const outerRingCount = Math.max(0, count - innerRingCount);

    others.forEach((node, idx) => {
      if (idx < innerRingCount) {
        const angle = (idx / innerRingCount) * Math.PI * 2 - Math.PI / 2;
        out.push({
          ...node,
          x: cx + Math.cos(angle) * 230,
          y: cy + Math.sin(angle) * 175,
        });
      } else {
        const outerIdx = idx - innerRingCount;
        const angle =
          (outerIdx / Math.max(1, outerRingCount)) * Math.PI * 2 - Math.PI / 4;
        out.push({
          ...node,
          x: cx + Math.cos(angle) * 425,
          y: cy + Math.sin(angle) * 255,
        });
      }
    });

    return out;
  }, [nodes, cx, cy]);

  const nodeMap = useMemo(() => {
    const m = new Map<string, PositionedNode>();
    for (const n of positionedNodes) m.set(n.id, n);
    return m;
  }, [positionedNodes]);

  const selectedNode = nodeMap.get(selectedId) || positionedNodes[0];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
      <div className="lg:col-span-3 relative rounded-lg ent-panel overflow-hidden min-h-[500px]">
        <div className="absolute top-3 left-3 z-10 flex items-center gap-1 bg-[#0B0E14]/95 border border-[#1A2232] rounded-md p-1">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(1.6, +(z + 0.15).toFixed(2)))}
            className="p-1.5 rounded text-slate-400 hover:bg-[#161D2B] hover:text-white transition"
            title={t('Zoom In', 'Perbesar')}
          >
            <ZoomIn className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.65, +(z - 0.15).toFixed(2)))}
            className="p-1.5 rounded text-slate-400 hover:bg-[#161D2B] hover:text-white transition"
            title={t('Zoom Out', 'Perkecil')}
          >
            <ZoomOut className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setZoom(1)}
            className="p-1.5 rounded text-slate-400 hover:bg-[#161D2B] hover:text-white transition"
            title="Reset"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
          <span className="px-2 text-[11px] font-mono tabular-nums text-slate-400">
            {Math.round(zoom * 100)}%
          </span>
        </div>

        <div className="absolute bottom-3 left-3 z-10 flex flex-wrap items-center gap-3 bg-[#0B0E14]/95 border border-[#1A2232] rounded-md px-3 py-1.5 text-[10.5px] font-mono text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-sm bg-red-500" />
            {t('CRITICAL / MALWARE / KEV', 'KRITIS / MALWARE / KEV')}
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-sm bg-amber-500" />
            {t('SUSPICIOUS / TTP', 'MENCURIGAKAN / TTP')}
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-sm bg-sky-400" />
            {t('INFRASTRUCTURE / PIVOT', 'INFRASTRUKTUR / PIVOT')}
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-sm bg-emerald-500" />
            {t('CLEAN', 'BERSIH')}
          </span>
        </div>

        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-[520px] select-none ent-grid-canvas"
        >
          <g
            transform={`translate(${cx * (1 - zoom)}, ${cy * (1 - zoom)}) scale(${zoom})`}
          >
            {edges.map((edge) => {
              const s = nodeMap.get(edge.source);
              const tNode = nodeMap.get(edge.target);
              if (!s || !tNode) return null;
              const isHighlighted =
                selectedId === edge.source || selectedId === edge.target;
              const mx = (s.x + tNode.x) / 2;
              const my = (s.y + tNode.y) / 2;
              return (
                <g key={edge.id}>
                  <line
                    x1={s.x}
                    y1={s.y}
                    x2={tNode.x}
                    y2={tNode.y}
                    stroke={isHighlighted ? '#38BDF8' : '#1E293B'}
                    strokeWidth={isHighlighted ? 1.8 : 1.1}
                    strokeDasharray={edge.label === 'USES_TTP' ? '4 4' : undefined}
                  />
                  <rect
                    x={mx - 42}
                    y={my - 7.5}
                    width="84"
                    height="14"
                    rx="2"
                    fill="#06080D"
                    stroke="#1A2232"
                    strokeWidth="0.8"
                  />
                  <text
                    x={mx}
                    y={my + 2.5}
                    textAnchor="middle"
                    fill={isHighlighted ? '#7DD3FC' : '#64748B'}
                    fontSize="8"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {edge.label}
                  </text>
                </g>
              );
            })}

            {positionedNodes.map((node) => {
              const palette = NODE_COLORS[node.risk] || NODE_COLORS.info;
              const isRoot = node.id === 'root-ioc';
              const isSelected = node.id === selectedId;
              const r = isRoot ? 32 : 22;

              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x}, ${node.y})`}
                  onClick={() => setSelectedId(node.id)}
                  className="cursor-pointer"
                >
                  {isSelected && (
                    <circle
                      r={r + 6}
                      fill="none"
                      stroke="#38BDF8"
                      strokeWidth="1.4"
                      strokeDasharray="3 3"
                    />
                  )}
                  <circle
                    r={r}
                    fill={palette.fill}
                    stroke={palette.stroke}
                    strokeWidth={isRoot ? 2.5 : 1.6}
                  />
                  <text
                    y={3}
                    textAnchor="middle"
                    fill={palette.text}
                    fontSize={isRoot ? '8.5' : '7.5'}
                    fontWeight="700"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {TYPE_BADGE[node.type]}
                  </text>

                  <g transform={`translate(0, ${r + 13})`}>
                    <rect
                      x="-74"
                      y="-9.5"
                      width="148"
                      height={node.sublabel ? 26 : 17}
                      rx="3"
                      fill="#0B0E14EE"
                      stroke={isSelected ? '#38BDF8' : '#1A2232'}
                      strokeWidth="1"
                    />
                    <text
                      y="2"
                      textAnchor="middle"
                      fill="#F1F5F9"
                      fontSize="9.5"
                      fontWeight="600"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {node.label.length > 22
                        ? `${node.label.slice(0, 20)}..`
                        : node.label}
                    </text>
                    {node.sublabel && (
                      <text
                        y="12.5"
                        textAnchor="middle"
                        fill="#64748B"
                        fontSize="8"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {node.sublabel.length > 24
                          ? `${node.sublabel.slice(0, 22)}..`
                          : node.sublabel}
                      </text>
                    )}
                  </g>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      <div className="rounded-lg ent-panel p-4 flex flex-col justify-between">
        <div>
          <div className="text-[10.5px] font-mono font-semibold uppercase tracking-[0.12em] text-slate-500 mb-3">
            {t('ENTITY INSPECTOR', 'INSPEKTOR ENTITAS')}
          </div>
          {selectedNode && (
            <div className="space-y-3">
              <div className="p-3 rounded-md ent-inset">
                <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-sky-500/10 text-sky-400 border border-sky-500/25">
                  {TYPE_BADGE[selectedNode.type]}
                </span>
                <p className="mt-2 font-mono text-xs font-semibold break-all text-white">
                  {selectedNode.pivotValue || selectedNode.label}
                </p>
                {selectedNode.sublabel && (
                  <p className="text-[11px] text-slate-500 mt-1">
                    {selectedNode.sublabel}
                  </p>
                )}
              </div>

              <div className="text-xs text-slate-400 space-y-1.5 font-mono">
                <div className="flex justify-between py-1 border-b border-[#151C28]">
                  <span className="text-slate-500">{t('RISK', 'RISIKO')}</span>
                  <span className="uppercase text-slate-200">{selectedNode.risk}</span>
                </div>
                <div className="flex justify-between py-1 border-b border-[#151C28]">
                  <span className="text-slate-500">{t('EDGES', 'RELASI')}</span>
                  <span className="text-slate-200">
                    {
                      edges.filter(
                        (e) =>
                          e.source === selectedNode.id || e.target === selectedNode.id
                      ).length
                    }
                  </span>
                </div>
              </div>

              {selectedNode.pivotable && selectedNode.pivotValue && (
                <button
                  type="button"
                  onClick={() => onPivot(selectedNode.pivotValue!)}
                  className="w-full mt-2 inline-flex items-center justify-center gap-2 px-3 py-2 rounded-md bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs transition"
                >
                  <Crosshair className="w-3.5 h-3.5" />
                  {t('Pivot Investigation', 'Pivot Investigasi')}
                </button>
              )}

              {selectedNode.type === 'mitre' && (
                <a
                  href={`https://attack.mitre.org/techniques/${selectedNode.label.replace('.', '/')}/`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="w-full mt-2 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md border border-[#1E293B] hover:border-slate-500 text-xs text-slate-300 transition"
                >
                  MITRE ATT&CK <ExternalLink className="w-3 h-3" />
                </a>
              )}
            </div>
          )}
        </div>

        <div className="mt-6 pt-3 border-t border-[#151C28] text-[11px] text-slate-500 leading-relaxed">
          {t(
            'Select any IP, CT Subdomain, or CVE node to launch an immediate pivot scan.',
            'Pilih simpul IP, Subdomain CT, atau CVE untuk menjalankan pemindaian pivot instan.'
          )}
        </div>
      </div>
    </div>
  );
};
