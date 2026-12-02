import React, { useEffect, useMemo, useState } from 'react';
import {
  GitCompareArrows,
  Check,
  Copy,
  Download,
  ExternalLink,
  Loader2,
  Network,
  Play,
  ShieldAlert,
  Crosshair,
  Table2,
  Terminal,
  Search,
} from 'lucide-react';
import { InvestigationReport, VerdictLevel } from '../../shared/types';
import { getAllBrowserInvestigations } from '../browserStorage';
import {
  analyzeCampaignCluster,
  autoDiscoverCampaignClusters,
  CampaignClusterAnalysis,
  ClusterGraphNode,
  DiscoveredCluster,
} from '../clusteringEngine';
import { api } from '../api';
import { useI18n } from '../i18n';

interface CampaignClusterViewProps {
  onOpenReportById: (id: string) => void;
  onDataMutated: () => void;
}

const VERDICT_BADGE: Record<VerdictLevel, string> = {
  CRITICAL: 'bg-red-500/15 text-red-400 border-red-500/35',
  MALICIOUS: 'bg-rose-500/15 text-rose-400 border-rose-500/35',
  SUSPICIOUS: 'bg-amber-500/15 text-amber-400 border-amber-500/35',
  CLEAN: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  BENIGN: 'bg-sky-500/10 text-sky-400 border-sky-500/30',
};

const CLUSTER_VERDICT_META: Record<
  CampaignClusterAnalysis['verdict'],
  { en: string; id: string; cls: string }
> = {
  CONFIRMED_CAMPAIGN_CLUSTER: {
    en: 'CONFIRMED CAMPAIGN CLUSTER',
    id: 'KLASTER KAMPANYE TERKONFIRMASI',
    cls: 'bg-red-500/15 text-red-400 border-red-500/40',
  },
  LIKELY_SHARED_INFRASTRUCTURE: {
    en: 'SHARED INFRASTRUCTURE CLUSTER',
    id: 'KLASTER INFRASTRUKTUR TERBAGI',
    cls: 'bg-amber-500/15 text-amber-400 border-amber-500/40',
  },
  WEAK_BEHAVIORAL_OVERLAP: {
    en: 'BEHAVIORAL / TTP OVERLAP',
    id: 'IRISAN PERILAKU / TTP',
    cls: 'bg-sky-500/15 text-sky-400 border-sky-500/35',
  },
  DISJOINT_INDICATORS: {
    en: 'DISJOINT / UNRELATED INDICATORS',
    id: 'INDIKATOR TIDAK BERHUBUNGAN',
    cls: 'bg-slate-800 text-slate-400 border-slate-700',
  },
};

const DEMO_CLUSTERS = [
  {
    id: 'tor_c2',
    labelEn: 'Live Tor & Scanner Cluster (3 IPs)',
    labelId: 'Klaster Tor & Scanner Live (3 IP)',
    iocs: ['185.220.101.34', '185.220.101.35', '109.70.100.5'],
  },
  {
    id: 'cloudflare_pivot',
    labelEn: 'Live Domain + IP Infra Pivot (2 IOCs)',
    labelId: 'Pivot Domain + IP Live (2 IOC)',
    iocs: ['cloudflare.com', '1.1.1.1'],
  },
];

export const CampaignClusterView: React.FC<CampaignClusterViewProps> = ({
  onOpenReportById,
  onDataMutated,
}) => {
  const { lang, t } = useI18n();
  const [allReports, setAllReports] = useState<InvestigationReport[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [searchText, setSearchText] = useState('');
  const [subTab, setSubTab] = useState<'matrix' | 'diff' | 'graph' | 'pack'>('matrix');
  const [diffFilter, setDiffFilter] = useState<'all' | 'shared' | 'unique'>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [runningDemoId, setRunningDemoId] = useState<string | null>(null);
  const [demoProgress, setDemoProgress] = useState<string>('');
  const [selectedGraphNode, setSelectedGraphNode] = useState<ClusterGraphNode | null>(null);

  const loadReports = async () => {
    const list = await getAllBrowserInvestigations();
    setAllReports(list);
    return list;
  };

  useEffect(() => {
    void loadReports().then((list) => {
      if (list.length >= 2) {
        const discovered = autoDiscoverCampaignClusters(list);
        if (discovered.length > 0) {
          setSelectedIds(discovered[0].reportIds.slice(0, 4));
        } else {
          // Pick up to 3 most recent distinct IOCs
          const seen = new Set<string>();
          const init: string[] = [];
          for (const r of list) {
            const k = r.ioc.toLowerCase();
            if (!seen.has(k)) {
              seen.add(k);
              init.push(r.id);
              if (init.length >= 3) break;
            }
          }
          setSelectedIds(init);
        }
      }
    });
  }, []);

  const discoveredClusters: DiscoveredCluster[] = useMemo(
    () => autoDiscoverCampaignClusters(allReports),
    [allReports]
  );

  const selectedReports = useMemo(
    () =>
      selectedIds
        .map((id) => allReports.find((r) => r.id === id))
        .filter((r): r is InvestigationReport => Boolean(r)),
    [allReports, selectedIds]
  );

  const analysis = useMemo(
    () => (selectedReports.length >= 2 ? analyzeCampaignCluster(selectedReports, lang) : null),
    [selectedReports, lang]
  );

  const filteredArchive = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return allReports;
    return allReports.filter(
      (r) =>
        r.ioc.toLowerCase().includes(q) ||
        r.verdict.toLowerCase().includes(q) ||
        (r.infrastructure.asn || '').toLowerCase().includes(q) ||
        (r.infrastructure.org || '').toLowerCase().includes(q) ||
        r.malwareFamilies.some((m) => m.toLowerCase().includes(q))
    );
  }, [allReports, searchText]);

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      if (prev.includes(id)) return prev.filter((x) => x !== id);
      if (prev.length >= 6) return prev;
      return [...prev, id];
    });
  };

  const copyText = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const downloadFile = (filename: string, content: string, mime = 'text/plain') => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const runLiveClusterPreset = async (preset: (typeof DEMO_CLUSTERS)[number]) => {
    setRunningDemoId(preset.id);
    const newIds: string[] = [];
    try {
      for (let i = 0; i < preset.iocs.length; i++) {
        const ioc = preset.iocs[i];
        setDemoProgress(`${i + 1}/${preset.iocs.length}: ${ioc}`);
        const rep = await api.investigate(ioc, 'deep', false, lang);
        newIds.push(rep.id);
      }
      await loadReports();
      setSelectedIds(newIds);
      onDataMutated();
    } finally {
      setRunningDemoId(null);
      setDemoProgress('');
    }
  };

  // Layout positions for Multi-IOC Campaign Bridge SVG Graph
  const graphLayout = useMemo(() => {
    if (!analysis) return { positioned: [], width: 780, height: 420 };
    const width = 780;
    const height = 420;
    const cx = width / 2;
    const cy = height / 2;
    const iocNodes = analysis.graph.nodes.filter((n) => n.kind === 'ioc');
    const pivotNodes = analysis.graph.nodes.filter((n) => n.kind !== 'ioc');

    const positioned: (ClusterGraphNode & { x: number; y: number })[] = [];

    // Place IOCs cleanly along left/right or outer ring
    iocNodes.forEach((n, idx) => {
      const angle = (idx / Math.max(1, iocNodes.length)) * Math.PI * 2 - Math.PI / 2;
      const rx = pivotNodes.length > 0 ? 305 : 220;
      const ry = pivotNodes.length > 0 ? 158 : 130;
      positioned.push({
        ...n,
        x: cx + Math.cos(angle) * rx,
        y: cy + Math.sin(angle) * ry,
      });
    });

    // Place Shared Pivot Bridges inside center ring
    pivotNodes.forEach((n, idx) => {
      if (pivotNodes.length === 1) {
        positioned.push({ ...n, x: cx, y: cy });
      } else {
        const angle = (idx / pivotNodes.length) * Math.PI * 2 - Math.PI / 4;
        const rx = pivotNodes.length <= 4 ? 118 : 148;
        const ry = pivotNodes.length <= 4 ? 72 : 95;
        positioned.push({
          ...n,
          x: cx + Math.cos(angle) * rx,
          y: cy + Math.sin(angle) * ry,
        });
      }
    });

    return { positioned, width, height };
  }, [analysis]);

  const filteredDiffRows = useMemo(() => {
    if (!analysis) return [];
    if (diffFilter === 'shared') {
      return analysis.diffRows.filter(
        (r) => r.overlapStatus === 'ALL_MATCH' || r.overlapStatus === 'PARTIAL_MATCH'
      );
    }
    if (diffFilter === 'unique') {
      return analysis.diffRows.filter((r) => r.overlapStatus === 'UNIQUE');
    }
    return analysis.diffRows.filter((r) => r.overlapStatus !== 'EMPTY');
  }, [analysis, diffFilter]);

  return (
    <div className="space-y-5">
      {/* Header Panel */}
      <div className="rounded-lg ent-panel p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="text-[10.5px] font-mono uppercase tracking-[0.14em] text-sky-400 flex items-center gap-2">
              <GitCompareArrows className="w-3.5 h-3.5" />
              {t('DIAMOND-MODEL CAMPAIGN & INFRASTRUCTURE CLUSTERING', 'KLASTERING KAMPANYE & INFRASTRUKTUR DIAMOND-MODEL')}
            </div>
            <h1 className="mt-1 text-lg font-semibold text-white">
              {t(
                'Multi-IOC Forensic Diff, Shared Pivot Graph & Unified Campaign Rules',
                'Perbandingan Forensik Multi-IOC, Graf Pivot Bersama & Aturan Kampanye Terpadu'
              )}
            </h1>
            <p className="mt-1 text-xs text-slate-400 max-w-3xl">
              {t(
                'Compare 2–6 archived investigations from Browser IndexedDB across 10 weighted forensic dimensions (TLS X.509 SHA1, BGP Prefix, ASN, Registrar/Date Window, Nameservers, Open Ports, CVEs, Malware & MITRE TTPs) and synthesize a single campaign detection pack.',
                'Bandingkan 2–6 kasus dari Browser IndexedDB lintas 10 dimensi forensik berbobot (TLS X.509 SHA1, Prefix BGP, ASN, Registrar/Tgl Registrasi, Nameserver, Open Port, CVE, Malware & MITRE TTP) lalu hasilkan 1 paket deteksi kampanye terpadu.'
              )}
            </p>
          </div>

          {/* Live Preset Cluster Runners */}
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {DEMO_CLUSTERS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                disabled={Boolean(runningDemoId)}
                onClick={() => void runLiveClusterPreset(preset)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#111827] hover:bg-[#192338] border border-[#24324B] disabled:opacity-50 text-[11px] font-mono text-sky-300 transition"
              >
                {runningDemoId === preset.id ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    {demoProgress || 'Scanning...'}
                  </>
                ) : (
                  <>
                    <Play className="w-3 h-3 text-sky-400" />
                    {t(preset.labelEn, preset.labelId)}
                  </>
                )}
              </button>
            ))}
          </div>
        </div>

        {/* Auto-Discovered Clusters Banner */}
        {discoveredClusters.length > 0 && (
          <div className="mt-4 pt-4 border-t border-[#151C28]">
            <div className="text-[10px] font-mono uppercase tracking-[0.12em] text-amber-400 mb-2 flex items-center gap-1.5">
              <Crosshair className="w-3 h-3" />
              {t(
                `AUTO-DISCOVERED INFRASTRUCTURE CLUSTERS IN BROWSER ARCHIVE (${discoveredClusters.length})`,
                `KLASTER INFRASTRUKTUR TERDETEKSI OTOMATIS DI ARSIP BROWSER (${discoveredClusters.length})`
              )}
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {discoveredClusters.map((c) => {
                const isSelected =
                  c.reportIds.length === selectedIds.length &&
                  c.reportIds.every((id) => selectedIds.includes(id));
                return (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => setSelectedIds(c.reportIds)}
                    className={`p-3 rounded text-left border transition ${
                      isSelected
                        ? 'bg-[#121B2E] border-sky-500/60'
                        : 'ent-inset hover:border-amber-500/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-bold text-white">
                        {c.iocs.length} IOCs · {c.cohesionScore}% Match
                      </span>
                      <span
                        className={`px-1.5 py-0.5 rounded font-mono text-[9px] border ${
                          CLUSTER_VERDICT_META[c.verdict].cls
                        }`}
                      >
                        {c.cohesionScore >= 58 ? 'CAMPAIGN' : 'SHARED INFRA'}
                      </span>
                    </div>
                    <div className="mt-1 text-[11px] font-mono text-slate-300 truncate">
                      {c.iocs.join(' ↔ ')}
                    </div>
                    <div className="mt-1 text-[10px] text-amber-300/90 truncate">
                      Pivot: {c.topPivotLabel}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Main 12-Col Grid: Selector (4) + Analysis Workspace (8) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left Case Selector */}
        <div className="lg:col-span-4 rounded-lg ent-panel p-4 flex flex-col max-h-[760px]">
          <div className="flex items-center justify-between mb-2.5">
            <span className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-300">
              {t('SELECT CASES (2–6)', 'PILIH KASUS (2–6)')}
            </span>
            <span className="font-mono text-[11px] text-sky-400 tabular-nums">
              {selectedIds.length} / 6
            </span>
          </div>

          <div className="relative mb-3">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              placeholder={t('Filter IOC, ASN, malware...', 'Filter IOC, ASN, malware...')}
              className="w-full pl-8 pr-3 py-1.5 rounded bg-[#05070B] border border-[#1B2436] text-xs font-mono text-white placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
            />
          </div>

          {selectedIds.length > 0 && (
            <div className="flex items-center justify-between text-[10.5px] font-mono text-slate-500 mb-2">
              <span>{t('Active selection pinned', 'Pilihan aktif')}</span>
              <button
                type="button"
                onClick={() => setSelectedIds([])}
                className="text-slate-400 hover:text-white underline"
              >
                {t('Clear', 'Hapus Pilihan')}
              </button>
            </div>
          )}

          <div className="flex-1 overflow-y-auto space-y-1.5 pr-1">
            {filteredArchive.length === 0 ? (
              <div className="py-10 px-3 text-center rounded ent-inset text-xs font-mono text-slate-500 space-y-2">
                <p>
                  {t(
                    'No archived investigations yet. Investigate at least 2 IOCs or click a Live Cluster preset above.',
                    'Belum ada arsip investigasi. Pindai minimal 2 IOC atau klik tombol preset Klaster Live di atas.'
                  )}
                </p>
              </div>
            ) : (
              filteredArchive.map((r) => {
                const checked = selectedIds.includes(r.id);
                const disabled = !checked && selectedIds.length >= 6;
                return (
                  <button
                    key={r.id}
                    type="button"
                    disabled={disabled}
                    onClick={() => toggleSelect(r.id)}
                    className={`w-full p-2.5 rounded border text-left transition flex items-start gap-2.5 ${
                      checked
                        ? 'bg-[#10192B] border-sky-500/60'
                        : 'ent-inset hover:border-[#2A3852] disabled:opacity-40'
                    }`}
                  >
                    <div
                      className={`mt-0.5 w-4 h-4 rounded border flex items-center justify-center shrink-0 ${
                        checked
                          ? 'bg-sky-500 border-sky-400 text-slate-950'
                          : 'border-[#2A3852] bg-[#060911]'
                      }`}
                    >
                      {checked && <Check className="w-3 h-3 stroke-[3]" />}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="font-mono text-xs font-semibold text-white truncate">
                          {r.ioc}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded font-mono text-[9px] font-semibold border shrink-0 ${
                            VERDICT_BADGE[r.verdict]
                          }`}
                        >
                          {r.riskScore}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[10px] font-mono text-slate-500 truncate">
                        {r.iocType.toUpperCase()}
                        {r.infrastructure.asn ? ` · ${r.infrastructure.asn}` : ''}
                        {r.infrastructure.country ? ` (${r.infrastructure.country})` : ''}
                        {r.malwareFamilies[0] ? ` · ${r.malwareFamilies[0]}` : ''}
                      </div>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right Clustering Workbench */}
        <div className="lg:col-span-8 space-y-4">
          {!analysis ? (
            <div className="rounded-lg ent-panel p-12 text-center space-y-3">
              <GitCompareArrows className="w-8 h-8 text-slate-600 mx-auto" />
              <div className="text-sm font-medium text-slate-300">
                {t(
                  'Select 2 to 6 investigations on the left to run Diamond-Model Infrastructure Clustering',
                  'Pilih 2 hingga 6 investigasi di panel kiri untuk menjalankan Klastering Infrastruktur Diamond-Model'
                )}
              </div>
              <p className="text-xs text-slate-500 max-w-md mx-auto">
                {t(
                  'Or click "Live Tor & Scanner Cluster (3 IPs)" above to automatically correlate live malicious infrastructure.',
                  'Atau klik "Klaster Tor & Scanner Live (3 IP)" di atas untuk mengkorelasikan infrastruktur ancaman secara langsung.'
                )}
              </p>
            </div>
          ) : (
            <>
              {/* Cluster Verdict KPI Strip */}
              <div className="rounded-lg ent-panel p-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3.5 border-b border-[#151C28]">
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={`px-2 py-0.5 rounded font-mono text-[10px] font-bold border ${
                          CLUSTER_VERDICT_META[analysis.verdict].cls
                        }`}
                      >
                        {t(
                          CLUSTER_VERDICT_META[analysis.verdict].en,
                          CLUSTER_VERDICT_META[analysis.verdict].id
                        )}
                      </span>
                      <span className="font-mono text-xs text-slate-400">
                        {analysis.reports.length} IOCs · {analysis.aggregatedSignals.length}{' '}
                        {t('shared forensic pivot(s)', 'pivot forensik beririsan')}
                      </span>
                    </div>
                    <div className="mt-1.5 text-xs text-slate-300">
                      {analysis.aggregatedSignals.length > 0
                        ? analysis.aggregatedSignals
                            .slice(0, 3)
                            .map((s) => s.label)
                            .join('  •  ')
                        : t(
                            'No overlapping network, TLS, registrar, or behavioral telemetry identified between selected cases.',
                            'Tidak ditemukan irisan jaringan, TLS, registrar, maupun perilaku antar kasus terpilih.'
                          )}
                    </div>
                  </div>

                  <div className="flex items-center gap-4 shrink-0">
                    <div className="text-right">
                      <div className="text-[9.5px] font-mono uppercase text-slate-500">
                        {t('COHESION', 'KOHESI')}
                      </div>
                      <div
                        className={`text-2xl font-bold font-mono tabular-nums ${
                          analysis.cohesionScore >= 58
                            ? 'text-red-400'
                            : analysis.cohesionScore >= 32
                            ? 'text-amber-400'
                            : 'text-slate-300'
                        }`}
                      >
                        {analysis.cohesionScore}%
                      </div>
                    </div>
                    <div className="text-right border-l border-[#1A2234] pl-4">
                      <div className="text-[9.5px] font-mono uppercase text-slate-500">
                        {t('PEAK PAIR', 'PASANGAN TERTINGGI')}
                      </div>
                      <div className="text-2xl font-bold font-mono tabular-nums text-white">
                        {analysis.maxPairScore}%
                      </div>
                    </div>
                  </div>
                </div>

                {/* Sub-Navigation Tabs */}
                <div className="pt-3 flex flex-wrap items-center gap-1.5">
                  {[
                    {
                      id: 'matrix' as const,
                      icon: ShieldAlert,
                      label: t('Similarity Matrix & Signals', 'Matriks Kemiripan & Sinyal'),
                    },
                    {
                      id: 'diff' as const,
                      icon: Table2,
                      label: t(
                        `Infrastructure Diff (${analysis.diffRows.filter((r) => r.overlapStatus === 'ALL_MATCH' || r.overlapStatus === 'PARTIAL_MATCH').length} Shared)`,
                        `Diff Infrastruktur (${analysis.diffRows.filter((r) => r.overlapStatus === 'ALL_MATCH' || r.overlapStatus === 'PARTIAL_MATCH').length} Sama)`
                      ),
                    },
                    {
                      id: 'graph' as const,
                      icon: Network,
                      label: t(
                        `Campaign Bridge Graph (${analysis.graph.nodes.length})`,
                        `Graf Kampanye (${analysis.graph.nodes.length})`
                      ),
                    },
                    {
                      id: 'pack' as const,
                      icon: Terminal,
                      label: t('Unified Detection Pack', 'Paket Deteksi Terpadu'),
                    },
                  ].map((tab) => {
                    const Icon = tab.icon;
                    const active = subTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setSubTab(tab.id)}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-mono transition ${
                          active
                            ? 'bg-[#141E30] text-sky-400 border border-sky-500/40'
                            : 'text-slate-400 hover:text-slate-200 border border-transparent hover:bg-[#0D131F]'
                        }`}
                      >
                        <Icon className="w-3.5 h-3.5" />
                        {tab.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* SUBTAB 1: SIMILARITY HEATMAP MATRIX & CORROBORATED SIGNALS */}
              {subTab === 'matrix' && (
                <div className="space-y-4">
                  <div className="rounded-lg ent-panel p-4 overflow-x-auto">
                    <div className="text-[11px] font-mono uppercase tracking-[0.1em] text-slate-400 mb-3">
                      {t('PAIRWISE DIAMOND-MODEL SIMILARITY MATRIX', 'MATRIKS KEMIRIPAN DIAMOND-MODEL BERPASANGAN')}
                    </div>
                    <table className="w-full text-xs font-mono border-collapse">
                      <thead>
                        <tr>
                          <th className="p-2 text-left text-slate-500 border-b border-[#182030]">IOC</th>
                          {analysis.reports.map((r) => (
                            <th
                              key={r.id}
                              className="p-2 text-center text-slate-300 border-b border-[#182030] max-w-[140px] truncate"
                              title={r.ioc}
                            >
                              {r.ioc.length > 16 ? `${r.ioc.slice(0, 14)}…` : r.ioc}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {analysis.reports.map((rowRep, i) => (
                          <tr key={rowRep.id} className="border-b border-[#121826]">
                            <td className="p-2 font-semibold text-white whitespace-nowrap">
                              <button
                                type="button"
                                onClick={() => onOpenReportById(rowRep.id)}
                                className="hover:text-sky-400 inline-flex items-center gap-1"
                              >
                                {rowRep.ioc.length > 22 ? `${rowRep.ioc.slice(0, 20)}…` : rowRep.ioc}
                                <ExternalLink className="w-3 h-3 text-slate-600" />
                              </button>
                            </td>
                            {analysis.reports.map((colRep, j) => {
                              const val = analysis.matrix[i][j];
                              const isDiag = i === j;
                              const cellBg = isDiag
                                ? 'bg-[#0C111B] text-slate-600'
                                : val >= 70
                                ? 'bg-red-500/25 text-red-300 border border-red-500/40 font-bold'
                                : val >= 45
                                ? 'bg-amber-500/20 text-amber-300 border border-amber-500/35 font-semibold'
                                : val >= 25
                                ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                                : 'bg-[#080C14] text-slate-500';
                              return (
                                <td key={colRep.id} className="p-1.5 text-center">
                                  <div className={`py-1.5 rounded tabular-nums ${cellBg}`}>
                                    {isDiag ? '—' : `${val}%`}
                                  </div>
                                </td>
                              );
                            })}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {/* Pairwise Breakdown Cards */}
                  <div className="rounded-lg ent-panel p-4 space-y-2.5">
                    <div className="text-[11px] font-mono uppercase tracking-[0.1em] text-slate-400">
                      {t('CORROBORATED PAIRWISE OVERLAP BREAKDOWN', 'RINCIAN IRISAN FORENSIK ANTAR PASANGAN')}
                    </div>
                    {analysis.pairs.map((p) => (
                      <div
                        key={`${p.reportAId}-${p.reportBId}`}
                        className="p-3 rounded ent-inset space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="font-mono text-xs text-white font-semibold">
                            {p.iocA} <span className="text-sky-400 mx-1">↔</span> {p.iocB}
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[10px] text-slate-400">
                              {p.strength}
                            </span>
                            <span
                              className={`px-2 py-0.5 rounded font-mono text-xs font-bold tabular-nums ${
                                p.score >= 70
                                  ? 'bg-red-500/20 text-red-400'
                                  : p.score >= 45
                                  ? 'bg-amber-500/20 text-amber-300'
                                  : p.score >= 25
                                  ? 'bg-sky-500/15 text-sky-300'
                                  : 'bg-slate-800 text-slate-400'
                              }`}
                            >
                              {p.score}%
                            </span>
                          </div>
                        </div>

                        {p.signals.length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {p.signals.map((sig, idx) => (
                              <span
                                key={idx}
                                className={`px-2 py-0.5 rounded text-[10.5px] font-mono border ${
                                  sig.tier === 'smoking_gun'
                                    ? 'bg-red-500/15 text-red-300 border-red-500/35'
                                    : sig.tier === 'strong'
                                    ? 'bg-amber-500/15 text-amber-300 border-amber-500/35'
                                    : 'bg-[#101827] text-slate-300 border-[#24324B]'
                                }`}
                              >
                                +{sig.weight} {sig.label}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <div className="text-[11px] font-mono text-slate-500">
                            {t('No shared forensic attributes observed.', 'Tidak ada atribut forensik yang sama.')}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* SUBTAB 2: SIDE-BY-SIDE INFRASTRUCTURE & TELEMETRY DIFF TABLE */}
              {subTab === 'diff' && (
                <div className="rounded-lg ent-panel p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-[11px] font-mono uppercase tracking-[0.1em] text-slate-400">
                      {t('SIDE-BY-SIDE INFRASTRUCTURE & TELEMETRY DIFF', 'PERBANDINGAN INFRASTRUKTUR & TELEMETRI BERDAMPINGAN')}
                    </div>
                    <div className="flex items-center gap-1 rounded bg-[#05070B] border border-[#1B2436] p-0.5 text-[10.5px] font-mono">
                      {[
                        { id: 'all' as const, label: t('All Active', 'Semua') },
                        { id: 'shared' as const, label: t('Shared Only', 'Hanya Irisan') },
                        { id: 'unique' as const, label: t('Unique Only', 'Hanya Unik') },
                      ].map((f) => (
                        <button
                          key={f.id}
                          type="button"
                          onClick={() => setDiffFilter(f.id)}
                          className={`px-2 py-1 rounded transition ${
                            diffFilter === f.id
                              ? 'bg-[#162033] text-sky-300'
                              : 'text-slate-500 hover:text-slate-300'
                          }`}
                        >
                          {f.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="overflow-x-auto">
                    <table className="w-full text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-[#1A2234] text-left font-mono text-[10.5px] text-slate-400">
                          <th className="py-2 pr-3 w-44">{t('ATTRIBUTE', 'ATRIBUT')}</th>
                          <th className="py-2 px-2 w-24">{t('OVERLAP', 'IRISAN')}</th>
                          {analysis.reports.map((r) => (
                            <th key={r.id} className="py-2 px-2.5 text-white">
                              <div className="truncate max-w-[180px]" title={r.ioc}>
                                {r.ioc}
                              </div>
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#121826]">
                        {filteredDiffRows.map((row) => (
                          <tr key={row.key} className="hover:bg-[#0D131F]">
                            <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300 font-medium">
                              {t(row.labelEn, row.labelId)}
                            </td>
                            <td className="py-2.5 px-2">
                              {row.overlapStatus === 'ALL_MATCH' ? (
                                <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/35 font-mono text-[9.5px] font-semibold">
                                  ALL MATCH
                                </span>
                              ) : row.overlapStatus === 'PARTIAL_MATCH' ? (
                                <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/35 font-mono text-[9.5px] font-semibold">
                                  SHARED
                                </span>
                              ) : (
                                <span className="px-1.5 py-0.5 rounded bg-[#0B0F19] text-slate-500 border border-[#1A2234] font-mono text-[9.5px]">
                                  UNIQUE
                                </span>
                              )}
                            </td>
                            {row.cells.map((cell) => (
                              <td
                                key={cell.reportId}
                                className={`py-2.5 px-2.5 font-mono text-[11px] break-all ${
                                  cell.isShared
                                    ? 'text-amber-200 bg-amber-500/[0.05]'
                                    : 'text-slate-400'
                                }`}
                              >
                                {cell.display}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* SUBTAB 3: MULTI-IOC CAMPAIGN BRIDGE LINK GRAPH */}
              {subTab === 'graph' && (
                <div className="rounded-lg ent-panel p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="text-[11px] font-mono uppercase tracking-[0.1em] text-slate-400">
                      {t(
                        'MULTI-IOC SHARED INFRASTRUCTURE BRIDGE GRAPH',
                        'GRAF JEMBATAN INFRASTRUKTUR BERSAMA MULTI-IOC'
                      )}
                    </div>
                    <span className="text-[10.5px] font-mono text-slate-500">
                      {t('Click any node to inspect or open case', 'Klik node untuk detail atau buka kasus')}
                    </span>
                  </div>

                  {analysis.graph.edges.length === 0 ? (
                    <div className="py-12 text-center rounded ent-inset text-xs font-mono text-slate-500">
                      {t(
                        'No shared bridge pivots detected between the currently selected indicators.',
                        'Tidak ada jembatan pivot bersama antar indikator terpilih.'
                      )}
                    </div>
                  ) : (
                    <div className="rounded bg-[#05070C] border border-[#161E2E] overflow-hidden">
                      <svg
                        viewBox={`0 0 ${graphLayout.width} ${graphLayout.height}`}
                        className="w-full h-[420px]"
                      >
                        {/* Edges */}
                        {analysis.graph.edges.map((e) => {
                          const s = graphLayout.positioned.find((n) => n.id === e.source);
                          const tgt = graphLayout.positioned.find((n) => n.id === e.target);
                          if (!s || !tgt) return null;
                          const mx = (s.x + tgt.x) / 2;
                          const my = (s.y + tgt.y) / 2;
                          return (
                            <g key={e.id}>
                              <line
                                x1={s.x}
                                y1={s.y}
                                x2={tgt.x}
                                y2={tgt.y}
                                stroke={e.weight >= 24 ? '#f59e0b' : '#26354d'}
                                strokeWidth={e.weight >= 24 ? 1.8 : 1.1}
                                strokeOpacity={0.75}
                              />
                              <text
                                x={mx}
                                y={my - 3}
                                textAnchor="middle"
                                fill="#64748b"
                                fontSize="8"
                                fontFamily="monospace"
                              >
                                {e.label}
                              </text>
                            </g>
                          );
                        })}

                        {/* Nodes */}
                        {graphLayout.positioned.map((node) => {
                          const isIoc = node.kind === 'ioc';
                          const stroke =
                            node.risk === 'critical'
                              ? '#ef4444'
                              : node.risk === 'high'
                              ? '#f97316'
                              : node.risk === 'medium'
                              ? '#f59e0b'
                              : node.risk === 'benign'
                              ? '#38bdf8'
                              : '#64748b';
                          const fill = isIoc ? '#0F172A' : '#0B1220';
                          return (
                            <g
                              key={node.id}
                              transform={`translate(${node.x}, ${node.y})`}
                              className="cursor-pointer"
                              onClick={() => setSelectedGraphNode(node)}
                            >
                              {isIoc ? (
                                <rect
                                  x={-72}
                                  y={-22}
                                  width={144}
                                  height={44}
                                  rx={6}
                                  fill={fill}
                                  stroke={stroke}
                                  strokeWidth={1.8}
                                />
                              ) : (
                                <rect
                                  x={-60}
                                  y={-18}
                                  width={120}
                                  height={36}
                                  rx={18}
                                  fill={fill}
                                  stroke={stroke}
                                  strokeWidth={1.4}
                                  strokeDasharray="3 2"
                                />
                              )}
                              <text
                                y={-2}
                                textAnchor="middle"
                                fill="#f8fafc"
                                fontSize={isIoc ? '10' : '9.5'}
                                fontWeight="600"
                                fontFamily="monospace"
                              >
                                {node.label}
                              </text>
                              <text
                                y={11}
                                textAnchor="middle"
                                fill="#94a3b8"
                                fontSize="8"
                                fontFamily="monospace"
                              >
                                {node.sublabel || ''}
                              </text>
                            </g>
                          );
                        })}
                      </svg>
                    </div>
                  )}

                  {selectedGraphNode && (
                    <div className="p-3 rounded ent-inset flex items-center justify-between gap-3 text-xs font-mono">
                      <div>
                        <span className="text-sky-400 font-bold">{selectedGraphNode.label}</span>
                        <span className="text-slate-400 ml-2">({selectedGraphNode.sublabel})</span>
                      </div>
                      {selectedGraphNode.reportId && (
                        <button
                          type="button"
                          onClick={() => onOpenReportById(selectedGraphNode.reportId!)}
                          className="px-2.5 py-1 rounded bg-sky-500/15 border border-sky-500/40 text-sky-300 hover:bg-sky-500/25"
                        >
                          {t('Open Full Case →', 'Buka Kasus Lengkap →')}
                        </button>
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* SUBTAB 4: UNIFIED CAMPAIGN DETECTION PACK */}
              {subTab === 'pack' && (
                <div className="space-y-4">
                  {/* Combined Lucene Query */}
                  <div className="rounded-lg ent-panel p-4 space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-sky-400">
                          {t('UNIFIED APACHE LUCENE CAMPAIGN HUNT', 'KUERI HUNTING APACHE LUCENE KAMPANYE TERPADU')}
                        </div>
                        <div className="text-[11px] text-slate-400">
                          {t(
                            'Covers all selected IPs, domains, hashes, and live TLS SHA1 fingerprints in one SIEM query.',
                            'Mencakup seluruh IP, domain, hash, dan fingerprint TLS SHA1 klaster dalam satu kueri SIEM.'
                          )}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => copyText('lucene', analysis.detectionPack.combinedLuceneQuery)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded ent-inset hover:border-sky-500/50 text-[11px] font-mono text-slate-200"
                      >
                        {copiedKey === 'lucene' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                        {copiedKey === 'lucene' ? 'COPIED' : 'COPY'}
                      </button>
                    </div>
                    <pre className="p-3 rounded bg-[#05070C] border border-[#161E2E] text-[11px] font-mono text-sky-200 overflow-x-auto whitespace-pre-wrap break-all">
                      {analysis.detectionPack.combinedLuceneQuery}
                    </pre>
                  </div>

                  {/* Unified Multi-IOC Sigma YAML */}
                  <div className="rounded-lg ent-panel p-4 space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-emerald-400">
                        {t('UNIFIED MULTI-IOC SIGMA RULE (.YML)', 'ATURAN SIGMA MULTI-IOC TERPADU (.YML)')}
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => copyText('sigma', analysis.detectionPack.combinedSigmaYaml)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded ent-inset hover:border-sky-500/50 text-[11px] font-mono text-slate-200"
                        >
                          {copiedKey === 'sigma' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                          {copiedKey === 'sigma' ? 'COPIED' : 'COPY'}
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            downloadFile(
                              `threatnexus-campaign-cluster.yml`,
                              analysis.detectionPack.combinedSigmaYaml,
                              'text/yaml'
                            )
                          }
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#141D2E] border border-[#24324B] text-[11px] font-mono text-sky-300"
                        >
                          <Download className="w-3.5 h-3.5" />
                          .YML
                        </button>
                      </div>
                    </div>
                    <pre className="p-3 rounded bg-[#05070C] border border-[#161E2E] text-[11px] font-mono text-slate-200 overflow-x-auto max-h-64">
                      {analysis.detectionPack.combinedSigmaYaml}
                    </pre>
                  </div>

                  {/* Batch Firewall Rules & STIX 2.1 Campaign Bundle */}
                  <div className="rounded-lg ent-panel p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-amber-400">
                        {t('BATCH PERIMETER BLOCKING & STIX 2.1 CAMPAIGN BUNDLE', 'BLOKIR PERIMETER MASSAL & BUNDEL STIX 2.1')}
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          downloadFile(
                            `threatnexus-stix21-campaign-${Date.now()}.json`,
                            analysis.detectionPack.stixBundleJson,
                            'application/json'
                          )
                        }
                        className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-sky-500 hover:bg-sky-400 text-slate-950 text-[11px] font-mono font-bold"
                      >
                        <Download className="w-3.5 h-3.5" />
                        STIX 2.1 CAMPAIGN JSON
                      </button>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {analysis.detectionPack.firewallRules.map((fw, idx) => (
                        <div key={idx} className="p-3 rounded ent-inset space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="text-[10.5px] font-mono font-semibold text-slate-300">
                              {fw.platform}
                            </span>
                            <button
                              type="button"
                              onClick={() => copyText(`fw-${idx}`, fw.command)}
                              className="text-[10px] font-mono text-sky-400 hover:underline"
                            >
                              {copiedKey === `fw-${idx}` ? 'COPIED' : 'COPY'}
                            </button>
                          </div>
                          <pre className="p-2 rounded bg-[#05070C] text-[10.5px] font-mono text-slate-300 overflow-x-auto max-h-36">
                            {fw.command}
                          </pre>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
};
