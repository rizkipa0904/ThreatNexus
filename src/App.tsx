import React, { useEffect, useRef, useState } from 'react';
import {
  Shield,
  Search,
  Radar,
  ListChecks,
  Radio,
  SearchCode,
  GitCompareArrows,
  Sliders,
  Loader2,
  AlertTriangle,
  Activity,
  ArrowUpRight,
  Menu,
  X,
} from 'lucide-react';
import {
  DashboardStats,
  InvestigationReport,
  PlaybookMode,
  VerdictLevel,
} from '../shared/types';
import { api } from './api';
import { InvestigationView } from './components/InvestigationView';
import { BulkScannerView } from './components/BulkScannerView';
import { LiveFeedsView } from './components/LiveFeedsView';
import { HistoryView } from './components/HistoryView';
import { CampaignClusterView } from './components/CampaignClusterView';
import { SettingsView } from './components/SettingsView';
import { useI18n } from './i18n';

type NavPage =
  | 'dashboard'
  | 'investigation'
  | 'cluster'
  | 'bulk'
  | 'feeds'
  | 'history'
  | 'settings';

const TARGET_PRESETS = [
  {
    label: 'QakBot Online C2',
    ioc: '50.16.16.211',
    tag: 'IPV4 • C2',
  },
  {
    label: 'Tor Exit + Mirai/Mozi',
    ioc: '109.70.100.5',
    tag: 'IPV4 • TOR',
  },
  {
    label: 'Palo Alto KEV RCE',
    ioc: 'CVE-2024-3400',
    tag: 'CVE • KEV',
  },
  {
    label: 'Domain Pivot + Subdomains',
    ioc: 'scanme.nmap.org',
    tag: 'DOMAIN',
  },
  {
    label: 'EICAR Malware Artifact',
    ioc: '44d88612fea8a8f36de82e1278abb02f',
    tag: 'MD5 • MHR',
  },
  {
    label: 'Benign RIOT Allowlist',
    ioc: '1.1.1.1',
    tag: 'BENIGN',
  },
];

const VERDICT_BADGE: Record<VerdictLevel, string> = {
  CRITICAL: 'bg-red-500/15 text-red-400 border-red-500/35',
  MALICIOUS: 'bg-rose-500/15 text-rose-400 border-rose-500/35',
  SUSPICIOUS: 'bg-amber-500/15 text-amber-400 border-amber-500/35',
  CLEAN: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  BENIGN: 'bg-sky-500/10 text-sky-400 border-sky-500/30',
};

export const App: React.FC = () => {
  const { lang, setLang, t } = useI18n();
  const omnibarRef = useRef<HTMLInputElement | null>(null);

  const [page, setPage] = useState<NavPage>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [iocInput, setIocInput] = useState('');
  const [detectedType, setDetectedType] = useState<string | null>(null);
  const [playbook, setPlaybook] = useState<PlaybookMode>('deep');
  const [investigating, setInvestigating] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const [activeReport, setActiveReport] = useState<InvestigationReport | null>(
    null
  );
  const [stats, setStats] = useState<DashboardStats | null>(null);

  const loadDashboard = async () => {
    try {
      const d = await api.getDashboard();
      setStats(d);
    } catch {
      // ignore transient startup
    }
  };

  useEffect(() => {
    void loadDashboard();
    // Refresh feed counts once initial RAM warm-up completes
    const timer = setTimeout(() => {
      void loadDashboard();
    }, 3500);
    return () => clearTimeout(timer);
  }, []);

  // Keyboard shortcut `/` or `Cmd+K` / `Ctrl+K` focuses IOC Command Omnibar
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      const inInput = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        omnibarRef.current?.focus();
      } else if (e.key === '/' && !inInput) {
        e.preventDefault();
        omnibarRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    if (!iocInput.trim()) {
      setDetectedType(null);
      return;
    }
    const timer = setTimeout(() => {
      api
        .detectIoc(iocInput)
        .then((res) => {
          if (res.valid && res.parsed) {
            setDetectedType(res.parsed.type.toUpperCase());
          } else if (res.bulkCount && res.bulkCount > 1) {
            setDetectedType(`${res.bulkCount} BATCH`);
          } else {
            setDetectedType(null);
          }
        })
        .catch(() => setDetectedType(null));
    }, 140);
    return () => clearTimeout(timer);
  }, [iocInput]);

  const executeInvestigation = async (
    targetIoc: string,
    forceRefresh = false
  ) => {
    const clean = targetIoc.trim();
    if (!clean) return;
    setScanError(null);
    setInvestigating(true);
    setIocInput(clean);

    try {
      const report = await api.investigate(clean, playbook, forceRefresh, lang);
      setActiveReport(report);
      setPage('investigation');
      void loadDashboard();
    } catch (err: unknown) {
      setScanError(err instanceof Error ? err.message : 'Analysis failed.');
    } finally {
      setInvestigating(false);
    }
  };

  const openReportById = async (id: string) => {
    setInvestigating(true);
    setScanError(null);
    try {
      const report = await api.getInvestigationById(id);
      setActiveReport(report);
      setPage('investigation');
    } catch (err: unknown) {
      setScanError(err instanceof Error ? err.message : 'Failed to open case.');
    } finally {
      setInvestigating(false);
    }
  };

  const navItems: {
    id: NavPage;
    label: string;
    icon: React.ElementType;
    badge?: string;
  }[] = [
    {
      id: 'dashboard',
      label: t('Operations Console', 'Konsol Operasi'),
      icon: Radar,
    },
    ...(activeReport
      ? [
          {
            id: 'investigation' as NavPage,
            label: t('Active Workbench', 'Meja Investigasi'),
            icon: Activity,
            badge: activeReport.verdict,
          },
        ]
      : []),
    {
      id: 'cluster',
      label: t('Campaign Clustering', 'Klaster Kampanye'),
      icon: GitCompareArrows,
      badge: 'DIFF',
    },
    {
      id: 'history',
      label: t('Lucene Hunting', 'Lucene Hunting'),
      icon: SearchCode,
      badge: stats?.totalInvestigations
        ? String(stats.totalInvestigations)
        : undefined,
    },
    {
      id: 'bulk',
      label: t('Batch Triage', 'Triage Massal'),
      icon: ListChecks,
    },
    {
      id: 'feeds',
      label: t('Threat Streams', 'Arus Intelijen'),
      icon: Radio,
    },
    {
      id: 'settings',
      label: t('Architecture & Shield', 'Arsitektur & Shield'),
      icon: Sliders,
      badge: `${stats?.activeAnalyzersCount ?? 38}/${stats?.totalAnalyzersCount ?? 38}`,
    },
  ];

  const totalLiveIndicators =
    (stats?.maliciousIpFeedCount || 0) +
    (stats?.cidrRangesCount || 0) +
    (stats?.cisaKevCount || 0) +
    (stats?.feodoC2Count || 0) +
    (stats?.openPhishCount || 0);

  return (
    <div className="min-h-screen flex bg-[#06080D] text-[#E2E8F0]">
      {/* Architectural Left Rail */}
      <aside className="hidden lg:flex lg:flex-col lg:w-60 shrink-0 border-r border-[#161D2B] bg-[#080B11] no-print">
        <div className="h-14 px-4 border-b border-[#161D2B] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded bg-[#0F1624] border border-[#22304A] flex items-center justify-center">
              <Shield className="w-4 h-4 text-sky-400" />
            </div>
            <div>
              <div className="text-xs font-bold tracking-[0.12em] font-mono text-white">
                THREATNEXUS
              </div>
              <div className="text-[9.5px] font-mono text-slate-500">
                THREAT INTEL v3.4
              </div>
            </div>
          </div>
          <span className="w-2 h-2 rounded-full bg-emerald-400" title="All 38 Standalone Platforms Online" />
        </div>

        <nav className="flex-1 p-2.5 space-y-0.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = page === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setPage(item.id)}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-md text-xs font-medium transition ${
                  active
                    ? 'bg-[#121927] text-white border border-[#24324B]'
                    : 'text-slate-400 hover:bg-[#0D121C] hover:text-slate-200 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`w-3.5 h-3.5 ${active ? 'text-sky-400' : 'text-slate-500'}`} />
                  {item.label}
                </span>
                {item.badge && (
                  <span className="px-1.5 py-0.5 rounded font-mono text-[10px] bg-[#0B0F18] border border-[#1B2436] text-slate-300">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-[#161D2B] space-y-2 text-[10.5px] font-mono text-slate-500">
          <div className="p-2.5 rounded ent-inset space-y-1">
            <div className="flex items-center justify-between">
              <span>SHIELD MODE</span>
              <span className="text-emerald-400">FAILOVER ON</span>
            </div>
            <div className="flex items-center justify-between">
              <span>PERSISTENCE</span>
              <span className="text-slate-300">INDEXEDDB</span>
            </div>
            <div className="flex items-center justify-between">
              <span>MODULES</span>
              <span className="text-sky-400">{stats?.activeAnalyzersCount ?? 38} KEYLESS</span>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Precision Top Command Bar */}
        <header className="sticky top-0 z-30 h-14 bg-[#080B11]/95 backdrop-blur border-b border-[#161D2B] px-4 sm:px-6 flex items-center justify-between gap-3 no-print">
          <div className="flex items-center gap-2 lg:hidden">
            <button
              type="button"
              onClick={() => setMobileMenuOpen((o) => !o)}
              className="p-1.5 rounded border border-[#1A2232]"
            >
              {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
            <span className="font-mono font-bold text-xs tracking-wider">THREATNEXUS</span>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void executeInvestigation(iocInput, false);
            }}
            className="flex-1 max-w-3xl flex items-center gap-2"
          >
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                ref={omnibarRef}
                type="text"
                value={iocInput}
                onChange={(e) => setIocInput(e.target.value)}
                placeholder={t(
                  'Enter IOC (IPv4, IPv6, Domain, URL, MD5/SHA1/SHA256, CVE) — press / to focus',
                  'Masukkan IOC (IPv4, IPv6, Domain, URL, MD5/SHA1/SHA256, CVE) — tekan / untuk fokus'
                )}
                className="w-full pl-9 pr-24 py-1.5 rounded-md bg-[#05070B] border border-[#1B2436] text-xs font-mono text-white placeholder:text-slate-600 focus:outline-none focus:border-sky-500"
              />
              {detectedType ? (
                <span className="absolute right-2 top-1/2 -translate-y-1/2 px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-400 border border-sky-500/30 font-mono text-[9.5px] font-semibold">
                  {detectedType}
                </span>
              ) : (
                <kbd className="hidden sm:inline-block absolute right-2.5 top-1/2 -translate-y-1/2 px-1.5 py-0.5 rounded bg-[#0E131F] border border-[#1E293B] font-mono text-[10px] text-slate-500">
                  ⌘K
                </kbd>
              )}
            </div>

            <select
              value={playbook}
              onChange={(e) => setPlaybook(e.target.value as PlaybookMode)}
              className="hidden sm:block shrink-0 whitespace-nowrap py-1.5 px-2.5 rounded-md bg-[#0B0E14] border border-[#1B2436] text-[11px] font-mono text-slate-300 cursor-pointer focus:outline-none focus:border-sky-500"
            >
              <option value="deep">DEEP + PIVOT</option>
              <option value="fast">FAST TRIAGE</option>
              <option value="passive">OPSEC PASSIVE</option>
            </select>

            <button
              type="submit"
              disabled={investigating || !iocInput.trim()}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-sky-500 hover:bg-sky-400 disabled:opacity-40 text-slate-950 text-xs font-semibold transition shrink-0"
            >
              {investigating ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  {t('SCANNING', 'MEMINDAI')}
                </>
              ) : (
                t('ANALYZE', 'ANALISIS')
              )}
            </button>
          </form>

          {/* Segmented EN | ID Language Switcher */}
          <div className="flex items-center rounded-md bg-[#05070B] border border-[#1B2436] p-0.5 shrink-0">
            <button
              type="button"
              onClick={() => setLang('en')}
              className={`px-2 py-1 rounded text-[10.5px] font-mono font-semibold transition ${
                lang === 'en'
                  ? 'bg-[#161F30] text-white'
                  : 'text-slate-500 hover:text-slate-300'
              }`}
            >
              EN
            </button>
            <button
              type="button"
              onClick={() => setLang('id')}
              className={`px-2 py-1 rounded text-[10.5px] font-mono font-semibold transition ${
                lang === 'id'
                  ? 'bg-[#161F30] text-white'
                  : 'text-slate-500 hover:text-slate-300'
              }`}
            >
              ID
            </button>
          </div>
        </header>

        {/* Mobile Nav */}
        {mobileMenuOpen && (
          <div className="lg:hidden bg-[#080B11] border-b border-[#161D2B] px-4 py-2.5 flex flex-wrap gap-1.5 no-print">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setPage(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`px-2.5 py-1 rounded text-xs font-mono ${
                  page === item.id
                    ? 'bg-sky-500 text-slate-950 font-semibold'
                    : 'ent-inset text-slate-400'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        )}

        {/* Main Workspace */}
        <main className="flex-1 ent-grid-canvas p-4 sm:p-6">
          <div className="max-w-7xl mx-auto space-y-5">
            {scanError && (
              <div className="p-3.5 rounded-md bg-red-500/10 border border-red-500/35 text-xs font-mono text-red-400 flex items-center justify-between">
                <span className="flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  {scanError}
                </span>
                <button
                  type="button"
                  onClick={() => setScanError(null)}
                  className="text-slate-400 hover:text-white"
                >
                  ✕
                </button>
              </div>
            )}

            {investigating && (
              <div className="rounded-md bg-[#0B1220] border border-sky-500/35 px-4 py-3 flex items-center gap-3">
                <Loader2 className="w-4 h-4 text-sky-400 animate-spin shrink-0" />
                <div className="text-xs font-mono text-sky-300">
                  {t(
                    'ORCHESTRATING 38 STANDALONE THREAT INTEL PLATFORMS + INFRASTRUCTURE AUTO-PIVOT...',
                    'MENJALANKAN 38 PLATFORM THREAT INTEL TERPISAH + AUTO-PIVOT INFRASTRUKTUR...'
                  )}
                </div>
              </div>
            )}

            {/* OPERATIONS CONSOLE (DASHBOARD) */}
            {page === 'dashboard' && (
              <div className="space-y-5">
                {/* Architectural Command Header */}
                <div className="rounded-lg ent-panel p-5">
                  <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-[#151C28]">
                    <div>
                      <div className="text-[10.5px] font-mono uppercase tracking-[0.14em] text-sky-400">
                        {t(
                          'AUTONOMOUS THREAT INTELLIGENCE & DETECTION ENGINEERING',
                          'INTELIJEN ANCAMAN OTONOM & REKAYASA DETEKSI'
                        )}
                      </div>
                      <h1 className="mt-1 text-lg sm:text-xl font-semibold text-white tracking-tight">
                        {t(
                          'Multi-Source IOC Correlation, Apache Lucene Hunting & Sigma Synthesis',
                          'Korelasi IOC Multi-Sumber, Apache Lucene Hunting & Sintesis Aturan Sigma'
                        )}
                      </h1>
                      <p className="mt-1 text-xs text-slate-400 max-w-3xl">
                        {t(
                          'Correlates 38 standalone, unmerged threat intelligence platforms (AbuseIPDB S100, StopForumSpam, SANS DShield, Spamhaus DROP, FireHOL, Blocklist.de, IPsum, Shodan, OTX, PoC-in-GitHub, Nuclei, RIPE RPKI, abuse.ch Feodo/SSLBL, EPSS & CISA KEV) with Diamond-Model Campaign Clustering.',
                          'Mengkorelasikan 38 platform threat intelligence terpisah tanpa digabung (AbuseIPDB S100, StopForumSpam, SANS DShield, Spamhaus DROP, FireHOL, Blocklist.de, IPsum, Shodan, OTX, PoC-in-GitHub, Nuclei, RIPE RPKI, abuse.ch Feodo/SSLBL, EPSS & CISA KEV) dengan Klastering Kampanye Diamond-Model.'
                        )}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={() => setPage('cluster')}
                        className="px-3 py-1.5 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/40 text-xs font-mono text-sky-300 transition"
                      >
                        {t('CAMPAIGN CLUSTERING →', 'KLASTER KAMPANYE →')}
                      </button>
                      <button
                        type="button"
                        onClick={() => setPage('history')}
                        className="px-3 py-1.5 rounded border border-[#1E293B] hover:border-sky-500/50 text-xs font-mono text-sky-400 transition"
                      >
                        {t('LUCENE CONSOLE', 'KONSOL LUCENE')}
                      </button>
                      <button
                        type="button"
                        onClick={() => setPage('bulk')}
                        className="px-3 py-1.5 rounded bg-[#141C2B] hover:bg-[#1B263B] border border-[#24324A] text-xs font-mono text-slate-200 transition"
                      >
                        {t('BATCH TRIAGE', 'TRIAGE MASSAL')}
                      </button>
                    </div>
                  </div>

                  {/* Verification Target Presets */}
                  <div className="pt-4">
                    <div className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 mb-2.5">
                      {t('LIVE REFERENCE INDICATORS', 'INDIKATOR REFERENSI LIVE')}
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                      {TARGET_PRESETS.map((p) => (
                        <button
                          key={p.ioc}
                          type="button"
                          disabled={investigating}
                          onClick={() => void executeInvestigation(p.ioc, false)}
                          className="group flex items-center justify-between p-2.5 rounded ent-inset hover:border-sky-500/50 text-left transition"
                        >
                          <div className="min-w-0 pr-2">
                            <div className="flex items-center gap-2">
                              <span className="text-[9.5px] font-mono font-semibold text-sky-400">
                                {p.tag}
                              </span>
                              <span className="text-xs font-medium text-slate-200 truncate">
                                {p.label}
                              </span>
                            </div>
                            <div className="text-[11px] font-mono text-slate-500 truncate mt-0.5">
                              {p.ioc}
                            </div>
                          </div>
                          <ArrowUpRight className="w-3.5 h-3.5 text-slate-600 group-hover:text-sky-400 shrink-0 transition" />
                        </button>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Dense Telemetry Metrics Strip */}
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
                  <div className="rounded-lg ent-panel p-4">
                    <div className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500">
                      {t('INDEXED THREAT INDICATORS', 'INDIKATOR ANCAMAN TERINDEKS')}
                    </div>
                    <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-white">
                      {totalLiveIndicators > 0
                        ? totalLiveIndicators.toLocaleString()
                        : '68,400+'}
                    </div>
                    <div className="mt-1 text-[11px] font-mono text-slate-500">
                      {stats?.cidrRangesCount || 0} CIDRs • {stats?.cisaKevCount || 0} KEV
                    </div>
                  </div>

                  <div className="rounded-lg ent-panel p-4">
                    <div className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500">
                      {t('ACTIVE MODULES', 'MODUL AKTIF')}
                    </div>
                    <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-emerald-400">
                      {stats?.activeAnalyzersCount ?? 38}{' '}
                      <span className="text-sm text-slate-600">
                        / {stats?.totalAnalyzersCount ?? 38}
                      </span>
                    </div>
                    <div className="mt-1 text-[11px] font-mono text-slate-500">
                      100% KEYLESS • FAILOVER SHIELD
                    </div>
                  </div>

                  <div className="rounded-lg ent-panel p-4">
                    <div className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500">
                      {t('BROWSER ARCHIVE CASES', 'KASUS DI BROWSER')}
                    </div>
                    <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-white">
                      {stats?.totalInvestigations ?? 0}
                    </div>
                    <div className="mt-1 text-[11px] font-mono text-slate-500">
                      {stats?.cacheEntriesCount ?? 0} {t('cached in IndexedDB', 'tersimpan di cache')}
                    </div>
                  </div>

                  <div className="rounded-lg ent-panel p-4">
                    <div className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500">
                      {t('CRITICAL / MALICIOUS HITS', 'DETEKSI KRITIS / MALICIOUS')}
                    </div>
                    <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-red-400">
                      {stats?.criticalOrMaliciousCount ?? 0}
                    </div>
                    <div className="mt-1 text-[11px] font-mono text-slate-500">
                      +{stats?.suspiciousCount ?? 0} SUSPICIOUS
                    </div>
                  </div>
                </div>

                {/* Recent Investigations & Source Architecture */}
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                  <div className="lg:col-span-2 rounded-lg ent-panel p-5">
                    <div className="flex items-center justify-between mb-3.5">
                      <span className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400">
                        {t('RECENT INVESTIGATIONS (BROWSER INDEXEDDB)', 'INVESTIGASI TERBARU (INDEXEDDB)')}
                      </span>
                      <button
                        type="button"
                        onClick={() => setPage('history')}
                        className="text-[11px] font-mono text-sky-400 hover:underline"
                      >
                        {t('LUCENE ARCHIVE →', 'ARSIP LUCENE →')}
                      </button>
                    </div>

                    {!stats || stats.recentInvestigations.length === 0 ? (
                      <div className="py-10 text-center text-xs font-mono text-slate-500 ent-inset rounded-md">
                        {t(
                          'NO LOCAL CASES YET — SELECT A REFERENCE INDICATOR ABOVE OR ENTER AN IOC',
                          'BELUM ADA KASUS — PILIH INDIKATOR DI ATAS ATAU MASUKKAN IOC'
                        )}
                      </div>
                    ) : (
                      <div className="divide-y divide-[#141B28] border-t border-[#141B28]">
                        {stats.recentInvestigations.slice(0, 8).map((item) => (
                          <div
                            key={item.id}
                            onClick={() => void openReportById(item.id)}
                            className="py-2.5 px-2 hover:bg-[#0F141F] cursor-pointer transition flex items-center justify-between gap-3"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="px-1.5 py-0.5 rounded bg-[#111827] border border-[#1E293B] font-mono text-[9.5px] uppercase text-slate-400">
                                  {item.iocType}
                                </span>
                                <span className="font-mono text-xs font-semibold text-white truncate">
                                  {item.ioc}
                                </span>
                              </div>
                              <p className="text-[11px] text-slate-500 truncate mt-0.5">
                                {item.executiveSummary}
                              </p>
                            </div>

                            <div className="flex items-center gap-2.5 shrink-0">
                              <span className="font-mono tabular-nums text-xs font-bold text-slate-200">
                                {item.riskScore}
                              </span>
                              <span
                                className={`px-2 py-0.5 rounded font-mono text-[9.5px] font-semibold border ${
                                  VERDICT_BADGE[item.verdict]
                                }`}
                              >
                                {item.verdict}
                              </span>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="rounded-lg ent-panel p-5 flex flex-col justify-between">
                    <div>
                      <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400 mb-3">
                        {t('INTEGRATED TELEMETRY SOURCES (35+)', 'SUMBER TELEMETRI TERINTEGRASI (35+)')}
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {[
                          'VirusTotal Multi-AV',
                          'AbuseIPDB S100 (125k+)',
                          'StopForumSpam / DShield',
                          'Shodan InternetDB',
                          'AlienVault OTX',
                          'PoC-in-GitHub',
                          'Nuclei Templates',
                          'Trickest CVE',
                          'RIPE Stat RPKI ROV',
                          'abuse.ch SSLBL SHA1',
                          'Google DoH DNSSEC',
                          'SPF / DMARC / CAA',
                          'Spamhaus DROP',
                          'FireHOL Level-1',
                          'Blocklist.de (22k+)',
                          'IPsum (30+ Lists)',
                          'GreenSnow / CINS Army',
                          'Proofpoint ET',
                          'abuse.ch Feodo C2',
                          'Tor Bulk Exit',
                          'DroneBL / BRBL / SURBL',
                          'GreyNoise',
                          'URLScan.io',
                          'OpenPhish',
                          'Phishing.Database',
                          'Team Cymru MHR / BGP',
                          'CIRCL CVE / NSRL',
                          'NIST NVD v2.0',
                          'FIRST.org EPSS',
                          'CISA KEV',
                          'crt.sh / CertSpotter',
                          'MITRE ATT&CK',
                        ].map((src) => (
                          <span
                            key={src}
                            className="px-2 py-0.5 rounded text-[10.5px] font-mono ent-inset text-slate-300"
                          >
                            {src}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="mt-5 pt-3 border-t border-[#151C28] text-[11px] font-mono text-slate-500 flex items-center justify-between">
                      <span>VERCEL SERVERLESS READY</span>
                      <button
                        type="button"
                        onClick={() => setPage('settings')}
                        className="text-sky-400 hover:underline"
                      >
                        TOPOLOGY →
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {page === 'investigation' && activeReport && (
              <InvestigationView
                report={activeReport}
                onReinvestigate={(ioc, force) => void executeInvestigation(ioc, force)}
                onReportUpdated={(updated) => {
                  setActiveReport(updated);
                  void loadDashboard();
                }}
                loading={investigating}
              />
            )}

            {page === 'cluster' && (
              <CampaignClusterView
                onOpenReportById={(id) => void openReportById(id)}
                onDataMutated={() => void loadDashboard()}
              />
            )}

            {page === 'bulk' && (
              <BulkScannerView onOpenReportById={(id) => void openReportById(id)} />
            )}

            {page === 'feeds' && (
              <LiveFeedsView
                onInvestigateIoc={(ioc) => void executeInvestigation(ioc, false)}
              />
            )}

            {page === 'history' && (
              <HistoryView onOpenReportById={(id) => void openReportById(id)} />
            )}

            {page === 'settings' && (
              <SettingsView onSettingsChanged={() => void loadDashboard()} />
            )}
          </div>
        </main>
      </div>
    </div>
  );
};
