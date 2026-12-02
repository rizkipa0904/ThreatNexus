import React, { useState } from 'react';
import {
  Copy,
  Check,
  RefreshCw,
  Download,
  FileText,
  Printer,
  Star,
  Globe,
  Server,
  Cpu,
  Bug,
  Network,
  Terminal,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Clock,
  Layers,
  Crosshair,
  SearchCode,
  ShieldCheck,
  Activity,
} from 'lucide-react';
import {
  AnalyzerResult,
  InvestigationReport,
  TLPLevel,
} from '../../shared/types';
import { RiskGauge } from './RiskGauge';
import { ThreatGraph } from './ThreatGraph';
import { api } from '../api';
import {
  downloadMarkdownReportClient,
  downloadStixBundleClient,
  downloadTextFile,
} from '../exporters';
import { useI18n } from '../i18n';

interface InvestigationViewProps {
  report: InvestigationReport;
  onReinvestigate: (ioc: string, forceRefresh: boolean) => void;
  onReportUpdated: (updated: InvestigationReport) => void;
  loading?: boolean;
}

type WorkbenchTab =
  | 'overview'
  | 'hunting'
  | 'analyzers'
  | 'graph'
  | 'mitre'
  | 'vulns';

const TLP_STYLES: Record<TLPLevel, string> = {
  'TLP:CLEAR': 'bg-slate-800/80 text-slate-200 border-slate-600',
  'TLP:GREEN': 'bg-emerald-500/10 text-emerald-400 border-emerald-500/35',
  'TLP:AMBER': 'bg-amber-500/10 text-amber-400 border-amber-500/35',
  'TLP:RED': 'bg-red-500/10 text-red-400 border-red-500/35',
};

const MITRE_KILL_CHAIN = [
  'Reconnaissance',
  'Resource Development',
  'Initial Access',
  'Execution',
  'Credential Access',
  'Lateral Movement',
  'Command and Control',
  'Impact',
];

export const InvestigationView: React.FC<InvestigationViewProps> = ({
  report,
  onReinvestigate,
  onReportUpdated,
  loading = false,
}) => {
  const { t } = useI18n();
  const [activeTab, setActiveTab] = useState<WorkbenchTab>('overview');
  const [showDefanged, setShowDefanged] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [analyzerFilter, setAnalyzerFilter] = useState<'all' | 'alerts' | 'active'>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [expandedRawId, setExpandedRawId] = useState<string | null>(null);

  const copyText = (key: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const handleTlpChange = async (tlp: TLPLevel) => {
    const updated = await api.updateInvestigation(report.id, { tlp });
    onReportUpdated(updated);
  };

  const handleToggleStar = async () => {
    const updated = await api.updateInvestigation(report.id, {
      starred: !report.starred,
    });
    onReportUpdated(updated);
  };

  const alertAnalyzersCount = report.analyzers.filter(
    (a) => a.status === 'malicious' || a.status === 'suspicious'
  ).length;
  const activeAnalyzersCount = report.analyzers.filter((a) =>
    ['malicious', 'suspicious', 'clean', 'benign', 'info', 'not_found'].includes(a.status)
  ).length;

  const STATUS_SORT_ORDER: Record<AnalyzerResult['status'], number> = {
    malicious: 0,
    suspicious: 1,
    benign: 2,
    info: 3,
    clean: 4,
    not_found: 5,
    error: 6,
    not_applicable: 7,
  };

  const filteredAnalyzers = report.analyzers
    .filter((a) => {
      if (categoryFilter !== 'ALL' && a.category !== categoryFilter) return false;
      if (analyzerFilter === 'alerts') {
        return a.status === 'malicious' || a.status === 'suspicious';
      }
      if (analyzerFilter === 'active') {
        return ['malicious', 'suspicious', 'clean', 'benign', 'info', 'not_found'].includes(
          a.status
        );
      }
      return true;
    })
    .sort((a, b) => {
      const ordDiff = (STATUS_SORT_ORDER[a.status] ?? 9) - (STATUS_SORT_ORDER[b.status] ?? 9);
      if (ordDiff !== 0) return ordDiff;
      return (b.moduleScore || 0) - (a.moduleScore || 0);
    });

  const kevCount = report.vulnerabilities.filter((v) => v.inCisaKev).length;
  const luceneCount = report.responsePlaybook.luceneQueries?.length || 0;

  return (
    <div className="space-y-5">
      {/* Control Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 ent-panel rounded-lg px-4 py-2.5 no-print">
        <div className="flex flex-wrap items-center gap-2">
          <span className="px-2 py-0.5 rounded text-[11px] font-mono font-semibold uppercase bg-sky-500/10 text-sky-400 border border-sky-500/25">
            {report.iocType}
          </span>

          <select
            value={report.tlp}
            onChange={(e) => handleTlpChange(e.target.value as TLPLevel)}
            className={`px-2 py-0.5 rounded text-[11px] font-mono font-semibold border cursor-pointer focus:outline-none ${
              TLP_STYLES[report.tlp]
            }`}
          >
            <option value="TLP:CLEAR">TLP:CLEAR</option>
            <option value="TLP:GREEN">TLP:GREEN</option>
            <option value="TLP:AMBER">TLP:AMBER</option>
            <option value="TLP:RED">TLP:RED</option>
          </select>

          <button
            type="button"
            onClick={() => setShowDefanged((v) => !v)}
            className="px-2.5 py-1 rounded text-[11px] font-mono border border-[#1E293B] hover:border-slate-500 text-slate-300 transition"
          >
            {showDefanged ? t('RAW IOC', 'IOC ASLI') : 'DEFANG [.]'}
          </button>

          <span className="text-[11px] font-mono tabular-nums text-slate-500 flex items-center gap-1.5 ml-1">
            <Clock className="w-3.5 h-3.5" />
            {report.durationMs}ms • {report.playbook.toUpperCase()}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={handleToggleStar}
            className={`p-1.5 rounded border transition ${
              report.starred
                ? 'bg-amber-500/10 border-amber-500/35 text-amber-400'
                : 'border-[#1E293B] text-slate-400 hover:text-amber-400'
            }`}
            title={t('Bookmark Case', 'Tandai Kasus')}
          >
            <Star className={`w-3.5 h-3.5 ${report.starred ? 'fill-amber-400' : ''}`} />
          </button>

          <button
            type="button"
            disabled={loading}
            onClick={() => onReinvestigate(report.ioc, true)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#1E293B] hover:border-slate-500 text-xs font-medium text-slate-200 transition disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            {t('Force Rescan', 'Pindai Ulang')}
          </button>

          <button
            type="button"
            onClick={() => downloadStixBundleClient(report)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#1E293B] hover:border-slate-500 text-xs font-medium text-slate-200 transition"
          >
            <Download className="w-3.5 h-3.5 text-sky-400" />
            STIX 2.1
          </button>

          <button
            type="button"
            onClick={() => downloadMarkdownReportClient(report)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#1E293B] hover:border-slate-500 text-xs font-medium text-slate-200 transition"
          >
            <FileText className="w-3.5 h-3.5 text-slate-400" />
            MD
          </button>

          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded bg-slate-100 hover:bg-white text-slate-950 text-xs font-semibold transition"
          >
            <Printer className="w-3.5 h-3.5" />
            PDF
          </button>
        </div>
      </div>

      {/* Executive Telemetry Summary Panel */}
      <div className="rounded-lg ent-panel p-5">
        <div className="flex flex-col lg:flex-row gap-5 items-stretch">
          <RiskGauge score={report.riskScore} verdict={report.verdict} />

          <div className="flex-1 flex flex-col justify-between space-y-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-lg sm:text-xl font-bold font-mono break-all text-white">
                  {showDefanged ? report.defangedIoc : report.ioc}
                </h2>
                <button
                  type="button"
                  onClick={() =>
                    copyText('main-ioc', showDefanged ? report.defangedIoc : report.ioc)
                  }
                  className="p-1.5 rounded bg-[#111622] hover:bg-[#192132] border border-[#1E293B] text-slate-400 hover:text-white transition no-print"
                >
                  {copiedKey === 'main-ioc' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              </div>

              <p className="mt-3 text-xs sm:text-sm leading-relaxed text-slate-300 ent-inset rounded-md p-3.5">
                {report.executiveSummary}
              </p>
            </div>

            {(report.malwareFamilies.length > 0 ||
              report.threatActors.length > 0 ||
              report.tags.length > 0) && (
              <div className="flex flex-wrap items-center gap-1.5">
                {report.malwareFamilies.map((fam) => (
                  <span
                    key={fam}
                    className="px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-red-500/10 text-red-400 border border-red-500/30"
                  >
                    MALWARE:{fam}
                  </span>
                ))}
                {report.threatActors.map((actor) => (
                  <span
                    key={actor}
                    className="px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-amber-500/10 text-amber-300 border border-amber-500/30"
                  >
                    ACTOR:{actor}
                  </span>
                ))}
                {report.tags.slice(0, 10).map((tag) => (
                  <span
                    key={tag}
                    className="px-2 py-0.5 rounded text-[10.5px] font-mono bg-[#111622] text-slate-400 border border-[#1C2436]"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            )}

            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
              <div className="p-2.5 rounded-md ent-inset">
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
                  {t('PRIMARY IP / GEO', 'IP UTAMA / NEGARA')}
                </div>
                <div className="text-xs font-mono font-semibold text-slate-100 mt-1 truncate">
                  {report.infrastructure.primaryIp || '—'}{' '}
                  {report.infrastructure.country ? `[${report.infrastructure.country}]` : ''}
                </div>
              </div>

              <div className="p-2.5 rounded-md ent-inset">
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
                  ASN / BGP
                </div>
                <div className="text-xs font-mono font-semibold text-slate-100 mt-1 truncate">
                  {report.infrastructure.asn || report.infrastructure.org || '—'}
                </div>
              </div>

              <div className="p-2.5 rounded-md ent-inset">
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
                  {t('DETECTIONS', 'DETEKSI')}
                </div>
                <div className="text-xs font-mono tabular-nums font-semibold mt-1">
                  <span className={alertAnalyzersCount > 0 ? 'text-red-400' : 'text-emerald-400'}>
                    {alertAnalyzersCount} HIT
                  </span>{' '}
                  <span className="text-slate-500">/ {activeAnalyzersCount} RUN</span>
                </div>
              </div>

              <div className="p-2.5 rounded-md ent-inset">
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
                  OPEN PORTS
                </div>
                <div className="text-xs font-mono tabular-nums font-semibold text-slate-100 mt-1 truncate">
                  {report.infrastructure.openPorts.length > 0
                    ? report.infrastructure.openPorts.slice(0, 5).join(', ')
                    : 'NONE'}
                </div>
              </div>

              <div className="p-2.5 rounded-md ent-inset">
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
                  CISA KEV / CVE
                </div>
                <div className="text-xs font-mono tabular-nums font-semibold mt-1">
                  <span className={kevCount > 0 ? 'text-red-400' : 'text-slate-200'}>
                    {kevCount} KEV
                  </span>{' '}
                  <span className="text-slate-500">/ {report.vulnerabilities.length} CVE</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Precision Enterprise Workbench Tabs */}
      <div className="flex flex-wrap items-center gap-1 border-b border-[#1A2232] pb-2 no-print">
        {[
          {
            id: 'overview',
            label: t('Score Attribution & Infra', 'Atribusi Skor & Infrastruktur'),
            icon: Activity,
          },
          {
            id: 'hunting',
            label: `${t('Lucene Hunting & Rules', 'Lucene Hunting & Aturan')} (${luceneCount})`,
            icon: SearchCode,
          },
          {
            id: 'analyzers',
            label: `${t('Telemetry Matrix', 'Matriks Telemetri')} (${activeAnalyzersCount}/${report.analyzers.length})`,
            icon: Layers,
          },
          {
            id: 'graph',
            label: `${t('Link Graph', 'Graf Relasi')} (${report.graph.nodes.length})`,
            icon: Network,
          },
          {
            id: 'mitre',
            label: `MITRE ATT&CK (${report.mitreAttack.length})`,
            icon: Cpu,
          },
          {
            id: 'vulns',
            label: `CVE / EPSS / KEV (${report.vulnerabilities.length})`,
            icon: Bug,
          },
        ].map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id as WorkbenchTab)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium transition ${
                active
                  ? 'bg-[#161F30] text-white border border-[#2A3954]'
                  : 'text-slate-400 hover:bg-[#0F141F] hover:text-slate-200 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5 text-sky-400" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: SCORE ATTRIBUTION, RECOMMENDED CONTAINMENT & INFRASTRUCTURE (No Analyst Notes!) */}
      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <div className="lg:col-span-2 space-y-5">
            <div className="rounded-lg ent-panel p-5">
              <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400 mb-3.5">
                {t('WEIGHTED THREAT SCORE ATTRIBUTION', 'ATRIBUSI BOBOT SKOR ANCAMAN')}
              </div>

              {report.riskFactors.length === 0 ? (
                <div className="flex items-center gap-2.5 text-xs text-emerald-400 bg-emerald-500/5 border border-emerald-500/20 rounded-md p-3">
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                  {t(
                    `Zero risk penalty signals across all ${report.analyzers.length} intelligence modules.`,
                    `Nol sinyal penalti risiko di seluruh ${report.analyzers.length} modul intelijen.`
                  )}
                </div>
              ) : (
                <div className="space-y-2">
                  {report.riskFactors.map((rf) => {
                    const isPositive = rf.points > 0;
                    return (
                      <div
                        key={rf.id}
                        className="flex items-start justify-between gap-3 p-3 rounded-md ent-inset"
                      >
                        <div>
                          <div className="text-xs font-semibold text-slate-100">
                            {rf.source} <span className="text-slate-500">—</span> {rf.label}
                          </div>
                          <p className="text-xs text-slate-400 mt-0.5">{rf.detail}</p>
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded font-mono tabular-nums text-xs font-semibold shrink-0 border ${
                            isPositive
                              ? rf.points >= 35
                                ? 'bg-red-500/10 text-red-400 border-red-500/30'
                                : 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                              : 'bg-sky-500/10 text-sky-400 border-sky-500/30'
                          }`}
                        >
                          {isPositive ? `+${rf.points}` : rf.points}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="rounded-lg ent-panel p-5">
              <div className="flex items-center justify-between mb-3">
                <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400">
                  {t('CONTAINMENT & RESPONSE PROTOCOL', 'PROTOKOL KONTAINMEN & RESPONS')}
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab('hunting')}
                  className="text-[11px] font-mono text-sky-400 hover:underline"
                >
                  {t('Open Lucene & Sigma Engineering →', 'Buka Lucene & Sigma →')}
                </button>
              </div>
              <ul className="space-y-2">
                {report.responsePlaybook.recommendedActions.map((act, i) => (
                  <li
                    key={i}
                    className="flex items-start gap-2.5 text-xs text-slate-300 ent-inset rounded-md p-3"
                  >
                    <span className="font-mono text-[11px] text-sky-400 font-semibold shrink-0">
                      0{i + 1}
                    </span>
                    <span>{act}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          <div className="rounded-lg ent-panel p-5 h-fit">
            <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400 flex items-center gap-2 mb-4">
              <Globe className="w-3.5 h-3.5 text-sky-400" />
              {t('INFRASTRUCTURE & BGP TELEMETRY', 'TELEMETRI INFRASTRUKTUR & BGP')}
            </div>

            <dl className="space-y-2 text-xs">
              <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                <dt className="text-slate-500">{t('Resolved IPs', 'Alamat IP')}</dt>
                <dd className="font-mono text-right text-slate-200">
                  {report.infrastructure.ipAddresses.length
                    ? report.infrastructure.ipAddresses.slice(0, 3).join(', ')
                    : '—'}
                </dd>
              </div>
              <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                <dt className="text-slate-500">{t('Autonomous System', 'Sistem Otonom')}</dt>
                <dd className="font-mono text-right text-slate-200 max-w-[190px] truncate">
                  {[report.infrastructure.asn, report.infrastructure.org]
                    .filter(Boolean)
                    .join(' ') || '—'}
                </dd>
              </div>
              {report.infrastructure.bgpPrefix && (
                <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                  <dt className="text-slate-500">BGP Route Prefix</dt>
                  <dd className="font-mono text-right text-sky-400">
                    {report.infrastructure.bgpPrefix}
                  </dd>
                </div>
              )}
              {report.infrastructure.rpkiStatus && (
                <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                  <dt className="text-slate-500">RPKI BGP ROV</dt>
                  <dd
                    className={`font-mono font-semibold text-right ${
                      report.infrastructure.rpkiStatus === 'valid'
                        ? 'text-emerald-400'
                        : report.infrastructure.rpkiStatus === 'invalid'
                        ? 'text-red-400'
                        : 'text-amber-400'
                    }`}
                  >
                    {report.infrastructure.rpkiStatus === 'invalid'
                      ? 'INVALID (HIJACK RISK)'
                      : report.infrastructure.rpkiStatus.toUpperCase()}
                  </dd>
                </div>
              )}
              {report.infrastructure.abuseContactEmail && (
                <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                  <dt className="text-slate-500">ASN Abuse Contact</dt>
                  <dd className="font-mono text-right text-slate-300 max-w-[185px] truncate" title={report.infrastructure.abuseContactEmail}>
                    {report.infrastructure.abuseContactEmail}
                  </dd>
                </div>
              )}
              <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                <dt className="text-slate-500">{t('Geolocation', 'Geolokasi')}</dt>
                <dd className="text-right text-slate-200">
                  {[
                    report.infrastructure.city,
                    report.infrastructure.region,
                    report.infrastructure.country,
                  ]
                    .filter(Boolean)
                    .join(', ') || '—'}
                </dd>
              </div>
              {report.infrastructure.registrar && (
                <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                  <dt className="text-slate-500">Registrar</dt>
                  <dd className="text-right text-slate-200">
                    {report.infrastructure.registrar}
                  </dd>
                </div>
              )}
              {report.infrastructure.domainAgeDays !== null &&
                report.infrastructure.domainAgeDays !== undefined && (
                  <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                    <dt className="text-slate-500">{t('Domain Age', 'Umur Domain')}</dt>
                    <dd
                      className={`font-mono font-semibold ${
                        report.infrastructure.domainAgeDays <= 30
                          ? 'text-red-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {report.infrastructure.domainAgeDays}d (
                      {report.infrastructure.registeredDate || '—'})
                    </dd>
                  </div>
                )}
              {report.infrastructure.nameservers?.length > 0 && (
                <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                  <dt className="text-slate-500">Nameservers</dt>
                  <dd className="font-mono text-right text-slate-300 max-w-[185px] truncate" title={report.infrastructure.nameservers.join(', ')}>
                    {report.infrastructure.nameservers.slice(0, 2).join(', ')}
                  </dd>
                </div>
              )}
              {report.infrastructure.tlsIssuer && (
                <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                  <dt className="text-slate-500">X.509 Issuer</dt>
                  <dd className="text-right text-slate-200 max-w-[180px] truncate">
                    {report.infrastructure.tlsIssuer}
                    {report.infrastructure.tlsSelfSigned ? ' (Self-Signed)' : ''}
                  </dd>
                </div>
              )}
              {report.infrastructure.tlsSha1 && (
                <div className="flex justify-between items-center py-1.5 border-b border-[#151C28]">
                  <dt className="text-slate-500">TLS SHA1 / SSLBL</dt>
                  <dd className="font-mono text-right flex items-center gap-1.5">
                    <span
                      className={
                        report.infrastructure.tlsSslblMatch
                          ? 'text-red-400 font-bold'
                          : 'text-emerald-400'
                      }
                      title={report.infrastructure.tlsSha1}
                    >
                      {report.infrastructure.tlsSslblMatch
                        ? `SSLBL: ${report.infrastructure.tlsSslblMatch.reason}`
                        : `${report.infrastructure.tlsSha1.slice(0, 14)}…`}
                    </span>
                    <button
                      type="button"
                      onClick={() => copyText('tls-sha1', report.infrastructure.tlsSha1!)}
                      className="text-slate-500 hover:text-white"
                      title="Copy full TLS SHA1"
                    >
                      {copiedKey === 'tls-sha1' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    </button>
                  </dd>
                </div>
              )}
              <div className="flex justify-between py-1.5 border-b border-[#151C28]">
                <dt className="text-slate-500">Tor Exit Node</dt>
                <dd
                  className={`font-mono font-semibold ${
                    report.infrastructure.isTor ? 'text-red-400' : 'text-slate-500'
                  }`}
                >
                  {report.infrastructure.isTor ? 'ACTIVE' : 'FALSE'}
                </dd>
              </div>
            </dl>

            {/* Domain Email & DNS Security Posture Sub-Card */}
            {report.infrastructure.emailPosture && (
              <div className="mt-4 pt-4 border-t border-[#151C28] space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                    {t('EMAIL & DNS SECURITY POSTURE', 'POSTUR KEAMANAN EMAIL & DNS')}
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded font-mono text-xs font-bold border ${
                      report.infrastructure.emailPosture.grade === 'A+' ||
                      report.infrastructure.emailPosture.grade === 'A'
                        ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/35'
                        : report.infrastructure.emailPosture.grade === 'B' ||
                          report.infrastructure.emailPosture.grade === 'C'
                        ? 'bg-amber-500/15 text-amber-300 border-amber-500/35'
                        : 'bg-red-500/15 text-red-400 border-red-500/35'
                    }`}
                  >
                    GRADE {report.infrastructure.emailPosture.grade}
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-1.5 text-[10.5px] font-mono">
                  <div className="p-2 rounded ent-inset">
                    <div className="text-slate-500 text-[9px]">DMARC</div>
                    <div
                      className={
                        report.infrastructure.emailPosture.dmarcPolicy === 'reject'
                          ? 'text-emerald-400 font-semibold'
                          : report.infrastructure.emailPosture.dmarcPolicy === 'quarantine'
                          ? 'text-amber-300 font-semibold'
                          : 'text-red-400 font-semibold'
                      }
                    >
                      {(report.infrastructure.emailPosture.dmarcPolicy || 'missing').toUpperCase()}
                    </div>
                  </div>
                  <div className="p-2 rounded ent-inset">
                    <div className="text-slate-500 text-[9px]">SPF POLICY</div>
                    <div
                      className={
                        report.infrastructure.emailPosture.spfPolicy === 'hardfail (-all)'
                          ? 'text-emerald-400 font-semibold'
                          : report.infrastructure.emailPosture.spfPolicy === 'pass-all (+all)'
                          ? 'text-red-400 font-semibold'
                          : 'text-amber-300 font-semibold'
                      }
                    >
                      {report.infrastructure.emailPosture.spfPolicy || 'missing'}
                    </div>
                  </div>
                  <div className="p-2 rounded ent-inset">
                    <div className="text-slate-500 text-[9px]">DNSSEC (AD)</div>
                    <div
                      className={
                        report.infrastructure.emailPosture.dnssecValid
                          ? 'text-emerald-400 font-semibold'
                          : 'text-slate-400'
                      }
                    >
                      {report.infrastructure.emailPosture.dnssecValid ? 'SIGNED VALID' : 'UNSIGNED'}
                    </div>
                  </div>
                  <div className="p-2 rounded ent-inset">
                    <div className="text-slate-500 text-[9px]">SPOOFING RISK</div>
                    <div
                      className={
                        report.infrastructure.emailPosture.spoofingRisk === 'LOW'
                          ? 'text-emerald-400 font-semibold'
                          : report.infrastructure.emailPosture.spoofingRisk === 'MEDIUM'
                          ? 'text-amber-300 font-semibold'
                          : 'text-red-400 font-semibold'
                      }
                    >
                      {report.infrastructure.emailPosture.spoofingRisk}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap gap-1 text-[9.5px] font-mono">
                  <span className={`px-1.5 py-0.5 rounded border ${report.infrastructure.emailPosture.caaRecords.length ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' : 'bg-[#0B0F18] text-slate-500 border-[#1A2232]'}`}>
                    CAA: {report.infrastructure.emailPosture.caaRecords.length}
                  </span>
                  <span className={`px-1.5 py-0.5 rounded border ${report.infrastructure.emailPosture.hasMtaSts ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' : 'bg-[#0B0F18] text-slate-500 border-[#1A2232]'}`}>
                    MTA-STS: {report.infrastructure.emailPosture.hasMtaSts ? 'YES' : 'NO'}
                  </span>
                  <span className={`px-1.5 py-0.5 rounded border ${report.infrastructure.emailPosture.hasBimi ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30' : 'bg-[#0B0F18] text-slate-500 border-[#1A2232]'}`}>
                    BIMI: {report.infrastructure.emailPosture.hasBimi ? 'YES' : 'NO'}
                  </span>
                </div>

                {report.infrastructure.emailPosture.findings.length > 0 && (
                  <ul className="space-y-1 text-[11px] text-slate-400">
                    {report.infrastructure.emailPosture.findings.slice(0, 3).map((f, i) => (
                      <li key={i} className="leading-snug">• {f}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {report.infrastructure.openPorts.length > 0 && (
              <div className="mt-4">
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500 mb-2">
                  EXPOSED TCP SERVICES
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {report.infrastructure.openPorts.map((port) => (
                    <span
                      key={port}
                      className="px-2 py-0.5 rounded font-mono text-[11px] bg-[#111827] text-sky-400 border border-[#1E293B]"
                    >
                      {port}/TCP
                    </span>
                  ))}
                </div>
              </div>
            )}

            {report.infrastructure.subdomains.length > 0 && (
              <div className="mt-4">
                <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500 mb-2">
                  {t('DISCOVERED SUBDOMAINS (CLICK TO PIVOT)', 'SUBDOMAIN CT (KLIK PIVOT)')}
                </div>
                <div className="flex flex-wrap gap-1 max-h-36 overflow-y-auto">
                  {report.infrastructure.subdomains.slice(0, 14).map((sub) => (
                    <button
                      key={sub}
                      type="button"
                      onClick={() => onReinvestigate(sub, false)}
                      className="px-2 py-0.5 rounded font-mono text-[10.5px] ent-inset hover:border-sky-500/50 text-slate-300 transition"
                    >
                      {sub}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: APACHE LUCENE QUERY HUNTING, SIGMA, SURICATA & FIREWALL ENGINEERING */}
      {activeTab === 'hunting' && (
        <div className="space-y-5">
          {/* Apache Lucene Queries Section */}
          <div className="rounded-lg ent-panel p-5">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
              <div>
                <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-sky-400 flex items-center gap-2">
                  <SearchCode className="w-4 h-4" />
                  {t(
                    'APACHE LUCENE THREAT HUNTING QUERIES (OPENSEARCH / ELASTIC / GRAYLOG / KIBANA)',
                    'KUERI THREAT HUNTING APACHE LUCENE (OPENSEARCH / ELASTIC / GRAYLOG / KIBANA)'
                  )}
                </div>
                <p className="text-xs text-slate-400 mt-1">
                  {t(
                    'Ready-to-execute Lucene boolean, wildcard, regex, and range queries tailored to this indicator and its pivoted infrastructure.',
                    'Kueri hunting sintaks Apache Lucene siap pakai untuk IOC ini beserta infrastruktur hasil pivot.'
                  )}
                </p>
              </div>
            </div>

            <div className="space-y-3">
              {(report.responsePlaybook.luceneQueries || []).map((lq) => (
                <div key={lq.id} className="rounded-md ent-inset p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-white">
                        {lq.title}
                      </span>
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#111827] text-slate-400 border border-[#1E293B]">
                        {lq.targetLogSource}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => copyText(lq.id, lq.query)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#141C2B] hover:bg-[#1E293B] border border-[#24324A] text-[11px] font-mono text-sky-300 transition"
                    >
                      {copiedKey === lq.id ? (
                        <>
                          <Check className="w-3 h-3 text-emerald-400" /> COPIED
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" /> COPY LUCENE
                        </>
                      )}
                    </button>
                  </div>
                  <p className="text-[11px] text-slate-500 mb-2">{lq.description}</p>
                  <pre className="p-2.5 rounded bg-[#05070B] border border-[#141B26] text-xs font-mono text-sky-300 whitespace-pre-wrap break-all">
                    {lq.query}
                  </pre>
                </div>
              ))}
            </div>
          </div>

          {/* Sigma YAML & Suricata / YARA Detection Rules */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="rounded-lg ent-panel p-5 flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between mb-3">
                  <span className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-300">
                    SIGMA DETECTION RULE (.YML)
                  </span>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => copyText('sigma', report.responsePlaybook.sigmaRuleYaml)}
                      className="px-2 py-1 rounded border border-[#1E293B] text-[11px] font-mono text-slate-300 hover:text-white inline-flex items-center gap-1"
                    >
                      {copiedKey === 'sigma' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      Copy
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        downloadTextFile(
                          `sigma-${report.iocType}-${report.id.slice(0, 8)}.yml`,
                          report.responsePlaybook.sigmaRuleYaml,
                          'text/yaml;charset=utf-8;'
                        )
                      }
                      className="px-2 py-1 rounded border border-[#1E293B] text-[11px] font-mono text-sky-400 hover:text-sky-300 inline-flex items-center gap-1"
                    >
                      <Download className="w-3 h-3" /> .yml
                    </button>
                  </div>
                </div>
                <pre className="p-3 rounded ent-inset text-[11px] font-mono text-emerald-300/90 whitespace-pre-wrap break-all max-h-72 overflow-auto">
                  {report.responsePlaybook.sigmaRuleYaml}
                </pre>
              </div>
            </div>

            <div className="space-y-5">
              <div className="rounded-lg ent-panel p-5">
                <div className="flex items-center justify-between mb-3">
                  <span className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-300">
                    SURICATA / SNORT NIDS (.RULES)
                  </span>
                  <button
                    type="button"
                    onClick={() => copyText('suricata', report.responsePlaybook.suricataRule)}
                    className="px-2 py-1 rounded border border-[#1E293B] text-[11px] font-mono text-slate-300 hover:text-white inline-flex items-center gap-1"
                  >
                    {copiedKey === 'suricata' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    Copy
                  </button>
                </div>
                <pre className="p-3 rounded ent-inset text-[11px] font-mono text-amber-300/90 whitespace-pre-wrap break-all">
                  {report.responsePlaybook.suricataRule}
                </pre>
              </div>

              {report.responsePlaybook.yaraRule && (
                <div className="rounded-lg ent-panel p-5">
                  <div className="flex items-center justify-between mb-3">
                    <span className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-300">
                      YARA RULE (.YAR)
                    </span>
                    <button
                      type="button"
                      onClick={() => copyText('yara', report.responsePlaybook.yaraRule!)}
                      className="px-2 py-1 rounded border border-[#1E293B] text-[11px] font-mono text-slate-300 hover:text-white inline-flex items-center gap-1"
                    >
                      {copiedKey === 'yara' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      Copy
                    </button>
                  </div>
                  <pre className="p-3 rounded ent-inset text-[11px] font-mono text-slate-200 whitespace-pre-wrap break-all">
                    {report.responsePlaybook.yaraRule}
                  </pre>
                </div>
              )}
            </div>
          </div>

          {/* Perimeter Firewall & Multi-SIEM Queries */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            {report.responsePlaybook.firewallRules.length > 0 && (
              <div className="rounded-lg ent-panel p-5">
                <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400 flex items-center gap-2 mb-3">
                  <Terminal className="w-3.5 h-3.5 text-sky-400" />
                  PERIMETER ENFORCEMENT CLI
                </div>
                <div className="space-y-2.5">
                  {report.responsePlaybook.firewallRules.map((fw, idx) => (
                    <div key={idx} className="rounded ent-inset p-3">
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-[11px] font-mono font-semibold text-slate-300">
                          {fw.platform}
                        </span>
                        <button
                          type="button"
                          onClick={() => copyText(`fw-${idx}`, fw.command)}
                          className="text-[11px] font-mono text-slate-400 hover:text-white inline-flex items-center gap-1"
                        >
                          {copiedKey === `fw-${idx}` ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                          Copy
                        </button>
                      </div>
                      <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-all">
                        {fw.command}
                      </pre>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {report.responsePlaybook.siemQueries.length > 0 && (
              <div className="rounded-lg ent-panel p-5">
                <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400 mb-3">
                  KQL / SPL / WAZUH SIEM QUERIES
                </div>
                <div className="space-y-2.5">
                  {report.responsePlaybook.siemQueries.map((sq, idx) => (
                    <div key={idx} className="rounded ent-inset p-3">
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-[11px] font-mono font-semibold text-slate-300">
                          {sq.platform}
                        </span>
                        <button
                          type="button"
                          onClick={() => copyText(`siem-${idx}`, sq.query)}
                          className="text-[11px] font-mono text-slate-400 hover:text-white inline-flex items-center gap-1"
                        >
                          {copiedKey === `siem-${idx}` ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                          Copy
                        </button>
                      </div>
                      <pre className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap break-all">
                        {sq.query}
                      </pre>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: STANDALONE PER-PLATFORM TELEMETRY MATRIX (ZERO MERGED CARDS) */}
      {activeTab === 'analyzers' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                {
                  id: 'all',
                  label: `${t('ALL PLATFORMS', 'SEMUA PLATFORM')} (${report.analyzers.length})`,
                },
                {
                  id: 'alerts',
                  label: `${t('THREAT HITS', 'DETEKSI ANCAMAN')} (${alertAnalyzersCount})`,
                },
                {
                  id: 'active',
                  label: `${t('EXECUTED', 'DIEKSEKUSI')} (${activeAnalyzersCount})`,
                },
              ].map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setAnalyzerFilter(f.id as 'all' | 'alerts' | 'active')}
                  className={`px-3 py-1 rounded text-[11px] font-mono font-semibold border transition ${
                    analyzerFilter === f.id
                      ? 'bg-sky-500/10 border-sky-500/40 text-sky-300'
                      : 'border-[#1A2232] text-slate-500 hover:text-slate-300'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-1 text-[10.5px] font-mono">
              {[
                { id: 'ALL', label: t('All Categories', 'Semua Kategori') },
                { id: 'Reputation & Blocklists', label: t('Reputation', 'Reputasi') },
                { id: 'Malware, Phishing & C2', label: t('Malware & C2', 'Malware & C2') },
                { id: 'Exposure & Infrastructure', label: t('Infra & DNS', 'Infra & DNS') },
                { id: 'Vulnerability & ATT&CK', label: t('Vuln & ATT&CK', 'Vuln & ATT&CK') },
              ].map((cat) => (
                <button
                  key={cat.id}
                  type="button"
                  onClick={() => setCategoryFilter(cat.id)}
                  className={`px-2 py-1 rounded border transition ${
                    categoryFilter === cat.id
                      ? 'bg-[#152033] border-sky-500/40 text-white'
                      : 'border-[#161E2E] text-slate-500 hover:text-slate-300'
                  }`}
                >
                  {cat.label}
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
            {filteredAnalyzers.map((analyzer) => (
              <AnalyzerCard
                key={analyzer.providerId}
                analyzer={analyzer}
                expanded={expandedRawId === analyzer.providerId}
                onToggleRaw={() =>
                  setExpandedRawId(
                    expandedRawId === analyzer.providerId ? null : analyzer.providerId
                  )
                }
              />
            ))}
          </div>
        </div>
      )}

      {/* TAB 4: GRAPH */}
      {activeTab === 'graph' && (
        <ThreatGraph
          nodes={report.graph.nodes}
          edges={report.graph.edges}
          onPivot={(targetIoc) => onReinvestigate(targetIoc, false)}
        />
      )}

      {/* TAB 5: MITRE ATT&CK */}
      {activeTab === 'mitre' && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
            {MITRE_KILL_CHAIN.map((tactic) => {
              const hits = report.mitreAttack.filter(
                (m) => m.tactic.toLowerCase() === tactic.toLowerCase()
              );
              return (
                <div
                  key={tactic}
                  className={`p-3 rounded-md border ${
                    hits.length > 0
                      ? 'bg-sky-500/10 border-sky-500/35'
                      : 'ent-panel opacity-55'
                  }`}
                >
                  <div className="text-[9.5px] font-mono font-semibold uppercase tracking-wider text-slate-400 truncate">
                    {tactic}
                  </div>
                  <div className="mt-1 text-base font-bold font-mono tabular-nums text-white">
                    {hits.length}
                  </div>
                </div>
              );
            })}
          </div>

          {report.mitreAttack.length === 0 ? (
            <div className="rounded-lg ent-panel p-8 text-center">
              <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
              <h4 className="text-xs font-mono uppercase tracking-wider text-slate-300">
                {t(
                  '0 ADVERSARIAL ATT&CK TECHNIQUES CORRELATED',
                  '0 TEKNIK SERANGAN MITRE ATT&CK TERDETEKSI'
                )}
              </h4>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              {report.mitreAttack.map((m) => (
                <div
                  key={m.techniqueId}
                  className="rounded-lg ent-panel p-4 flex flex-col justify-between space-y-3"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="px-2 py-0.5 rounded font-mono text-[11px] font-semibold bg-sky-500/10 text-sky-300 border border-sky-500/25">
                        {m.techniqueId} • {m.tactic}
                      </span>
                      <span className="text-[10px] font-mono uppercase text-slate-500">
                        {m.source}
                      </span>
                    </div>
                    <h4 className="mt-2 text-sm font-semibold text-white">
                      {m.name}
                    </h4>
                    <p className="mt-1 text-xs text-slate-400">{m.reason}</p>
                  </div>

                  <div className="pt-2.5 border-t border-[#151C28] flex items-end justify-between gap-3">
                    <p className="text-[11px] text-slate-300">
                      <span className="font-mono text-sky-400">DEFENSE:</span>{' '}
                      {m.detectionTip}
                    </p>
                    <a
                      href={m.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="shrink-0 inline-flex items-center gap-1 text-[11px] font-mono text-sky-400 hover:underline"
                    >
                      SPEC <ExternalLink className="w-3 h-3" />
                    </a>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 6: VULNERABILITIES, EPSS & CISA KEV */}
      {activeTab === 'vulns' && (
        <div className="space-y-3">
          {report.vulnerabilities.length === 0 ? (
            <div className="rounded-lg ent-panel p-8 text-center">
              <ShieldCheck className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
              <h4 className="text-xs font-mono uppercase tracking-wider text-slate-300">
                {t('0 CVE VULNERABILITIES INDEXED', '0 KERENTANAN CVE TERDETEKSI')}
              </h4>
            </div>
          ) : (
            report.vulnerabilities.map((vuln) => (
              <div
                key={vuln.cveId}
                className={`rounded-lg border p-4 ${
                  vuln.inCisaKev
                    ? 'bg-[#190A0E] border-red-500/45'
                    : 'ent-panel'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-bold text-white">
                      {vuln.cveId}
                    </span>
                    {vuln.inCisaKev && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-red-500 text-white">
                        CISA KEV EXPLOITED
                      </span>
                    )}
                    {vuln.kevRansomwareUse?.toLowerCase() === 'known' && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30">
                        RANSOMWARE CAMPAIGN
                      </span>
                    )}
                    {vuln.cvssScore !== null && vuln.cvssScore !== undefined && (
                      <span className="px-2 py-0.5 rounded font-mono text-[11px] bg-[#141B29] text-slate-200 border border-[#233047]">
                        CVSS {vuln.cvssScore} ({vuln.severity})
                      </span>
                    )}
                    {vuln.epssScore !== null && vuln.epssScore !== undefined && (
                      <span className="px-2 py-0.5 rounded font-mono text-[11px] bg-sky-500/10 text-sky-300 border border-sky-500/25">
                        EPSS {(vuln.epssScore * 100).toFixed(2)}%
                      </span>
                    )}
                    {vuln.weaponizationLevel && vuln.weaponizationLevel !== 'NONE' && (
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                          vuln.weaponizationLevel === 'WEAPONIZED_WILD'
                            ? 'bg-red-500/20 text-red-300 border-red-500/45'
                            : vuln.weaponizationLevel === 'POC_AND_NUCLEI'
                            ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                            : 'bg-amber-500/15 text-amber-300 border-amber-500/35'
                        }`}
                      >
                        {vuln.weaponizationLevel === 'WEAPONIZED_WILD'
                          ? 'WEAPONIZED IN WILD'
                          : vuln.weaponizationLevel === 'POC_AND_NUCLEI'
                          ? 'POC + NUCLEI READY'
                          : vuln.weaponizationLevel === 'PUBLIC_POC'
                          ? 'PUBLIC POC'
                          : 'NUCLEI TEMPLATE'}
                      </span>
                    )}
                    {vuln.hasExploitDbOrMetasploit && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-red-500/15 text-red-300 border border-red-500/35">
                        EXPLOIT-DB / MSF
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-2">
                    {report.ioc !== vuln.cveId && (
                      <button
                        type="button"
                        onClick={() => onReinvestigate(vuln.cveId, false)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-sky-500/10 text-sky-400 hover:bg-sky-500 hover:text-slate-950 text-[11px] font-mono font-semibold transition"
                      >
                        <Crosshair className="w-3 h-3" /> PIVOT
                      </button>
                    )}
                    <a
                      href={`https://nvd.nist.gov/vuln/detail/${vuln.cveId}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-400 hover:text-white"
                    >
                      NVD <ExternalLink className="w-3 h-3" />
                    </a>
                  </div>
                </div>

                {vuln.kevVulnerabilityName && (
                  <p className="mt-2 text-xs font-semibold text-red-300">
                    {vuln.kevVendor} {vuln.kevProduct} — {vuln.kevVulnerabilityName}
                  </p>
                )}

                <p className="mt-1 text-xs text-slate-400 leading-relaxed">
                  {vuln.summary}
                </p>

                {/* Public Exploit PoC & Nuclei Scanner Template Evidence */}
                {((vuln.pocCount || 0) > 0 || vuln.nucleiTemplate) && (
                  <div className="mt-3 pt-3 border-t border-[#1D273A] space-y-2.5">
                    {vuln.nucleiTemplate && (
                      <div className="p-2.5 rounded bg-[#0A111D] border border-sky-500/30 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/30 text-[10px] font-bold">
                            NUCLEI [{vuln.nucleiTemplate.protocol.toUpperCase()} · {vuln.nucleiTemplate.severity}]
                          </span>
                          <span className="text-slate-200 font-semibold">
                            {vuln.nucleiTemplate.name}
                          </span>
                        </div>
                        <a
                          href={vuln.nucleiTemplate.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] text-sky-400 hover:underline shrink-0"
                        >
                          VIEW YAML TEMPLATE <ExternalLink className="w-3 h-3" />
                        </a>
                      </div>
                    )}

                    {vuln.topPocs && vuln.topPocs.length > 0 && (
                      <div className="space-y-1.5">
                        <div className="text-[10px] font-mono uppercase tracking-wider text-amber-400">
                          {t(
                            `PUBLIC GITHUB EXPLOIT POC REPOSITORIES (${vuln.pocCount} TOTAL INDEXED)`,
                            `REPOSITORI POC EKSPLOIT GITHUB PUBLIK (${vuln.pocCount} TERINDEKS)`
                          )}
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5">
                          {vuln.topPocs.slice(0, 4).map((poc) => (
                            <a
                              key={poc.url}
                              href={poc.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="p-2 rounded ent-inset hover:border-amber-500/45 flex items-center justify-between gap-2 transition"
                            >
                              <div className="min-w-0">
                                <div className="text-[11px] font-mono font-semibold text-slate-200 truncate">
                                  {poc.name}
                                </div>
                                {poc.description && (
                                  <div className="text-[10px] text-slate-500 truncate">
                                    {poc.description}
                                  </div>
                                )}
                              </div>
                              <span className="px-1.5 py-0.5 rounded bg-[#101827] border border-[#223048] font-mono text-[10px] text-amber-300 shrink-0 tabular-nums">
                                ★ {poc.stars}
                              </span>
                            </a>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {vuln.inCisaKev && (
                  <div className="mt-3 pt-2.5 border-t border-red-500/20 grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px] font-mono text-slate-300">
                    <div>ADDED: {vuln.kevDateAdded}</div>
                    <div className="text-red-400">DUE: {vuln.kevDueDate}</div>
                    <div className="font-sans text-slate-400">{vuln.kevRequiredAction}</div>
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};

const AnalyzerCard: React.FC<{
  analyzer: AnalyzerResult;
  expanded: boolean;
  onToggleRaw: () => void;
}> = ({ analyzer, expanded, onToggleRaw }) => {
  const statusBadge: Record<
    AnalyzerResult['status'],
    { label: string; cls: string }
  > = {
    malicious: {
      label: 'MALICIOUS',
      cls: 'bg-red-500/15 text-red-400 border-red-500/35',
    },
    suspicious: {
      label: 'SUSPICIOUS',
      cls: 'bg-amber-500/15 text-amber-400 border-amber-500/35',
    },
    clean: {
      label: 'CLEAN',
      cls: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    },
    benign: {
      label: 'BENIGN',
      cls: 'bg-sky-500/10 text-sky-400 border-sky-500/30',
    },
    info: {
      label: 'TELEMETRY',
      cls: 'bg-slate-800 text-slate-300 border-slate-700',
    },
    not_found: {
      label: 'UNLISTED',
      cls: 'bg-slate-900 text-slate-500 border-slate-800',
    },
    not_applicable: {
      label: 'SKIPPED (TYPE)',
      cls: 'bg-slate-900/60 text-slate-600 border-slate-800/80',
    },
    error: {
      label: 'DEGRADED',
      cls: 'bg-slate-900 text-slate-400 border-slate-800',
    },
  };

  const st = statusBadge[analyzer.status] || statusBadge.info;

  return (
    <div
      className={`rounded-lg border p-4 flex flex-col justify-between ${
        analyzer.status === 'malicious'
          ? 'bg-[#140A0E] border-red-500/35'
          : analyzer.status === 'suspicious'
          ? 'bg-[#141008] border-amber-500/30'
          : analyzer.status === 'not_applicable'
          ? 'ent-panel opacity-55'
          : 'ent-panel'
      }`}
    >
      <div>
        <div className="flex items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <h4 className="text-xs font-semibold text-white">
                {analyzer.providerName}
              </h4>
            </div>
            <div className="text-[10.5px] font-mono tabular-nums text-slate-500 mt-0.5 flex flex-wrap items-center gap-1.5">
              <span>{analyzer.category}</span>
              {analyzer.latencyMs > 0 && <span>• {analyzer.latencyMs}ms</span>}
              {analyzer.cached && (
                <span className="text-sky-400">• SHIELD-CACHE</span>
              )}
              {analyzer.failoverSource &&
                analyzer.failoverSource !== 'cache' &&
                analyzer.failoverSource.toLowerCase().includes('failover') && (
                  <span className="text-amber-400">• FAILOVER-ACTIVE</span>
                )}
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            {analyzer.status !== 'not_applicable' && (
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-mono tabular-nums font-bold border ${
                  (analyzer.moduleScore || 0) >= 65
                    ? 'bg-red-500/15 text-red-400 border-red-500/35'
                    : (analyzer.moduleScore || 0) >= 25
                    ? 'bg-amber-500/15 text-amber-400 border-amber-500/35'
                    : 'bg-[#0C111B] text-slate-400 border-[#1E293B]'
                }`}
              >
                {analyzer.moduleScore ?? 0}/100
              </span>
            )}
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${st.cls}`}
            >
              {st.label}
            </span>
          </div>
        </div>

        {analyzer.status !== 'not_applicable' && (
          <div className="mt-2.5 w-full h-1 rounded-full bg-[#141C2B] overflow-hidden">
            <div
              className={`h-full transition-all duration-500 ${
                (analyzer.moduleScore || 0) >= 65
                  ? 'bg-red-500'
                  : (analyzer.moduleScore || 0) >= 25
                  ? 'bg-amber-400'
                  : analyzer.status === 'benign'
                  ? 'bg-sky-400'
                  : 'bg-emerald-500'
              }`}
              style={{ width: `${Math.max(4, analyzer.moduleScore || 0)}%` }}
            />
          </div>
        )}

        {analyzer.pivotedFrom && (
          <div className="mt-2 inline-block px-2 py-0.5 rounded bg-[#111827] border border-[#1E293B] text-sky-400 text-[10px] font-mono">
            PIVOT ← {analyzer.pivotedFrom}
          </div>
        )}

        <p className="mt-2.5 text-xs text-slate-300 leading-relaxed">
          {analyzer.verdictSummary}
        </p>

        {analyzer.metrics.length > 0 && (
          <div className="mt-3 grid grid-cols-2 gap-1.5">
            {analyzer.metrics.map((m, idx) => (
              <div key={idx} className="p-2 rounded ent-inset">
                <div className="text-[9.5px] font-mono uppercase text-slate-500 truncate">
                  {m.label}
                </div>
                <div
                  className={`text-xs font-mono tabular-nums font-semibold truncate mt-0.5 ${
                    m.highlight === 'danger'
                      ? 'text-red-400'
                      : m.highlight === 'warning'
                      ? 'text-amber-400'
                      : m.highlight === 'success'
                      ? 'text-emerald-400'
                      : 'text-slate-200'
                  }`}
                >
                  {String(m.value)}
                </div>
              </div>
            ))}
          </div>
        )}

        {analyzer.highlights.length > 0 && (
          <ul className="mt-2.5 space-y-1 text-[11px] font-mono text-slate-400">
            {analyzer.highlights.slice(0, 3).map((h, i) => (
              <li key={i} className="truncate" title={h}>
                › {h}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="mt-3.5 pt-2.5 border-t border-[#151C28] flex items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {analyzer.links.map((lnk, idx) => (
            <a
              key={idx}
              href={lnk.url}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-400 hover:text-sky-400"
            >
              {lnk.label} <ExternalLink className="w-3 h-3" />
            </a>
          ))}
        </div>

        {analyzer.raw && (
          <button
            type="button"
            onClick={onToggleRaw}
            className="inline-flex items-center gap-1 text-[10.5px] font-mono text-slate-500 hover:text-slate-200"
          >
            RAW {expanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </button>
        )}
      </div>

      {expanded && analyzer.raw && (
        <pre className="mt-2.5 p-2.5 rounded bg-[#05070B] border border-[#141B26] text-[10px] font-mono text-slate-300 max-h-52 overflow-auto">
          {JSON.stringify(analyzer.raw, null, 2)}
        </pre>
      )}
    </div>
  );
};
