import React, { useState } from 'react';
import {
  Play,
  FileSpreadsheet,
  ExternalLink,
  Loader2,
  AlertCircle,
  SearchCode,
} from 'lucide-react';
import { BulkTriageItem, PlaybookMode, VerdictLevel } from '../../shared/types';
import { api } from '../api';
import { useI18n } from '../i18n';
import { evaluateLuceneQuery } from '../luceneEngine';

interface BulkScannerViewProps {
  onOpenReportById: (id: string) => void;
}

const SAMPLE_LOG = `[2026-11-29T21:14:02Z] FW_DENY proto=TCP src=50[.]16[.]16[.]211:443 dst=10.20.4.15 (Outbound C2 Beacon)
[2026-11-29T21:15:10Z] TOR_RELAY src=109[.]70[.]100[.]5 dst=172.16.0.10:22
[2026-11-29T21:16:44Z] IDS_ALERT cve=CVE-2024-3400 msg="GlobalProtect Command Injection"
[2026-11-29T21:17:30Z] DNS_RESOLVE qname=scanme.nmap.org rcode=NOERROR
[2026-11-29T21:18:09Z]DNS_LOOKUP resolver=1.1.1.1`;

const VERDICT_PILL: Record<VerdictLevel, string> = {
  CRITICAL: 'bg-red-500/15 text-red-400 border-red-500/35',
  MALICIOUS: 'bg-rose-500/15 text-rose-400 border-rose-500/35',
  SUSPICIOUS: 'bg-amber-500/15 text-amber-400 border-amber-500/35',
  CLEAN: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  BENIGN: 'bg-sky-500/10 text-sky-400 border-sky-500/30',
};

export const BulkScannerView: React.FC<BulkScannerViewProps> = ({
  onOpenReportById,
}) => {
  const { lang, t } = useI18n();
  const [rawText, setRawText] = useState('');
  const [playbook, setPlaybook] = useState<PlaybookMode>('fast');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<BulkTriageItem[]>([]);
  const [luceneFilter, setLuceneFilter] = useState('');

  const handleRunBulk = async () => {
    if (!rawText.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.bulkInvestigate(rawText, playbook, lang);
      setResults(res.items);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Bulk triage failed.');
    } finally {
      setLoading(false);
    }
  };

  const filteredResults = results.filter((r) =>
    evaluateLuceneQuery(luceneFilter, {
      ioc: r.ioc,
      type: r.iocType,
      verdict: r.verdict,
      score: r.riskScore,
      country: r.country,
      asn: r.asn,
      tags: r.topTags,
      malware: r.malwareFamilies,
      kev: r.kevCount > 0,
      summary: r.summary,
    })
  );

  const exportCsv = () => {
    if (filteredResults.length === 0) return;
    const header = [
      'IOC',
      'Type',
      'Verdict',
      'RiskScore',
      'Country',
      'ASN',
      'CISA_KEV_Hits',
      'MalwareFamilies',
      'Tags',
    ];
    const rows = filteredResults.map((r) => [
      `"${r.ioc}"`,
      r.iocType,
      r.verdict,
      r.riskScore,
      r.country || '',
      r.asn || '',
      r.kevCount,
      `"${r.malwareFamilies.join('; ')}"`,
      `"${r.topTags.join('; ')}"`,
    ]);
    const csv = [header.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `threatnexus-triage-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="rounded-lg ent-panel p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
          <div>
            <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400">
              {t('BATCH IOC INGESTION & AUTOMATED TRIAGE', 'INGESTI & TRIAGE IOC MASSAL')}
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              {t(
                'Paste raw SIEM logs, firewall events, email headers, or defanged IOC lists (up to 20 unique public artifacts per batch).',
                'Tempel log SIEM mentah, log firewall, header email, atau daftar IOC defanged (maksimal 20 artefak publik per batch).'
              )}
            </p>
          </div>

          <button
            type="button"
            onClick={() => setRawText(SAMPLE_LOG)}
            className="px-3 py-1.5 rounded border border-[#1E293B] hover:border-slate-500 text-[11px] font-mono text-slate-300 transition"
          >
            {t('LOAD INCIDENT SAMPLE', 'MUAT SAMPEL LOG')}
          </button>
        </div>

        <textarea
          rows={6}
          value={rawText}
          onChange={(e) => setRawText(e.target.value)}
          placeholder="Paste unstructured logs or IOCs (e.g., 50[.]16[.]16[.]211, hxxps://domain[.]tld/payload, CVE-2024-3400)..."
          className="w-full rounded-md ent-inset p-3.5 font-mono text-xs text-slate-200 focus:outline-none focus:border-sky-500"
        />

        {error && (
          <div className="mt-3 p-3 rounded-md bg-red-500/10 border border-red-500/30 text-xs text-red-400 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            {error}
          </div>
        )}

        <div className="mt-3.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs font-mono">
            <span className="text-slate-500">PLAYBOOK:</span>
            <select
              value={playbook}
              onChange={(e) => setPlaybook(e.target.value as PlaybookMode)}
              className="rounded ent-inset px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:outline-none"
            >
              <option value="fast">FAST TRIAGE</option>
              <option value="deep">DEEP + AUTO-PIVOT</option>
              <option value="passive">OPSEC PASSIVE</option>
            </select>
          </div>

          <button
            type="button"
            disabled={loading || !rawText.trim()}
            onClick={handleRunBulk}
            className="inline-flex items-center gap-2 px-4 py-2 rounded bg-sky-500 hover:bg-sky-400 disabled:opacity-40 text-slate-950 text-xs font-semibold transition"
          >
            {loading ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                {t('EXECUTING BATCH...', 'MEMPROSES BATCH...')}
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" />
                {t('RUN BATCH TRIAGE', 'JALANKAN TRIAGE')}
              </>
            )}
          </button>
        </div>
      </div>

      {results.length > 0 && (
        <div className="rounded-lg ent-panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400">
              {t('TRIAGE RESULTS', 'HASIL TRIAGE')} ({filteredResults.length}/{results.length})
            </div>
            <button
              type="button"
              onClick={exportCsv}
              className="inline-flex items-center gap-1.5 px-3 py-1 rounded border border-[#1E293B] hover:border-slate-500 text-[11px] font-mono text-slate-300 transition"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" /> EXPORT CSV
            </button>
          </div>

          {/* Inline Lucene Filter */}
          <div className="relative">
            <SearchCode className="w-4 h-4 text-sky-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={luceneFilter}
              onChange={(e) => setLuceneFilter(e.target.value)}
              placeholder='Lucene filter: verdict:(CRITICAL OR MALICIOUS) AND score:[40 TO 100]'
              className="w-full pl-9 pr-3 py-2 rounded ent-inset font-mono text-xs text-slate-200 focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1A2232] text-[10.5px] font-mono uppercase tracking-wider text-slate-500">
                  <th className="py-2.5 px-3">INDICATOR</th>
                  <th className="py-2.5 px-3">TYPE</th>
                  <th className="py-2.5 px-3">VERDICT</th>
                  <th className="py-2.5 px-3">SCORE</th>
                  <th className="py-2.5 px-3">ASN / GEO</th>
                  <th className="py-2.5 px-3">ATTRIBUTION / KEV</th>
                  <th className="py-2.5 px-3 text-right">WORKBENCH</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#141B28]">
                {filteredResults.map((item) => (
                  <tr
                    key={item.reportId}
                    className="hover:bg-[#0F141F] transition"
                  >
                    <td className="py-2.5 px-3 font-mono font-semibold text-white max-w-[260px] truncate">
                      {item.ioc}
                    </td>
                    <td className="py-2.5 px-3 uppercase font-mono text-slate-400">
                      {item.iocType}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${
                          VERDICT_PILL[item.verdict]
                        }`}
                      >
                        {item.verdict}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums font-semibold text-white">
                      {item.riskScore}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-400">
                      {[item.asn, item.country].filter(Boolean).join(' • ') || '—'}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex flex-wrap gap-1">
                        {item.kevCount > 0 && (
                          <span className="px-1.5 py-0.5 rounded bg-red-500/15 text-red-400 font-mono text-[10px]">
                            {item.kevCount} KEV
                          </span>
                        )}
                        {item.malwareFamilies.map((m) => (
                          <span
                            key={m}
                            className="px-1.5 py-0.5 rounded bg-amber-500/10 text-amber-300 font-mono text-[10px]"
                          >
                            {m}
                          </span>
                        ))}
                        {item.kevCount === 0 && item.malwareFamilies.length === 0 && (
                          <span className="text-slate-600">—</span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        type="button"
                        onClick={() => onOpenReportById(item.reportId)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#1E293B] hover:border-sky-500 text-sky-400 font-mono text-[11px] transition"
                      >
                        INSPECT <ExternalLink className="w-3 h-3" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
