import React, { useEffect, useState } from 'react';
import {
  Star,
  Trash2,
  ExternalLink,
  SearchCode,
} from 'lucide-react';
import { InvestigationReport, VerdictLevel } from '../../shared/types';
import { api } from '../api';
import { useI18n } from '../i18n';
import { evaluateLuceneQuery } from '../luceneEngine';

interface HistoryViewProps {
  onOpenReportById: (id: string) => void;
}

const VERDICT_COLORS: Record<VerdictLevel, string> = {
  CRITICAL: 'bg-red-500/15 text-red-400 border-red-500/35',
  MALICIOUS: 'bg-rose-500/15 text-rose-400 border-rose-500/35',
  SUSPICIOUS: 'bg-amber-500/15 text-amber-400 border-amber-500/35',
  CLEAN: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  BENIGN: 'bg-sky-500/10 text-sky-400 border-sky-500/30',
};

const LUCENE_PRESETS = [
  'verdict:(CRITICAL OR MALICIOUS)',
  'score:[50 TO 100] AND type:ipv4',
  'tag:tor OR tag:c2',
  'kev:true',
  'NOT verdict:BENIGN',
];

export const HistoryView: React.FC<HistoryViewProps> = ({ onOpenReportById }) => {
  const { t } = useI18n();
  const [items, setItems] = useState<
    Omit<InvestigationReport, 'analyzers' | 'graph' | 'responsePlaybook'>[]
  >([]);
  const [luceneQuery, setLuceneQuery] = useState('');
  const [starredOnly, setStarredOnly] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.getInvestigations();
      setItems(res.items);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleDelete = async (id: string) => {
    await api.deleteInvestigation(id);
    setItems((prev) => prev.filter((x) => x.id !== id));
  };

  const handleClearAll = async () => {
    if (!window.confirm(t('Purge all Browser Storage cases?', 'Hapus seluruh riwayat di Browser Storage?'))) return;
    await api.clearHistory();
    setItems([]);
  };

  const filtered = items.filter((item) => {
    if (starredOnly && !item.starred) return false;
    return evaluateLuceneQuery(luceneQuery, {
      ioc: item.ioc,
      type: item.iocType,
      verdict: item.verdict,
      score: item.riskScore,
      country: item.infrastructure.country,
      asn: item.infrastructure.asn,
      org: item.infrastructure.org,
      tags: item.tags,
      malware: item.malwareFamilies,
      ports: item.infrastructure.openPorts,
      kev: item.vulnerabilities.some((v) => v.inCisaKev),
      tlp: item.tlp,
      summary: item.executiveSummary,
    });
  });

  return (
    <div className="space-y-5">
      <div className="rounded-lg ent-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400">
              {t(
                'APACHE LUCENE IOC HUNTING CONSOLE & BROWSER CASE ARCHIVE',
                'KONSOL HUNTING IOC APACHE LUCENE & ARSIP BROWSER'
              )}
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              {t(
                'Execute real Apache Lucene queries (boolean, ranges, wildcards, regex) across all investigations stored in your Browser IndexedDB.',
                'Jalankan kueri Apache Lucene (boolean, rentang angka, wildcard, regex) pada seluruh investigasi di IndexedDB Browser Anda.'
              )}
            </p>
          </div>

          {items.length > 0 && (
            <button
              type="button"
              onClick={handleClearAll}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-red-500/30 text-red-400 hover:bg-red-500/10 text-[11px] font-mono transition"
            >
              <Trash2 className="w-3.5 h-3.5" /> PURGE ARCHIVE
            </button>
          )}
        </div>

        {/* Lucene Query Input */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[260px]">
            <SearchCode className="w-4 h-4 text-sky-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={luceneQuery}
              onChange={(e) => setLuceneQuery(e.target.value)}
              placeholder='Lucene query: verdict:(CRITICAL OR MALICIOUS) AND score:[50 TO 100] AND NOT country:AU'
              className="w-full pl-9 pr-3 py-2 rounded ent-inset font-mono text-xs text-white focus:outline-none focus:border-sky-500"
            />
          </div>

          <button
            type="button"
            onClick={() => setStarredOnly((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded border text-xs font-mono transition ${
              starredOnly
                ? 'bg-amber-500/10 border-amber-500/40 text-amber-400'
                : 'ent-inset text-slate-400'
            }`}
          >
            <Star className={`w-3.5 h-3.5 ${starredOnly ? 'fill-amber-400' : ''}`} />
            BOOKMARKED
          </button>
        </div>

        {/* Quick Lucene Syntax Chips */}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[10.5px] font-mono text-slate-500 mr-1">LUCENE PRESETS:</span>
          {LUCENE_PRESETS.map((q) => (
            <button
              key={q}
              type="button"
              onClick={() => setLuceneQuery(q)}
              className="px-2 py-0.5 rounded ent-inset hover:border-sky-500/40 text-[10.5px] font-mono text-sky-300 transition"
            >
              {q}
            </button>
          ))}
          {luceneQuery && (
            <button
              type="button"
              onClick={() => setLuceneQuery('')}
              className="px-2 py-0.5 rounded text-[10.5px] font-mono text-slate-400 hover:text-white"
            >
              CLEAR
            </button>
          )}
        </div>

        {loading ? (
          <div className="py-10 text-center text-xs font-mono text-slate-500">
            READING INDEXEDDB...
          </div>
        ) : filtered.length === 0 ? (
          <div className="py-10 text-center text-xs font-mono text-slate-500">
            {t('0 MATCHING RECORDS IN BROWSER STORAGE', '0 REKAMAN COCOK DI BROWSER STORAGE')}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1A2232] text-[10.5px] font-mono uppercase tracking-wider text-slate-500">
                  <th className="py-2.5 px-3">TIMESTAMP</th>
                  <th className="py-2.5 px-3">INDICATOR</th>
                  <th className="py-2.5 px-3">TYPE</th>
                  <th className="py-2.5 px-3">VERDICT</th>
                  <th className="py-2.5 px-3">SCORE</th>
                  <th className="py-2.5 px-3">TLP</th>
                  <th className="py-2.5 px-3 text-right">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#141B28]">
                {filtered.map((item) => (
                  <tr key={item.id} className="hover:bg-[#0F141F] transition">
                    <td className="py-2.5 px-3 font-mono tabular-nums text-[11px] text-slate-500 whitespace-nowrap">
                      {item.createdAt.replace('T', ' ').slice(0, 19)}Z
                    </td>
                    <td className="py-2.5 px-3 font-mono font-semibold text-white max-w-[280px] truncate">
                      <span className="inline-flex items-center gap-1.5">
                        {item.starred && (
                          <Star className="w-3 h-3 text-amber-400 fill-amber-400 shrink-0" />
                        )}
                        {item.ioc}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 uppercase font-mono text-slate-400">
                      {item.iocType}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold border ${
                          VERDICT_COLORS[item.verdict]
                        }`}
                      >
                        {item.verdict}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums font-semibold text-white">
                      {item.riskScore}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400">
                      {item.tlp}
                    </td>
                    <td className="py-2.5 px-3 text-right space-x-2 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onOpenReportById(item.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#1E293B] hover:border-sky-500 text-sky-400 font-mono text-[11px] transition"
                      >
                        OPEN <ExternalLink className="w-3 h-3" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDelete(item.id)}
                        className="p-1.5 rounded text-slate-500 hover:text-red-400 transition"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
