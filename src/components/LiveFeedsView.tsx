import React, { useEffect, useState } from 'react';
import {
  Search,
  RefreshCw,
  Crosshair,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';

interface LiveFeedsViewProps {
  onInvestigateIoc: (ioc: string) => void;
}

export const LiveFeedsView: React.FC<LiveFeedsViewProps> = ({
  onInvestigateIoc,
}) => {
  const { t } = useI18n();
  const [subTab, setSubTab] = useState<'kev' | 'feodo' | 'phish'>('kev');
  const [query, setQuery] = useState('');
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);

  const [kevData, setKevData] = useState<{
    total: number;
    lastUpdated: string | null;
    items: Awaited<ReturnType<typeof api.searchKev>>['items'];
  }>({ total: 0, lastUpdated: null, items: [] });

  const [feodoData, setFeodoData] = useState<{
    total: number;
    lastUpdated: string | null;
    items: Awaited<ReturnType<typeof api.searchFeodo>>['items'];
  }>({ total: 0, lastUpdated: null, items: [] });

  const [phishData, setPhishData] = useState<{
    total: number;
    lastUpdated: string | null;
    items: string[];
  }>({ total: 0, lastUpdated: null, items: [] });

  const loadFeed = async () => {
    setLoading(true);
    try {
      if (subTab === 'kev') {
        setKevData(await api.searchKev(query, ransomwareOnly));
      } else if (subTab === 'feodo') {
        setFeodoData(await api.searchFeodo(query));
      } else {
        setPhishData(await api.searchOpenPhish(query));
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void Promise.all([
      api.searchKev('', false).then(setKevData),
      api.searchFeodo('').then(setFeodoData),
      api.searchOpenPhish('').then(setPhishData),
    ]);
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadFeed();
    }, 200);
    return () => clearTimeout(timer);
  }, [subTab, query, ransomwareOnly]);

  const handleForceSync = async () => {
    setSyncing(true);
    try {
      await api.refreshFeeds();
      await Promise.all([
        api.searchKev(query, ransomwareOnly).then(setKevData),
        api.searchFeodo(query).then(setFeodoData),
        api.searchOpenPhish(query).then(setPhishData),
      ]);
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="rounded-lg ent-panel p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400">
              {t('GLOBAL THREAT INTELLIGENCE STREAMS', 'ARUS INTELIJEN ANCAMAN GLOBAL')}
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              {t(
                'Direct in-memory access to CISA KEV exploited CVEs, abuse.ch Botnet C2 servers, and OpenPhish active credential-theft URLs.',
                'Akses langsung in-memory ke katalog CVE CISA KEV, server Botnet C2 abuse.ch, dan URL phishing aktif OpenPhish.'
              )}
            </p>
          </div>

          <button
            type="button"
            disabled={syncing}
            onClick={handleForceSync}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#1E293B] hover:border-slate-500 text-[11px] font-mono text-slate-300 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
            {t('SYNC FEEDS', 'SINKRONKAN FEED')}
          </button>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setSubTab('kev')}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold border transition ${
                subTab === 'kev'
                  ? 'bg-[#161F30] text-white border-[#2B3B58]'
                  : 'ent-inset text-slate-400 hover:text-white'
              }`}
            >
              CISA KEV ({kevData.total})
            </button>

            <button
              type="button"
              onClick={() => setSubTab('feodo')}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold border transition ${
                subTab === 'feodo'
                  ? 'bg-[#161F30] text-white border-[#2B3B58]'
                  : 'ent-inset text-slate-400 hover:text-white'
              }`}
            >
              BOTNET C2 ({feodoData.total})
            </button>

            <button
              type="button"
              onClick={() => setSubTab('phish')}
              className={`px-3 py-1.5 rounded text-xs font-mono font-semibold border transition ${
                subTab === 'phish'
                  ? 'bg-[#161F30] text-white border-[#2B3B58]'
                  : 'ent-inset text-slate-400 hover:text-white'
              }`}
            >
              OPENPHISH LIVE ({phishData.total})
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 flex-1 max-w-md">
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={
                  subTab === 'kev'
                    ? 'Search CVE, Fortinet, Palo Alto, Ivanti...'
                    : subTab === 'feodo'
                    ? 'Search C2 IP, QakBot, Emotet, ASN...'
                    : 'Search phishing domain, brand, TLD...'
                }
                className="w-full pl-8 pr-3 py-1.5 rounded ent-inset text-xs font-mono text-white focus:outline-none focus:border-sky-500"
              />
            </div>

            {subTab === 'kev' && (
              <label className="inline-flex items-center gap-1.5 text-[11px] font-mono text-slate-400 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={ransomwareOnly}
                  onChange={(e) => setRansomwareOnly(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900"
                />
                RANSOMWARE
              </label>
            )}
          </div>
        </div>
      </div>

      <div className="rounded-lg ent-panel p-5">
        {loading ? (
          <div className="py-10 text-center text-xs font-mono text-slate-500">
            LOADING STREAM...
          </div>
        ) : subTab === 'kev' ? (
          <div className="space-y-2.5">
            {kevData.items.map((item) => (
              <div
                key={item.cveID}
                className="p-3.5 rounded-md ent-inset hover:border-slate-700 transition flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-bold text-red-400">
                      {item.cveID}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-[#111827] border border-[#1E293B] text-[10.5px] font-mono text-slate-300">
                      {item.vendorProject} • {item.product}
                    </span>
                    {item.knownRansomwareCampaignUse === 'Known' && (
                      <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 text-[10px] font-mono font-semibold">
                        RANSOMWARE
                      </span>
                    )}
                    <span className="text-[10.5px] font-mono text-slate-500">
                      {item.dateAdded}
                    </span>
                  </div>
                  <div className="text-xs font-medium text-slate-200">
                    {item.vulnerabilityName}
                  </div>
                  <p className="text-[11px] text-slate-500 line-clamp-2">
                    {item.shortDescription}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => onInvestigateIoc(item.cveID)}
                  className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#1E293B] hover:border-sky-500 text-sky-400 text-[11px] font-mono font-semibold transition"
                >
                  <Crosshair className="w-3 h-3" /> INVESTIGATE
                </button>
              </div>
            ))}
          </div>
        ) : subTab === 'feodo' ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1A2232] text-[10.5px] font-mono uppercase tracking-wider text-slate-500">
                  <th className="py-2.5 px-3">C2 IP ADDRESS</th>
                  <th className="py-2.5 px-3">PORT</th>
                  <th className="py-2.5 px-3">MALWARE</th>
                  <th className="py-2.5 px-3">STATE</th>
                  <th className="py-2.5 px-3">ASN / COUNTRY</th>
                  <th className="py-2.5 px-3">FIRST SEEN</th>
                  <th className="py-2.5 px-3 text-right">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#141B28]">
                {feodoData.items.map((row, idx) => (
                  <tr key={`${row.ip_address}-${row.port}-${idx}`} className="hover:bg-[#0F141F]">
                    <td className="py-2.5 px-3 font-mono font-semibold text-white">
                      {row.ip_address}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-sky-400">{row.port}</td>
                    <td className="py-2.5 px-3 font-mono text-red-400">{row.malware}</td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`px-2 py-0.5 rounded font-mono text-[10px] uppercase ${
                          row.status === 'online'
                            ? 'bg-red-500/20 text-red-400 border border-red-500/35'
                            : 'bg-slate-900 text-slate-500 border border-slate-800'
                        }`}
                      >
                        {row.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-400 max-w-[220px] truncate">
                      {row.as_number ? `AS${row.as_number} ` : ''}
                      {row.as_name || ''} {row.country ? `[${row.country}]` : ''}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-500">{row.first_seen}</td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        type="button"
                        onClick={() => onInvestigateIoc(row.ip_address)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#1E293B] hover:border-sky-500 text-sky-400 font-mono text-[11px] transition"
                      >
                        <Crosshair className="w-3 h-3" /> SCAN
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="space-y-2">
            {phishData.items.map((urlStr, i) => {
              const defanged = urlStr
                .replace(/^https:\/\//i, 'hxxps://')
                .replace(/^http:\/\//i, 'hxxp://')
                .replace(/\./g, '[.]');
              return (
                <div
                  key={i}
                  className="p-3 rounded-md ent-inset flex items-center justify-between gap-3"
                >
                  <span className="font-mono text-xs text-slate-300 truncate" title={defanged}>
                    {defanged}
                  </span>
                  <button
                    type="button"
                    onClick={() => onInvestigateIoc(urlStr)}
                    className="shrink-0 inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#1E293B] hover:border-sky-500 text-sky-400 font-mono text-[11px] transition"
                  >
                    <Crosshair className="w-3 h-3" /> SCAN URL
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
