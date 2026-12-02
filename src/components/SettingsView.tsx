import React, { useEffect, useRef, useState } from 'react';
import {
  ShieldCheck,
  Database,
  Trash2,
  Download,
  Upload,
  CheckCircle2,
  Layers,
} from 'lucide-react';
import { ProviderConfigStatus } from '../../shared/types';
import { api } from '../api';
import {
  exportBrowserWorkspaceJson,
  getBrowserCacheCount,
  getBrowserCacheTtlMs,
  importBrowserWorkspaceJson,
  setBrowserCacheTtlMinutes,
} from '../browserStorage';
import { useI18n } from '../i18n';

interface SettingsViewProps {
  onSettingsChanged: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  onSettingsChanged,
}) => {
  const { lang, t } = useI18n();
  const [providers, setProviders] = useState<ProviderConfigStatus[]>([]);
  const [browserCacheCount, setBrowserCacheCount] = useState(0);
  const [shieldCount, setShieldCount] = useState(0);
  const [ttlMin, setTtlMin] = useState(() =>
    Math.round(getBrowserCacheTtlMs() / 60_000)
  );
  const [feedback, setFeedback] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadAll = async () => {
    const [p, bCount] = await Promise.all([
      api.getProviders(),
      getBrowserCacheCount(),
    ]);
    setProviders(p.providers);
    setShieldCount(p.shield.cachedItems);
    setBrowserCacheCount(bCount);
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleTtlChange = (minutes: number) => {
    setTtlMin(minutes);
    setBrowserCacheTtlMinutes(minutes);
    setFeedback(
      t(
        `Browser IndexedDB cache TTL set to ${minutes} minutes.`,
        `TTL cache IndexedDB browser diatur ke ${minutes} menit.`
      )
    );
  };

  const handleClearCache = async () => {
    await api.clearAllCaches();
    setBrowserCacheCount(0);
    setShieldCount(0);
    setFeedback(
      t(
        'Browser IndexedDB cache and server Rate-Limit Shield memory cleared.',
        'Cache IndexedDB browser dan memori Rate-Limit Shield berhasil dibersihkan.'
      )
    );
    onSettingsChanged();
  };

  const handleImportJson = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const count = await importBrowserWorkspaceJson(file);
      setFeedback(
        t(
          `Imported ${count} investigation record(s) into Browser Storage.`,
          `Berhasil mengimpor ${count} laporan investigasi ke Browser Storage.`
        )
      );
      onSettingsChanged();
    } catch (err: unknown) {
      setFeedback(err instanceof Error ? err.message : 'Import failed.');
    } finally {
      e.target.value = '';
    }
  };

  return (
    <div className="space-y-5">
      {feedback && (
        <div className="p-3.5 rounded-md bg-sky-500/10 border border-sky-500/30 text-xs font-mono text-sky-300 flex items-center justify-between">
          <span>{feedback}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-slate-400 hover:text-white ml-4"
          >
            ✕
          </button>
        </div>
      )}

      {/* Storage & Anti-Rate-Limit Architecture Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-lg ent-panel p-5 space-y-4">
          <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400 flex items-center gap-2">
            <Database className="w-3.5 h-3.5 text-sky-400" />
            {t(
              'CLIENT-ONLY BROWSER STORAGE (ZERO DATABASE)',
              'PENYIMPANAN BROWSER SISI-KLIEN (TANPA DATABASE)'
            )}
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            {t(
              'ThreatNexus operates with zero server-side databases. Investigation history, bookmarks, TLP tags, and cached telemetry are persisted strictly inside your local Browser IndexedDB.',
              'ThreatNexus beroperasi tanpa database server. Seluruh riwayat investigasi, bookmark, TLP, dan cache disimpan 100% di dalam IndexedDB Browser Anda.'
            )}
          </p>

          <div className="grid grid-cols-2 gap-3 text-xs font-mono">
            <div className="p-3 rounded ent-inset">
              <div className="text-[10px] text-slate-500">BROWSER CACHE ITEMS</div>
              <div className="text-base font-bold tabular-nums text-white mt-0.5">
                {browserCacheCount}
              </div>
            </div>
            <div className="p-3 rounded ent-inset">
              <div className="text-[10px] text-slate-500">CACHE TTL WINDOW</div>
              <select
                value={ttlMin}
                onChange={(e) => handleTtlChange(Number(e.target.value))}
                className="mt-0.5 bg-transparent text-sky-400 font-bold focus:outline-none cursor-pointer"
              >
                <option value={15} className="bg-slate-950">15 MIN</option>
                <option value={30} className="bg-slate-950">30 MIN</option>
                <option value={60} className="bg-slate-950">60 MIN</option>
                <option value={240} className="bg-slate-950">4 HOURS</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              onClick={() => void exportBrowserWorkspaceJson()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#1E293B] hover:border-slate-500 text-[11px] font-mono text-slate-200 transition"
            >
              <Download className="w-3.5 h-3.5 text-sky-400" /> EXPORT JSON BACKUP
            </button>

            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#1E293B] hover:border-slate-500 text-[11px] font-mono text-slate-200 transition"
            >
              <Upload className="w-3.5 h-3.5 text-emerald-400" /> IMPORT JSON
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept="application/json"
              onChange={handleImportJson}
              className="hidden"
            />

            <button
              type="button"
              onClick={handleClearCache}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#1E293B] hover:border-red-500/50 text-[11px] font-mono text-slate-400 hover:text-red-400 transition ml-auto"
            >
              <Trash2 className="w-3.5 h-3.5" /> FLUSH CACHE
            </button>
          </div>
        </div>

        <div className="rounded-lg ent-panel p-5 space-y-4">
          <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400 flex items-center gap-2">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            {t(
              'ZERO-RATE-LIMIT SHIELD & APPSEC POSTURE',
              'PROTEKSI ANTI-RATE-LIMIT & KEAMANAN SISTEM'
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
            {[
              {
                label: 'Singleflight Coalescing',
                detail: t('Deduplicates concurrent identical upstream calls', 'Menggabungkan kueri identik serentak'),
              },
              {
                label: 'Multi-Provider Failover',
                detail: t('Automatic fallback chains across Geo, CT, CVE & WHOIS', 'Rantai failover otomatis antar provider'),
              },
              {
                label: 'Stale-While-Revalidate',
                detail: `${shieldCount} ${t('warm shield entries ready', 'entri pelindung aktif')}`,
              },
              {
                label: 'SSRF & DNS Rebinding Guard',
                detail: t('Blocks RFC1918, Loopback & Cloud Metadata IPs', 'Memblokir IP privat & Cloud Metadata'),
              },
              {
                label: 'Zero Referrer Leakage',
                detail: 'Referrer-Policy: no-referrer + Strict CSP',
              },
              {
                label: '100% Keyless Architecture',
                detail: t('Zero API keys stored or required anywhere', 'Tanpa API key di seluruh sistem'),
              },
            ].map((item) => (
              <div key={item.label} className="p-2.5 rounded ent-inset">
                <div className="font-mono text-[11px] font-semibold text-emerald-400 flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  {item.label}
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">{item.detail}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 18 Keyless Modules & Failover Topology Table */}
      <div className="rounded-lg ent-panel p-5">
        <div className="text-[11px] font-mono font-semibold uppercase tracking-[0.1em] text-slate-400 flex items-center gap-2 mb-4">
          <Layers className="w-3.5 h-3.5 text-sky-400" />
          {t(
            `${providers.length || 38} STANDALONE THREAT INTEL PLATFORMS & FAILOVER TOPOLOGY (ZERO MERGED CARDS)`,
            `${providers.length || 38} PLATFORM THREAT INTEL TERPISAH & TOPOLOGI FAILOVER (TANPA PENGGABUNGAN)`
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#1A2232] text-[10.5px] font-mono uppercase tracking-wider text-slate-500">
                <th className="py-2.5 px-3">MODULE</th>
                <th className="py-2.5 px-3">PROTOCOL</th>
                <th className="py-2.5 px-3">ANTI-RATE-LIMIT FAILOVER TOPOLOGY</th>
                <th className="py-2.5 px-3">ARTIFACTS</th>
                <th className="py-2.5 px-3 text-right">STATE</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#141B28]">
              {providers.map((p) => (
                <tr key={p.id} className="hover:bg-[#0F141F]">
                  <td className="py-2.5 px-3">
                    <div className="font-semibold text-white">{p.name}</div>
                    <div className="text-[11px] text-slate-500">
                      {lang === 'id' ? p.descriptionId : p.descriptionEn}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="inline-block px-2 py-0.5 rounded ent-inset font-mono text-[10.5px] text-slate-300">
                      {p.method}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[11px] text-sky-400">
                    {p.failoverChain}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[10.5px] uppercase text-slate-400">
                    {p.supportedTypes.join(', ')}
                  </td>
                  <td className="py-2.5 px-3 text-right whitespace-nowrap">
                    <span className="inline-flex items-center gap-1 font-mono text-[10.5px] text-emerald-400 font-semibold">
                      <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                      ONLINE
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
