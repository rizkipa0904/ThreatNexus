import {
  DashboardStats,
  InvestigationReport,
  Language,
  PlaybookMode,
  TLPLevel,
  VerdictLevel,
} from '../shared/types';

const FALLBACK_HISTORY_LS_KEY = 'threatnexus_browser_history_v33';
const CACHE_TTL_LS_KEY = 'threatnexus_browser_cache_ttl_ms';

const IDB_NAME = 'threatnexus_store_v33';
const IDB_VERSION = 1;
const STORE_HISTORY = 'investigations';
const STORE_CACHE = 'ioc_cache';

const DEFAULT_BROWSER_TTL_MS = 30 * 60 * 1000;

export function getBrowserCacheTtlMs(): number {
  try {
    const raw = localStorage.getItem(CACHE_TTL_LS_KEY);
    const parsed = raw ? Number(raw) : NaN;
    return Number.isFinite(parsed) && parsed >= 60_000 ? parsed : DEFAULT_BROWSER_TTL_MS;
  } catch {
    return DEFAULT_BROWSER_TTL_MS;
  }
}

export function setBrowserCacheTtlMinutes(minutes: number) {
  try {
    const ms = Math.max(1, Math.min(1440, minutes)) * 60 * 1000;
    localStorage.setItem(CACHE_TTL_LS_KEY, String(ms));
  } catch {
    // ignore
  }
}

function openBrowserDb(): Promise<IDBDatabase | null> {
  return new Promise((resolve) => {
    if (typeof indexedDB === 'undefined') {
      resolve(null);
      return;
    }
    try {
      const req = indexedDB.open(IDB_NAME, IDB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE_HISTORY)) {
          db.createObjectStore(STORE_HISTORY, { keyPath: 'id' });
        }
        if (!db.objectStoreNames.contains(STORE_CACHE)) {
          db.createObjectStore(STORE_CACHE, { keyPath: 'cacheKey' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

interface BrowserCacheItem {
  cacheKey: string;
  expiresAt: number;
  report: InvestigationReport;
}

function makeIocCacheKey(ioc: string, playbook: PlaybookMode, lang: Language): string {
  return `${playbook}:${lang}:${ioc.trim().toLowerCase()}`;
}

export async function getBrowserCachedInvestigation(
  ioc: string,
  playbook: PlaybookMode,
  lang: Language
): Promise<InvestigationReport | null> {
  const db = await openBrowserDb();
  if (!db) return null;
  const cacheKey = makeIocCacheKey(ioc, playbook, lang);

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_CACHE, 'readwrite');
      const store = tx.objectStore(STORE_CACHE);
      const req = store.get(cacheKey);
      req.onsuccess = () => {
        const item = req.result as BrowserCacheItem | undefined;
        if (!item) {
          resolve(null);
          return;
        }
        if (Date.now() > item.expiresAt) {
          store.delete(cacheKey);
          resolve(null);
          return;
        }
        resolve({
          ...item.report,
          analyzers: item.report.analyzers.map((a) =>
            a.latencyMs > 0 ? { ...a, cached: true } : a
          ),
        });
      };
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

export async function setBrowserCachedInvestigation(
  ioc: string,
  playbook: PlaybookMode,
  lang: Language,
  report: InvestigationReport
): Promise<void> {
  const db = await openBrowserDb();
  if (!db) return;
  const cacheKey = makeIocCacheKey(ioc, playbook, lang);
  const entry: BrowserCacheItem = {
    cacheKey,
    expiresAt: Date.now() + getBrowserCacheTtlMs(),
    report,
  };

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_CACHE, 'readwrite');
      tx.objectStore(STORE_CACHE).put(entry);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

export async function getBrowserCacheCount(): Promise<number> {
  const db = await openBrowserDb();
  if (!db) return 0;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_CACHE, 'readonly');
      const req = tx.objectStore(STORE_CACHE).getAll();
      req.onsuccess = () => {
        const list = (req.result as BrowserCacheItem[]) || [];
        const now = Date.now();
        resolve(list.filter((x) => x.expiresAt > now).length);
      };
      req.onerror = () => resolve(0);
    } catch {
      resolve(0);
    }
  });
}

export async function clearBrowserCacheOnly(): Promise<void> {
  const db = await openBrowserDb();
  if (!db) return;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_CACHE, 'readwrite');
      tx.objectStore(STORE_CACHE).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

export async function saveBrowserInvestigation(
  report: InvestigationReport
): Promise<void> {
  const db = await openBrowserDb();
  if (!db) {
    try {
      const list = JSON.parse(
        localStorage.getItem(FALLBACK_HISTORY_LS_KEY) || '[]'
      ) as InvestigationReport[];
      const next = [report, ...list.filter((r) => r.id !== report.id)].slice(0, 25);
      localStorage.setItem(FALLBACK_HISTORY_LS_KEY, JSON.stringify(next));
    } catch {
      // ignore
    }
    return;
  }

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_HISTORY, 'readwrite');
      tx.objectStore(STORE_HISTORY).put(report);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

export async function getAllBrowserInvestigations(): Promise<InvestigationReport[]> {
  const db = await openBrowserDb();
  if (!db) {
    try {
      return JSON.parse(
        localStorage.getItem(FALLBACK_HISTORY_LS_KEY) || '[]'
      ) as InvestigationReport[];
    } catch {
      return [];
    }
  }

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_HISTORY, 'readonly');
      const req = tx.objectStore(STORE_HISTORY).getAll();
      req.onsuccess = () => {
        const items = ((req.result as InvestigationReport[]) || []).sort((a, b) =>
          (b.createdAt || '').localeCompare(a.createdAt || '')
        );
        resolve(items);
      };
      req.onerror = () => resolve([]);
    } catch {
      resolve([]);
    }
  });
}

export async function getBrowserInvestigationById(
  id: string
): Promise<InvestigationReport | null> {
  const db = await openBrowserDb();
  if (!db) {
    const all = await getAllBrowserInvestigations();
    return all.find((x) => x.id === id) || null;
  }

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_HISTORY, 'readonly');
      const req = tx.objectStore(STORE_HISTORY).get(id);
      req.onsuccess = () => resolve((req.result as InvestigationReport) || null);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

export async function updateBrowserInvestigationMeta(
  id: string,
  updates: { tlp?: TLPLevel; starred?: boolean; tags?: string[] }
): Promise<InvestigationReport | null> {
  const existing = await getBrowserInvestigationById(id);
  if (!existing) return null;
  const updated: InvestigationReport = {
    ...existing,
    ...(updates.tlp !== undefined ? { tlp: updates.tlp } : {}),
    ...(updates.starred !== undefined ? { starred: updates.starred } : {}),
    ...(updates.tags !== undefined ? { tags: updates.tags } : {}),
  };
  await saveBrowserInvestigation(updated);
  return updated;
}

export async function deleteBrowserInvestigation(id: string): Promise<void> {
  const db = await openBrowserDb();
  if (!db) {
    const all = await getAllBrowserInvestigations();
    localStorage.setItem(
      FALLBACK_HISTORY_LS_KEY,
      JSON.stringify(all.filter((x) => x.id !== id))
    );
    return;
  }
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_HISTORY, 'readwrite');
      tx.objectStore(STORE_HISTORY).delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

export async function clearBrowserHistory(): Promise<void> {
  try {
    localStorage.removeItem(FALLBACK_HISTORY_LS_KEY);
  } catch {
    // ignore
  }
  const db = await openBrowserDb();
  if (!db) return;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_HISTORY, 'readwrite');
      tx.objectStore(STORE_HISTORY).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
}

export async function computeBrowserDashboardStats(health: {
  activeAnalyzers: number;
  totalAnalyzers: number;
  cisaKevCount: number;
  cisaKevLastUpdated?: string | null;
  feodoC2Count: number;
  feodoLastUpdated?: string | null;
  openPhishCount?: number;
  maliciousIpFeedCount?: number;
  cidrRangesCount?: number;
  shieldCachedCount?: number;
}): Promise<DashboardStats> {
  const [investigations, cacheCount] = await Promise.all([
    getAllBrowserInvestigations(),
    getBrowserCacheCount(),
  ]);

  const verdictBreakdown: Record<VerdictLevel, number> = {
    CRITICAL: 0,
    MALICIOUS: 0,
    SUSPICIOUS: 0,
    CLEAN: 0,
    BENIGN: 0,
  };
  const iocTypeBreakdown: Record<string, number> = {};

  for (const inv of investigations) {
    verdictBreakdown[inv.verdict] = (verdictBreakdown[inv.verdict] || 0) + 1;
    iocTypeBreakdown[inv.iocType] = (iocTypeBreakdown[inv.iocType] || 0) + 1;
  }

  return {
    totalInvestigations: investigations.length,
    criticalOrMaliciousCount:
      verdictBreakdown.CRITICAL + verdictBreakdown.MALICIOUS,
    suspiciousCount: verdictBreakdown.SUSPICIOUS,
    cleanOrBenignCount: verdictBreakdown.CLEAN + verdictBreakdown.BENIGN,
    activeAnalyzersCount: health.activeAnalyzers,
    totalAnalyzersCount: health.totalAnalyzers,
    cisaKevCount: health.cisaKevCount,
    cisaKevLastUpdated: health.cisaKevLastUpdated || null,
    feodoC2Count: health.feodoC2Count,
    feodoLastUpdated: health.feodoLastUpdated || null,
    openPhishCount: health.openPhishCount || 0,
    maliciousIpFeedCount: health.maliciousIpFeedCount || 0,
    cidrRangesCount: health.cidrRangesCount || 0,
    cacheEntriesCount: cacheCount,
    shieldCachedCount: health.shieldCachedCount || 0,
    verdictBreakdown,
    iocTypeBreakdown,
    recentInvestigations: investigations.slice(0, 12).map((inv) => {
      const { analyzers: _a, graph: _g, responsePlaybook: _rp, ...summary } = inv;
      return summary;
    }),
  };
}

export async function exportBrowserWorkspaceJson(): Promise<void> {
  const history = await getAllBrowserInvestigations();
  const payload = {
    exportedAt: new Date().toISOString(),
    platform: 'ThreatNexus Enterprise Workspace',
    count: history.length,
    investigations: history,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: 'application/json',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `threatnexus-cases-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export async function importBrowserWorkspaceJson(file: File): Promise<number> {
  const text = await file.text();
  const parsed = JSON.parse(text) as { investigations?: InvestigationReport[] };
  if (!parsed || !Array.isArray(parsed.investigations)) {
    throw new Error('Invalid JSON backup schema.');
  }
  let imported = 0;
  for (const item of parsed.investigations.slice(0, 300)) {
    if (item && item.id && item.ioc && item.verdict) {
      await saveBrowserInvestigation(item);
      imported++;
    }
  }
  return imported;
}
