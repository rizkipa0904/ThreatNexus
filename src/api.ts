import {
  BulkTriageItem,
  DashboardStats,
  InvestigationReport,
  Language,
  PlaybookMode,
  ProviderConfigStatus,
  TLPLevel,
} from '../shared/types';
import {
  clearBrowserCacheOnly,
  clearBrowserHistory,
  computeBrowserDashboardStats,
  deleteBrowserInvestigation,
  getAllBrowserInvestigations,
  getBrowserCachedInvestigation,
  getBrowserInvestigationById,
  saveBrowserInvestigation,
  setBrowserCachedInvestigation,
  updateBrowserInvestigationMeta,
} from './browserStorage';

async function apiFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers as Record<string, string> | undefined),
    },
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  getHealth: () =>
    apiFetch<{
      status: string;
      architecture: string;
      platform: string;
      nodeVersion: string;
      memoryMb: number;
      activeAnalyzers: number;
      totalAnalyzers: number;
      cisaKevCount: number;
      cisaKevLastUpdated: string | null;
      feodoC2Count: number;
      feodoLastUpdated: string | null;
      openPhishCount: number;
      maliciousIpFeedCount: number;
      cidrRangesCount: number;
      shieldCachedCount: number;
      vercelReady: boolean;
    }>('/api/health'),

  getDashboard: async (): Promise<DashboardStats> => {
    const health = await api.getHealth();
    return computeBrowserDashboardStats(health);
  },

  detectIoc: (input: string) =>
    apiFetch<{
      valid: boolean;
      bulkCount?: number;
      parsed?: {
        ioc: string;
        defanged: string;
        type: string;
        isPrivateOrInternal?: boolean;
      };
    }>('/api/ioc/detect', {
      method: 'POST',
      body: JSON.stringify({ input }),
    }),

  investigate: async (
    ioc: string,
    playbook: PlaybookMode = 'deep',
    forceRefresh = false,
    lang: Language = 'en'
  ): Promise<InvestigationReport> => {
    if (!forceRefresh) {
      const cached = await getBrowserCachedInvestigation(ioc, playbook, lang);
      if (cached) {
        await saveBrowserInvestigation(cached);
        return cached;
      }
    }

    const report = await apiFetch<InvestigationReport>('/api/investigate', {
      method: 'POST',
      body: JSON.stringify({ ioc, playbook, forceRefresh, lang }),
    });

    await Promise.all([
      setBrowserCachedInvestigation(ioc, playbook, lang, report),
      saveBrowserInvestigation(report),
    ]);

    return report;
  },

  bulkInvestigate: async (
    text: string,
    playbook: PlaybookMode = 'fast',
    lang: Language = 'en'
  ): Promise<{ count: number; items: BulkTriageItem[] }> => {
    const res = await apiFetch<{
      count: number;
      items: BulkTriageItem[];
      reports: InvestigationReport[];
    }>('/api/investigate/bulk', {
      method: 'POST',
      body: JSON.stringify({ text, playbook, lang }),
    });

    for (const rep of res.reports || []) {
      await Promise.all([
        setBrowserCachedInvestigation(rep.ioc, playbook, lang, rep),
        saveBrowserInvestigation(rep),
      ]);
    }

    return { count: res.count, items: res.items };
  },

  getInvestigations: async () => {
    const all = await getAllBrowserInvestigations();
    return {
      items: all.map((inv) => {
        const { analyzers: _a, graph: _g, responsePlaybook: _rp, ...summary } = inv;
        return summary;
      }),
    };
  },

  getInvestigationById: async (id: string): Promise<InvestigationReport> => {
    const found = await getBrowserInvestigationById(id);
    if (!found) throw new Error('Case not found in Browser Storage.');
    return found;
  },

  updateInvestigation: async (
    id: string,
    payload: { tlp?: TLPLevel; starred?: boolean; tags?: string[] }
  ): Promise<InvestigationReport> => {
    const updated = await updateBrowserInvestigationMeta(id, payload);
    if (!updated) throw new Error('Case not found.');
    return updated;
  },

  deleteInvestigation: async (id: string) => {
    await deleteBrowserInvestigation(id);
    return { ok: true };
  },

  clearHistory: async () => {
    await clearBrowserHistory();
    return { ok: true };
  },

  searchKev: (q = '', ransomware = false) =>
    apiFetch<{
      total: number;
      lastUpdated: string | null;
      items: {
        cveID: string;
        vendorProject: string;
        product: string;
        vulnerabilityName: string;
        dateAdded: string;
        shortDescription: string;
        requiredAction: string;
        dueDate: string;
        knownRansomwareCampaignUse: string;
      }[];
    }>(`/api/feeds/kev?q=${encodeURIComponent(q)}&ransomware=${ransomware}`),

  searchFeodo: (q = '') =>
    apiFetch<{
      total: number;
      lastUpdated: string | null;
      items: {
        ip_address: string;
        port: number;
        status: string;
        hostname: string | null;
        as_number: number | null;
        as_name: string | null;
        country: string | null;
        first_seen: string;
        last_online: string | null;
        malware: string;
      }[];
    }>(`/api/feeds/feodo?q=${encodeURIComponent(q)}`),

  searchOpenPhish: (q = '') =>
    apiFetch<{
      total: number;
      lastUpdated: string | null;
      items: string[];
    }>(`/api/feeds/openphish?q=${encodeURIComponent(q)}`),

  refreshFeeds: () =>
    apiFetch<{ ok: boolean }>('/api/feeds/refresh', { method: 'POST' }),

  getProviders: () =>
    apiFetch<{
      providers: ProviderConfigStatus[];
      shield: { cachedItems: number; activeInFlight: number };
    }>('/api/providers'),

  clearAllCaches: async () => {
    await Promise.all([
      clearBrowserCacheOnly(),
      apiFetch('/api/cache/clear-ram', { method: 'POST' }).catch(() => {}),
    ]);
    return { ok: true };
  },
};
