/**
 * Massive In-Memory OSINT & Threat Feed Engine (Zero Database, Zero Rate-Limits!)
 * Pre-indexes 11 high-volume global threat intelligence feeds into RAM:
 *  1. CISA KEV (Known Exploited Vulnerabilities)
 *  2. abuse.ch Feodo Tracker Botnet C2
 *  3. abuse.ch SSLBL Botnet SSL Blacklist IPs
 *  4. Spamhaus DROP Hijacked Cybercrime CIDR Netblocks
 *  5. FireHOL Level-1 Cybercrime CIDR & IP Netset
 *  6. StopForumSpam Toxic Subnets CIDR
 *  7. IPsum (30+ Aggregated Blocklists Level 3+)
 *  8. Blocklist.de (22,000+ Active SSH/Web/Mail Brute-Force Attackers)
 *  9. GreenSnow Mass Scanners
 * 10. CINS Score CI Army & Proofpoint EmergingThreats Compromised IPs
 * 11. Tor Project Official Bulk Exit Nodes
 * 12. OpenPhish + Phishing.Database Live Phishing URLs & Domains
 */

const USER_AGENT = 'Mozilla/5.0 (compatible; ThreatNexus-Enterprise/3.1)';

export interface CisaKevEntry {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  requiredAction: string;
  dueDate: string;
  knownRansomwareCampaignUse: string;
  cwes?: string[];
}

export interface FeodoEntry {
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
}

export interface CidrEntry {
  cidr: string;
  netInt: number;
  maskInt: number;
  source: string;
  reference?: string;
}

export interface IpAttackerHit {
  sources: string[];
  ipsumWeight: number;
}

// ============================================================================
// Bitwise IPv4 CIDR Utilities (Sub-millisecond matching!)
// ============================================================================
export function ipv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let res = 0;
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    res = ((res << 8) | n) >>> 0;
  }
  return res >>> 0;
}

function parseCidrBlock(cidrStr: string, source: string, reference?: string): CidrEntry | null {
  const [ipPart, prefixStr] = cidrStr.trim().split('/');
  const prefix = Number(prefixStr);
  if (!ipPart || !Number.isInteger(prefix) || prefix < 8 || prefix > 32) return null;
  const ipInt = ipv4ToUint32(ipPart);
  if (ipInt === null) return null;
  const maskInt = prefix === 0 ? 0 : (~((1 << (32 - prefix)) - 1)) >>> 0;
  return {
    cidr: `${ipPart}/${prefix}`,
    netInt: (ipInt & maskInt) >>> 0,
    maskInt,
    source,
    reference,
  };
}

// ============================================================================
// In-Memory Stores
// ============================================================================
let kevMapMem: Map<string, CisaKevEntry> | null = null;
let kevListMem: CisaKevEntry[] = [];
let kevLastUpdated: string | null = null;
let kevRefreshing: Promise<void> | null = null;

export interface SslblCertEntry {
  sha1: string;
  listingDate: string;
  reason: string;
}

let feodoMapMem: Map<string, FeodoEntry[]> | null = null;
let sslblIpsMem: Set<string> = new Set();
let sslblCertSha1Mem: Map<string, SslblCertEntry> = new Map();
let feodoListMem: FeodoEntry[] = [];
let feodoLastUpdated: string | null = null;
let feodoRefreshing: Promise<void> | null = null;

let phishingUrlsMem: Set<string> | null = null;
let phishingHostsMem: Map<string, { urls: string[]; sources: string[] }> | null = null;
let phishingListMem: string[] = [];
let phishingLastUpdated: string | null = null;
let phishingRefreshing: Promise<void> | null = null;

function extractIpv4FromLine(line: string): string | null {
  const withoutComment = line.split(/[#;]/)[0].trim();
  if (!withoutComment) return null;
  const firstToken = withoutComment.split(/\s+/)[0];
  return /^\d+\.\d+\.\d+\.\d+$/.test(firstToken) ? firstToken : null;
}

export interface AbuseIpDbS100Entry {
  ip: string;
  meta: string;
}

let attackerIpsMem: Map<string, IpAttackerHit> | null = null;
let abuseIpDbS100Mem: Map<string, string> | null = null;
let torExitIpsMem: Set<string> | null = null;
let cidrListMem: CidrEntry[] = [];
let infraFeedsLastUpdated: string | null = null;
let infraFeedsRefreshing: Promise<void> | null = null;

// ============================================================================
// 1. CISA KEV
// ============================================================================
export async function ensureCisaKevLoaded(force = false): Promise<void> {
  if (!force && kevMapMem && kevLastUpdated) {
    if (Date.now() - new Date(kevLastUpdated).getTime() < 6 * 60 * 60 * 1000) return;
  }
  if (kevRefreshing) return kevRefreshing;

  kevRefreshing = (async () => {
    try {
      const res = await fetch(
        'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        { headers: { 'User-Agent': USER_AGENT }, signal: AbortSignal.timeout(8000) }
      );
      if (res.ok) {
        const json = (await res.json()) as { vulnerabilities?: CisaKevEntry[] };
        const vulns = Array.isArray(json.vulnerabilities) ? json.vulnerabilities : [];
        kevListMem = vulns;
        kevLastUpdated = new Date().toISOString();
        kevMapMem = new Map(vulns.map((v) => [v.cveID.toUpperCase(), v]));
      }
    } catch {
      if (!kevMapMem) kevMapMem = new Map();
    } finally {
      kevRefreshing = null;
    }
  })();
  return kevRefreshing;
}

export async function lookupCisaKev(cveId: string): Promise<CisaKevEntry | null> {
  await ensureCisaKevLoaded(false);
  return kevMapMem?.get(cveId.toUpperCase()) || null;
}

export async function searchCisaKev(query = '', ransomwareOnly = false, limit = 60) {
  await ensureCisaKevLoaded(false);
  const q = query.trim().toLowerCase();
  const filtered = kevListMem.filter((item) => {
    if (ransomwareOnly && item.knownRansomwareCampaignUse?.toLowerCase() !== 'known') return false;
    if (!q) return true;
    return (
      item.cveID.toLowerCase().includes(q) ||
      item.vendorProject.toLowerCase().includes(q) ||
      item.product.toLowerCase().includes(q) ||
      item.vulnerabilityName.toLowerCase().includes(q) ||
      item.shortDescription.toLowerCase().includes(q)
    );
  });
  filtered.sort((a, b) => (b.dateAdded || '').localeCompare(a.dateAdded || ''));
  return { total: filtered.length, lastUpdated: kevLastUpdated, items: filtered.slice(0, limit) };
}

export function getCisaKevStats() {
  return { count: kevListMem.length, lastUpdated: kevLastUpdated };
}

// ============================================================================
// 2. Botnet C2 (abuse.ch Feodo Tracker + SSLBL Botnet SSL IPs)
// ============================================================================
export async function ensureBotnetFeedsLoaded(force = false): Promise<void> {
  if (!force && feodoMapMem && feodoLastUpdated) {
    if (Date.now() - new Date(feodoLastUpdated).getTime() < 2 * 60 * 60 * 1000) return;
  }
  if (feodoRefreshing) return feodoRefreshing;

  feodoRefreshing = (async () => {
    await Promise.all([
      fetch('https://feodotracker.abuse.ch/downloads/ipblocklist.json', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6500),
      })
        .then(async (res) => {
          if (!res.ok) return;
          const entries = (await res.json()) as FeodoEntry[];
          if (Array.isArray(entries)) {
            feodoListMem = entries;
            const map = new Map<string, FeodoEntry[]>();
            for (const e of entries) {
              const arr = map.get(e.ip_address) || [];
              arr.push(e);
              map.set(e.ip_address, arr);
            }
            feodoMapMem = map;
            feodoLastUpdated = new Date().toISOString();
          }
        })
        .catch(() => {
          if (!feodoMapMem) feodoMapMem = new Map();
        }),

      fetch('https://sslbl.abuse.ch/blacklist/sslipblacklist.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(5500),
      })
        .then(async (res) => {
          if (!res.ok) return;
          const txt = await res.text();
          const set = new Set<string>();
          for (const line of txt.split(/\r?\n/)) {
            const clean = line.trim();
            if (clean && !clean.startsWith('#') && /^\d+\.\d+\.\d+\.\d+$/.test(clean)) {
              set.add(clean);
            }
          }
          sslblIpsMem = set;
        })
        .catch(() => {}),

      fetch('https://sslbl.abuse.ch/blacklist/sslblacklist.csv', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6500),
      })
        .then(async (res) => {
          if (!res.ok) return;
          const txt = await res.text();
          const map = new Map<string, SslblCertEntry>();
          for (const rawLine of txt.split(/\r?\n/)) {
            const line = rawLine.trim();
            if (!line || line.startsWith('#')) continue;
            const parts = line.split(',');
            if (parts.length < 3) continue;
            const listingDate = parts[0].trim();
            const sha1 = parts[1].trim().toLowerCase();
            const reason = parts.slice(2).join(',').trim();
            if (/^[a-f0-9]{40}$/.test(sha1)) {
              map.set(sha1, { sha1, listingDate, reason });
            }
          }
          if (map.size > 0) sslblCertSha1Mem = map;
        })
        .catch(() => {}),
    ]);
    feodoRefreshing = null;
  })();
  return feodoRefreshing;
}

export async function lookupBotnetC2(ip: string): Promise<{
  feodoMatches: FeodoEntry[];
  inSslbl: boolean;
}> {
  await ensureBotnetFeedsLoaded(false);
  return {
    feodoMatches: feodoMapMem?.get(ip) || [],
    inSslbl: sslblIpsMem.has(ip),
  };
}

export async function lookupSslblCertSha1(sha1Hex: string): Promise<SslblCertEntry | null> {
  await ensureBotnetFeedsLoaded(false);
  const clean = sha1Hex.replace(/:/g, '').trim().toLowerCase();
  if (!/^[a-f0-9]{40}$/.test(clean)) return null;
  return sslblCertSha1Mem.get(clean) || null;
}

export function getSslblCertStats() {
  return { count: sslblCertSha1Mem.size, lastUpdated: feodoLastUpdated };
}

export async function searchFeodoC2(query = '', limit = 60) {
  await ensureBotnetFeedsLoaded(false);
  const q = query.trim().toLowerCase();
  const filtered = feodoListMem.filter((item) => {
    if (!q) return true;
    return (
      item.ip_address.toLowerCase().includes(q) ||
      (item.malware || '').toLowerCase().includes(q) ||
      (item.as_name || '').toLowerCase().includes(q) ||
      (item.country || '').toLowerCase().includes(q)
    );
  });
  filtered.sort((a, b) => {
    if (a.status === 'online' && b.status !== 'online') return -1;
    if (a.status !== 'online' && b.status === 'online') return 1;
    return (b.last_online || b.first_seen || '').localeCompare(a.last_online || a.first_seen || '');
  });
  return { total: filtered.length, lastUpdated: feodoLastUpdated, items: filtered.slice(0, limit) };
}

export function getFeodoStats() {
  return {
    count: feodoListMem.length + sslblIpsMem.size + sslblCertSha1Mem.size,
    sslblCertCount: sslblCertSha1Mem.size,
    lastUpdated: feodoLastUpdated,
  };
}

// ============================================================================
// 3. Phishing Intelligence (OpenPhish + Phishing.Database Active Domains)
// ============================================================================
export async function ensurePhishingFeedsLoaded(force = false): Promise<void> {
  if (!force && phishingUrlsMem && phishingLastUpdated) {
    if (Date.now() - new Date(phishingLastUpdated).getTime() < 60 * 60 * 1000) return;
  }
  if (phishingRefreshing) return phishingRefreshing;

  phishingRefreshing = (async () => {
    const urlSet = new Set<string>();
    const hostMap = new Map<string, { urls: string[]; sources: string[] }>();
    const list: string[] = [];

    const addHost = (host: string, urlSample: string | null, source: string) => {
      const h = host.trim().toLowerCase();
      if (!h) return;
      const cur = hostMap.get(h) || { urls: [], sources: [] };
      if (urlSample && cur.urls.length < 5 && !cur.urls.includes(urlSample)) {
        cur.urls.push(urlSample);
      }
      if (!cur.sources.includes(source)) cur.sources.push(source);
      hostMap.set(h, cur);
    };

    await Promise.all([
      fetch('https://openphish.com/feed.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6000),
      })
        .then(async (res) => {
          if (!res.ok) return;
          const txt = await res.text();
          for (const rawLine of txt.split(/\r?\n/)) {
            const u = rawLine.trim();
            if (!u || !u.startsWith('http')) continue;
            list.push(u);
            urlSet.add(u.toLowerCase());
            try {
              addHost(new URL(u).hostname, u, 'OpenPhish Community');
            } catch {
              // ignore
            }
          }
        })
        .catch(() => {}),

      fetch(
        'https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-NEW-today.txt',
        { headers: { 'User-Agent': USER_AGENT }, signal: AbortSignal.timeout(5500) }
      )
        .then(async (res) => {
          if (!res.ok) return;
          const txt = await res.text();
          for (const line of txt.split(/\r?\n/)) {
            const dom = line.trim().toLowerCase();
            if (dom && !dom.startsWith('#') && dom.includes('.')) {
              addHost(dom, `https://${dom}/`, 'Phishing.Database Active');
            }
          }
        })
        .catch(() => {}),
    ]);

    if (urlSet.size > 0 || hostMap.size > 0 || !phishingUrlsMem) {
      phishingUrlsMem = urlSet;
      phishingHostsMem = hostMap;
      phishingListMem = list;
      phishingLastUpdated = new Date().toISOString();
    }
    phishingRefreshing = null;
  })();
  return phishingRefreshing;
}

export async function lookupPhishingFeeds(ioc: string, host?: string): Promise<{
  exactUrlMatch: boolean;
  urls: string[];
  sources: string[];
  openPhishUrls: string[];
  phishingDbMatched: boolean;
}> {
  await ensurePhishingFeedsLoaded(false);
  const norm = ioc.trim().toLowerCase();
  const exactUrlMatch = Boolean(phishingUrlsMem?.has(norm));
  const lookupHost = (host || norm).toLowerCase();
  const hostEntry = phishingHostsMem?.get(lookupHost);
  const sources = hostEntry?.sources || (exactUrlMatch ? ['OpenPhish Community'] : []);
  const openPhishMatched = exactUrlMatch || sources.includes('OpenPhish Community');
  const phishingDbMatched = sources.includes('Phishing.Database Active');
  const openPhishUrls = openPhishMatched
    ? (hostEntry?.urls || []).filter((u) => !u.endsWith(`://${lookupHost}/`) || exactUrlMatch)
    : [];
  if (exactUrlMatch && !openPhishUrls.includes(ioc)) openPhishUrls.unshift(ioc);
  return {
    exactUrlMatch,
    urls: hostEntry?.urls || [],
    sources,
    openPhishUrls: openPhishUrls.length ? openPhishUrls : openPhishMatched ? (hostEntry?.urls || [ioc]) : [],
    phishingDbMatched,
  };
}

export async function searchOpenPhish(query = '', limit = 60) {
  await ensurePhishingFeedsLoaded(false);
  const q = query.trim().toLowerCase();
  const filtered = q
    ? phishingListMem.filter((u) => u.toLowerCase().includes(q))
    : phishingListMem;
  return { total: filtered.length, lastUpdated: phishingLastUpdated, items: filtered.slice(0, limit) };
}

export function getOpenPhishStats() {
  return { count: phishingListMem.length + (phishingHostsMem?.size || 0), lastUpdated: phishingLastUpdated };
}

// ============================================================================
// 4. Massive IP, CIDR & Tor Intelligence (Spamhaus DROP, FireHOL L1, Blocklist.de, IPsum, GreenSnow, CINS, ET, Tor)
// ============================================================================
export async function ensureInfraReputationLoaded(force = false): Promise<void> {
  if (!force && attackerIpsMem && infraFeedsLastUpdated) {
    if (Date.now() - new Date(infraFeedsLastUpdated).getTime() < 2 * 60 * 60 * 1000) return;
  }
  if (infraFeedsRefreshing) return infraFeedsRefreshing;

  infraFeedsRefreshing = (async () => {
    const ipMap = new Map<string, IpAttackerHit>();
    const abuseMap = new Map<string, string>();
    const torSet = new Set<string>();
    const cidrs: CidrEntry[] = [];

    const addAttackerIp = (rawLine: string, source: string, weight = 2) => {
      const clean = extractIpv4FromLine(rawLine);
      if (!clean) return;
      const cur = ipMap.get(clean) || { sources: [], ipsumWeight: 0 };
      if (!cur.sources.includes(source)) cur.sources.push(source);
      if (weight > cur.ipsumWeight) cur.ipsumWeight = weight;
      ipMap.set(clean, cur);
    };

    await Promise.all([
      // 1. Spamhaus DROP (Hijacked Cybercrime CIDRs)
      fetch('https://www.spamhaus.org/drop/drop.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6500),
      })
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith(';')) continue;
            const [cidrPart, sblRef] = trimmed.split(';').map((s) => s.trim());
            const parsed = parseCidrBlock(cidrPart, 'Spamhaus DROP', sblRef);
            if (parsed) cidrs.push(parsed);
          }
        })
        .catch(() => {}),

      // 2. FireHOL Level 1 (High-Confidence Cybercrime Netblocks)
      fetch(
        'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset',
        { headers: { 'User-Agent': USER_AGENT }, signal: AbortSignal.timeout(6500) }
      )
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) continue;
            if (trimmed.includes('/')) {
              const parsed = parseCidrBlock(trimmed, 'FireHOL Level-1 Cybercrime');
              if (parsed && parsed.cidr !== '0.0.0.0/8' && !parsed.cidr.startsWith('10.') && !parsed.cidr.startsWith('192.168.') && !parsed.cidr.startsWith('127.')) {
                cidrs.push(parsed);
              }
            } else {
              addAttackerIp(trimmed, 'FireHOL Level-1', 5);
            }
          }
        })
        .catch(() => {}),

      // 3. StopForumSpam Toxic Subnets
      fetch('https://www.stopforumspam.com/downloads/toxic_ip_cidr.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(5500),
      })
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            const parsed = parseCidrBlock(line, 'StopForumSpam Toxic Subnet');
            if (parsed) cidrs.push(parsed);
          }
        })
        .catch(() => {}),

      // 4. IPsum Level 2+ (38,000+ IPs across 30+ Aggregated Blocklists)
      fetch('https://raw.githubusercontent.com/stamparm/ipsum/master/levels/2.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6500),
      })
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            if (!line || line.startsWith('#')) continue;
            addAttackerIp(line, 'IPsum (2+ Threat Lists)', 2);
          }
        })
        .catch(() => {}),

      // 4b. IPsum Level 3+ (Higher-Confidence Multi-Feed Overlap)
      fetch('https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6500),
      })
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            if (!line || line.startsWith('#')) continue;
            addAttackerIp(line, 'IPsum (3+ Threat Lists)', 4);
          }
        })
        .catch(() => {}),

      // 5. Blocklist.de (22,000+ Active Brute-Force / Exploit Attackers)
      fetch('https://lists.blocklist.de/lists/all.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6500),
      })
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            if (line && !line.startsWith('#')) addAttackerIp(line, 'Blocklist.de Active Attacker', 3);
          }
        })
        .catch(() => {}),

      // 6. GreenSnow Mass Scanners
      fetch('https://blocklist.greensnow.co/greensnow.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6000),
      })
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            if (line && !line.startsWith('#')) addAttackerIp(line, 'GreenSnow Scanner', 2);
          }
        })
        .catch(() => {}),

      // 7. CINS Score CI Army
      fetch('https://cinsscore.com/list/ci-badguys.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6000),
      })
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            if (line && !line.startsWith('#')) addAttackerIp(line, 'CINS Score CI Army', 3);
          }
        })
        .catch(() => {}),

      // 8. Proofpoint EmergingThreats Compromised IPs
      fetch('https://rules.emergingthreats.net/blockrules/compromised-ips.txt', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6000),
      })
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            if (line && !line.startsWith('#')) addAttackerIp(line, 'Proofpoint ET Compromised', 4);
          }
        })
        .catch(() => {}),

      // 9. Official Tor Project Bulk Exit Nodes
      fetch('https://check.torproject.org/torbulkexitlist', {
        headers: { 'User-Agent': USER_AGENT },
        signal: AbortSignal.timeout(6000),
      })
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            const clean = extractIpv4FromLine(line);
            if (clean) torSet.add(clean);
          }
        })
        .catch(() => {}),

      // 10a. AbuseIPDB S100 Fast 1d Feed (~2s load guarantees zero timeout on cold starts!)
      fetch(
        'https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-1d.ipv4',
        { headers: { 'User-Agent': USER_AGENT }, signal: AbortSignal.timeout(9000) }
      )
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            if (!line || line.startsWith('#')) continue;
            const hashIdx = line.indexOf('#');
            const ipPart = (hashIdx >= 0 ? line.slice(0, hashIdx) : line).trim();
            if (/^\d+\.\d+\.\d+\.\d+$/.test(ipPart)) {
              const meta = hashIdx >= 0 ? line.slice(hashIdx + 1).trim().replace(/\s+/g, ' ') : 'Verified S100 (24h)';
              abuseMap.set(ipPart, meta);
            }
          }
        })
        .catch(() => {}),

      // 10b. AbuseIPDB S100 Verified 7d Feed (115k-125k Active 100%-Confidence IPs)
      fetch(
        'https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-7d.ipv4',
        { headers: { 'User-Agent': USER_AGENT }, signal: AbortSignal.timeout(18000) }
      )
        .then(async (r) => {
          if (!r.ok) return;
          for (const line of (await r.text()).split(/\r?\n/)) {
            if (!line || line.startsWith('#')) continue;
            const hashIdx = line.indexOf('#');
            const ipPart = (hashIdx >= 0 ? line.slice(0, hashIdx) : line).trim();
            if (/^\d+\.\d+\.\d+\.\d+$/.test(ipPart)) {
              const meta = hashIdx >= 0 ? line.slice(hashIdx + 1).trim().replace(/\s+/g, ' ') : 'Verified S100 (7d)';
              if (!abuseMap.has(ipPart)) abuseMap.set(ipPart, meta);
            }
          }
        })
        .catch(() => {}),
    ]);

    if (ipMap.size > 0 || abuseMap.size > 0 || !attackerIpsMem) {
      attackerIpsMem = ipMap;
      abuseIpDbS100Mem = abuseMap;
      torExitIpsMem = torSet;
      cidrListMem = cidrs;
      infraFeedsLastUpdated = new Date().toISOString();
    }
    infraFeedsRefreshing = null;
  })();

  return infraFeedsRefreshing;
}

export async function lookupAttackerIpFeeds(ip: string): Promise<IpAttackerHit | null> {
  await ensureInfraReputationLoaded(false);
  return attackerIpsMem?.get(ip) || null;
}

export async function lookupCybercrimeCidrs(ip: string): Promise<CidrEntry[]> {
  await ensureInfraReputationLoaded(false);
  const ipInt = ipv4ToUint32(ip);
  if (ipInt === null) return [];
  const matches: CidrEntry[] = [];
  for (const c of cidrListMem) {
    if (((ipInt & c.maskInt) >>> 0) === c.netInt) {
      matches.push(c);
    }
  }
  return matches;
}

export async function lookupTorExitNode(ip: string): Promise<boolean> {
  await ensureInfraReputationLoaded(false);
  return Boolean(torExitIpsMem?.has(ip));
}

export async function lookupAbuseIpDbS100(
  ip: string
): Promise<{ listed: boolean; meta?: string }> {
  await ensureInfraReputationLoaded(false);
  const meta = abuseIpDbS100Mem?.get(ip);
  return { listed: meta !== undefined, meta };
}

export function getInfraReputationStats() {
  return {
    ipCount:
      (attackerIpsMem?.size || 0) +
      (torExitIpsMem?.size || 0) +
      (abuseIpDbS100Mem?.size || 0),
    abuseIpDbCount: abuseIpDbS100Mem?.size || 0,
    cidrCount: cidrListMem.length,
    lastUpdated: infraFeedsLastUpdated,
  };
}
