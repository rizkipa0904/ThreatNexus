import dns from 'dns/promises';
import {
  AnalyzerResult,
  IOCType,
  Language,
  PlaybookMode,
} from '../shared/types';
import {
  executeWithResilience,
  shieldedFetchJson,
} from './rateLimitShield';
import {
  lookupAttackerIpFeeds,
  lookupTorExitNode,
} from './feeds';
import { isSafePublicIp } from './security';
import {
  getStandaloneProviderCatalog,
  makeStandaloneNA,
} from './standaloneAnalyzers';

const USER_AGENT = 'Mozilla/5.0 (compatible; ThreatNexus-Enterprise/3.4)';
const tr = (lang: Language, en: string, id: string) => (lang === 'id' ? id : en);

export const getProviderCatalog = getStandaloneProviderCatalog;

function getRegistrableDomain(hostname: string): string {
  const parts = hostname.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return hostname.toLowerCase();
  const twoPartTlds = new Set([
    'co.id', 'ac.id', 'go.id', 'or.id', 'web.id', 'my.id',
    'co.uk', 'org.uk', 'com.au', 'com.sg', 'co.jp', 'com.br',
  ]);
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (twoPartTlds.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

// ============================================================================
// 1. Shodan InternetDB
// ============================================================================
export async function analyzeShodanInternetDb(
  ip: string,
  lang: Language,
  forceRefresh = false,
  pivotedFrom?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  const { data, cached, providerUsed } = await executeWithResilience(
    `shodan:${ip}`,
    {
      forceRefresh,
      ttlMs: 45 * 60 * 1000,
      providers: [
        {
          name: 'Shodan InternetDB',
          run: async () => {
            const res = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {
              headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
              signal: AbortSignal.timeout(5000),
            });
            if (res.status === 404) {
              return { notFound: true, ports: [] as number[], vulns: [] as string[], tags: [] as string[], hostnames: [] as string[], cpes: [] as string[] };
            }
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            return (await res.json()) as {
              notFound?: boolean;
              ports?: number[];
              cpes?: string[];
              hostnames?: string[];
              tags?: string[];
              vulns?: string[];
            };
          },
        },
      ],
      fallbackValue: { notFound: true, ports: [], vulns: [], tags: [], hostnames: [], cpes: [] },
    }
  );

  if (data.notFound) {
    return {
      providerId: 'shodan_internetdb',
      providerName: 'Shodan InternetDB',
      category: 'Exposure & Infrastructure',
      status: 'clean',
      verdictSummary: tr(
        lang,
        'No publicly exposed TCP ports or indexed CVEs observed.',
        'Tidak ada port TCP terbuka atau CVE publik yang terindeks.'
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached,
      failoverSource: providerUsed,
      pivotedFrom,
      metrics: [{ label: 'Open Ports', value: 0, highlight: 'success' }],
      tags: [],
      links: [{ label: 'Shodan Host', url: `https://www.shodan.io/host/${ip}` }],
      highlights: [],
      raw: data as Record<string, unknown>,
    };
  }

  const ports = data.ports || [];
  const vulns = data.vulns || [];
  const tags = data.tags || [];
  const hostnames = data.hostnames || [];
  const cpes = data.cpes || [];
  const riskyPorts = ports.filter((p) =>
    [21, 23, 445, 1433, 3306, 3389, 4444, 5432, 5900, 5985, 6379, 9200, 27017, 50050].includes(p)
  );

  let pts = 0;
  if (vulns.length > 0) pts += Math.min(32, 12 + vulns.length * 4);
  if (riskyPorts.length > 0) pts += Math.min(14, riskyPorts.length * 4);
  if (tags.includes('compromised') || tags.includes('malware') || tags.includes('c2')) pts += 38;
  if (tags.includes('tor') || tags.includes('scanner')) pts += 16;

  const status =
    vulns.length >= 3 || tags.includes('compromised') || tags.includes('c2')
      ? 'malicious'
      : vulns.length > 0 || riskyPorts.length > 0 || tags.includes('scanner')
      ? 'suspicious'
      : 'info';

  return {
    providerId: 'shodan_internetdb',
    providerName: 'Shodan InternetDB',
    category: 'Exposure & Infrastructure',
    status,
    verdictSummary:
      vulns.length > 0
        ? tr(
            lang,
            `${ports.length} open port(s) & ${vulns.length} CVE vulnerability(ies) indexed.`,
            `${ports.length} port terbuka & ${vulns.length} kerentanan CVE terindeks.`
          )
        : tr(
            lang,
            `${ports.length} open port(s) exposed with 0 indexed CVEs.`,
            `${ports.length} port terbuka tanpa CVE terindeks.`
          ),
    scoreContribution: pts,
    latencyMs: Date.now() - t0,
    cached,
    failoverSource: providerUsed,
    pivotedFrom,
    metrics: [
      { label: 'Open Ports', value: ports.length, highlight: riskyPorts.length ? 'warning' : 'info' },
      { label: 'CVEs', value: vulns.length, highlight: vulns.length ? 'danger' : 'success' },
      { label: 'CPEs', value: cpes.length },
      { label: 'Hostnames', value: hostnames.length },
    ],
    tags,
    links: [{ label: 'Shodan.io', url: `https://www.shodan.io/host/${ip}` }],
    highlights: [
      ...(ports.length ? [`Ports: ${ports.slice(0, 12).join(', ')}`] : []),
      ...(vulns.length ? [`CVEs: ${vulns.slice(0, 6).join(', ')}`] : []),
    ],
    raw: data as Record<string, unknown>,
  };
}

// ============================================================================
// 2. AlienVault OTX Exchange (Shielded)
// ============================================================================
export async function analyzeAlienVaultOtx(
  ioc: string,
  iocType: IOCType,
  lang: Language,
  forceRefresh = false
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  const typeMap: Record<IOCType, string> = {
    ipv4: 'IPv4',
    ipv6: 'IPv6',
    domain: 'domain',
    url: 'url',
    md5: 'file',
    sha1: 'file',
    sha256: 'file',
    cve: 'cve',
  };
  const otxType = typeMap[iocType];
  const encodedIoc = encodeURIComponent(ioc);

  const { data, cached, providerUsed } = await executeWithResilience(
    `otx:${iocType}:${ioc}`,
    {
      forceRefresh,
      ttlMs: 30 * 60 * 1000,
      providers: [
        {
          name: 'AlienVault OTX',
          run: async () => {
            const headers = { 'User-Agent': USER_AGENT, Accept: 'application/json' };
            const general = await shieldedFetchJson<Record<string, unknown>>(
              `https://otx.alienvault.com/api/v1/indicators/${otxType}/${encodedIoc}/general`,
              { headers, timeoutMs: 5200, accept404Json: true }
            );
            let passiveDnsCount = 0;
            let passiveIps: string[] = [];
            if (iocType === 'domain' || iocType === 'ipv4') {
              try {
                const pdnsJson = await shieldedFetchJson<{
                  count?: number;
                  passive_dns?: { address?: string; hostname?: string }[];
                }>(
                  `https://otx.alienvault.com/api/v1/indicators/${otxType}/${encodedIoc}/passive_dns`,
                  { headers, timeoutMs: 3500 }
                );
                passiveDnsCount = pdnsJson.count || 0;
                passiveIps = (pdnsJson.passive_dns || [])
                  .map((r) => r.address || r.hostname || '')
                  .filter(Boolean)
                  .slice(0, 8);
              } catch {
                // optional
              }
            }
            return { general, passiveDnsCount, passiveIps };
          },
        },
      ],
      fallbackValue: { general: {}, passiveDnsCount: 0, passiveIps: [] },
    }
  );

  const general = data.general || {};
  const pulseInfo = (general.pulse_info || {}) as {
    count?: number;
    pulses?: {
      name?: string;
      adversary?: string;
      tags?: string[];
      malware_families?: { display_name?: string }[] | string[];
      attack_ids?: { id?: string }[] | string[];
    }[];
  };
  const pulseCount = pulseInfo.count || 0;
  const pulses = Array.isArray(pulseInfo.pulses) ? pulseInfo.pulses : [];
  const validation = Array.isArray(general.validation)
    ? (general.validation as { source?: string; name?: string; message?: string }[])
    : [];
  const hasCloudRangeNote = validation.some(
    (v) =>
      (v.source || '').toLowerCase() === 'cloud' ||
      /cloud provider|aws|amazon|digitalocean|linode|vultr|hetzner|ovh/i.test(
        `${v.name || ''} ${v.message || ''}`
      )
  );
  const hasAuthoritativeDomainWhitelist = validation.some((v) =>
    ['akamai', 'alexa', 'majestic', 'cisco_umbrella', 'tranco', 'whitelist'].includes(
      (v.source || '').toLowerCase()
    )
  );
  const isWhitelistedInOtx =
    !['md5', 'sha1', 'sha256', 'cve'].includes(iocType) &&
    !hasCloudRangeNote &&
    ((iocType === 'domain' || iocType === 'url')
      ? hasAuthoritativeDomainWhitelist
      : hasAuthoritativeDomainWhitelist && pulseCount < 3);

  const tagsSet = new Set<string>();
  const malwareSet = new Set<string>();
  const adversarySet = new Set<string>();
  const attackIdSet = new Set<string>();

  for (const p of pulses.slice(0, 20)) {
    if (p.adversary?.trim()) adversarySet.add(p.adversary.trim());
    for (const t of p.tags || []) if (t && t.length <= 32) tagsSet.add(t.toLowerCase());
    for (const m of p.malware_families || []) {
      if (typeof m === 'string' && m) malwareSet.add(m);
      else if (m && typeof m === 'object' && m.display_name) malwareSet.add(m.display_name);
    }
    for (const a of p.attack_ids || []) {
      if (typeof a === 'string' && a) attackIdSet.add(a);
      else if (a && typeof a === 'object' && a.id) attackIdSet.add(a.id);
    }
  }

  let pts = 0;
  let status: AnalyzerResult['status'] = 'clean';
  if (isWhitelistedInOtx) {
    status = 'benign';
    pts = -20;
  } else if (malwareSet.size > 0 || adversarySet.size > 0 || pulseCount >= 4) {
    status = 'malicious';
    pts = Math.min(55, 26 + pulseCount * 3 + malwareSet.size * 10);
  } else if (pulseCount >= 1) {
    status = 'suspicious';
    pts = 16 + pulseCount * 5;
  }

  const baseIndicator = (general.base_indicator || {}) as Record<string, unknown>;

  return {
    providerId: 'otx',
    providerName: 'AlienVault OTX Exchange',
    category: 'Malware, Phishing & C2',
    status,
    verdictSummary: isWhitelistedInOtx
      ? tr(
          lang,
          `Validated as whitelisted infrastructure in OTX (${pulseCount} pulse references).`,
          `Tervalidasi sebagai infrastruktur whitelist di OTX (${pulseCount} referensi pulse).`
        )
      : pulseCount > 0
      ? tr(
          lang,
          `Referenced in ${pulseCount} OTX Threat Pulse report(s)${
            malwareSet.size ? ` • Malware: ${Array.from(malwareSet).slice(0, 3).join(', ')}` : ''
          }.`,
          `Tercantum dalam ${pulseCount} laporan OTX Threat Pulse${
            malwareSet.size ? ` • Malware: ${Array.from(malwareSet).slice(0, 3).join(', ')}` : ''
          }.`
        )
      : tr(lang, '0 active threat pulses in AlienVault OTX.', '0 laporan ancaman aktif di AlienVault OTX.'),
    scoreContribution: pts,
    latencyMs: Date.now() - t0,
    cached,
    failoverSource: providerUsed,
    metrics: [
      {
        label: 'Threat Pulses',
        value: pulseCount,
        highlight: isWhitelistedInOtx ? 'info' : pulseCount >= 4 ? 'danger' : pulseCount > 0 ? 'warning' : 'success',
      },
      { label: 'Malware Families', value: malwareSet.size, highlight: malwareSet.size ? 'danger' : 'neutral' },
      { label: 'APT Actors', value: adversarySet.size, highlight: adversarySet.size ? 'danger' : 'neutral' },
      { label: 'Passive DNS', value: data.passiveDnsCount || 0, highlight: 'info' },
    ],
    tags: Array.from(tagsSet).slice(0, 12),
    links: [
      {
        label: 'OTX Portal',
        url: `https://otx.alienvault.com/indicator/${otxType.toLowerCase()}/${encodeURIComponent(ioc)}`,
      },
    ],
    highlights: pulses
      .slice(0, 3)
      .map((p) => (p.name ? `Pulse: "${p.name}"` : ''))
      .filter(Boolean),
    raw: {
      pulseCount,
      whitelisted: isWhitelistedInOtx,
      malwareFamilies: Array.from(malwareSet),
      adversaries: Array.from(adversarySet),
      attackIds: Array.from(attackIdSet),
      passiveIps: data.passiveIps || [],
      md5: baseIndicator.indicator || general.md5,
    },
  };
}

// ============================================================================
// 5. Tor Exit Node & Proxy/Hosting Telemetry
// ============================================================================
export async function analyzeTorAndAnonymizer(
  ip: string,
  lang: Language,
  isProxyFromGeo = false,
  isHostingFromGeo = false,
  pivotedFrom?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  const isTor = await lookupTorExitNode(ip);

  let status: AnalyzerResult['status'] = 'clean';
  let pts = 0;
  const tags: string[] = [];

  if (isTor) {
    status = 'malicious';
    pts = 38;
    tags.push('tor', 'tor-exit-node', 'anonymizer');
  } else if (isProxyFromGeo) {
    status = 'suspicious';
    pts = 18;
    tags.push('open-proxy-or-vpn');
  } else if (isHostingFromGeo) {
    status = 'info';
    tags.push('datacenter-hosting');
  }

  return {
    providerId: 'tor_project',
    providerName: 'Tor Project Exit Directory',
    category: 'Exposure & Infrastructure',
    status,
    verdictSummary: isTor
      ? tr(
          lang,
          'ACTIVE TOR EXIT NODE! Listed in the official Tor Project bulk exit directory.',
          'NODE EXIT TOR AKTIF! Terdaftar dalam direktori resmi Tor Project.'
        )
      : isProxyFromGeo
      ? tr(
          lang,
          'Identified as anonymizing proxy / VPN / relay endpoint.',
          'Teridentifikasi sebagai endpoint proxy / VPN anonim.'
        )
      : isHostingFromGeo
      ? tr(
          lang,
          'Cloud / Datacenter hosting IP (not residential ISP, 0 Tor exit activity).',
          'IP Cloud / Datacenter hosting (bukan jaringan residensial, 0 aktivitas Tor).'
        )
      : tr(
          lang,
          'Not listed as a Tor exit node or open anonymizing proxy.',
          'Bukan merupakan Tor exit node maupun proxy anonim terbuka.'
        ),
    scoreContribution: pts,
    latencyMs: Date.now() - t0,
    cached: true,
    pivotedFrom,
    metrics: [
      { label: 'Tor Exit Node', value: isTor ? 'YES (ACTIVE)' : 'NO', highlight: isTor ? 'danger' : 'success' },
      { label: 'VPN / Proxy Flag', value: isProxyFromGeo ? 'YES' : 'NO', highlight: isProxyFromGeo ? 'warning' : 'neutral' },
      { label: 'Datacenter Hosting', value: isHostingFromGeo ? 'YES' : 'NO', highlight: 'info' },
    ],
    tags,
    links: [{ label: 'Tor Metrics Relay Search', url: `https://metrics.torproject.org/rs.html#search/${ip}` }],
    highlights: [],
    raw: { isTor, isProxyFromGeo, isHostingFromGeo },
  };
}

// ============================================================================
// 6. Multi-Provider Geo, ISP & Team Cymru BGP Failover Chain (Zero Rate-Limit!)
// ============================================================================
async function queryTeamCymruBgp(ip: string) {
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return null;
  const rev = ip.split('.').reverse().join('.');
  try {
    const txtRows = await dns.resolveTxt(`${rev}.origin.asn.cymru.com`);
    const flat = txtRows.flat().join(' ');
    const parts = flat.split('|').map((s) => s.trim());
    if (parts.length >= 4) {
      return {
        asn: parts[0] ? `AS${parts[0].split(' ')[0]}` : undefined,
        bgpPrefix: parts[1] || undefined,
        country: parts[2] || undefined,
        rir: parts[3]?.toUpperCase() || undefined,
      };
    }
  } catch {
    // ignore
  }
  return null;
}

export async function analyzeIpGeoAndBgpSplit(
  ip: string,
  lang: Language,
  forceRefresh = false,
  pivotedFrom?: string
): Promise<{
  ipGeoRes: AnalyzerResult;
  cymruBgpRes: AnalyzerResult;
  raw: Record<string, unknown>;
}> {
  const t0 = Date.now();
  const bgpPromise = queryTeamCymruBgp(ip);

  const { data: geo, cached, providerUsed } = await executeWithResilience<{
    country?: string;
    region?: string;
    city?: string;
    org?: string;
    asn?: string;
    hostname?: string;
    loc?: string;
    anycast?: boolean;
    proxy?: boolean;
    hosting?: boolean;
  }>(`geo:${ip}`, {
    forceRefresh,
    ttlMs: 2 * 60 * 60 * 1000,
    providers: [
      // Primary: ip-api with extended proxy/hosting fields + high reliability
      {
        name: 'ip-api Extended',
        run: async () => {
          const j = await shieldedFetchJson<{
            status?: string;
            countryCode?: string;
            regionName?: string;
            city?: string;
            isp?: string;
            org?: string;
            as?: string;
            reverse?: string;
            lat?: number;
            lon?: number;
            proxy?: boolean;
            hosting?: boolean;
          }>(
            `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,countryCode,regionName,city,lat,lon,isp,org,as,reverse,proxy,hosting`,
            { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 4200 }
          );
          if (j.status !== 'success') throw new Error('ip-api non-success');
          const asnMatch = (j.as || '').match(/^(AS\d+)\s*(.*)$/i);
          return {
            country: j.countryCode,
            region: j.regionName,
            city: j.city,
            org: j.as || j.org || j.isp,
            asn: asnMatch ? asnMatch[1].toUpperCase() : undefined,
            hostname: j.reverse || undefined,
            loc: j.lat !== undefined && j.lon !== undefined ? `${j.lat},${j.lon}` : undefined,
            proxy: Boolean(j.proxy),
            hosting: Boolean(j.hosting),
          };
        },
      },
      // Failover 1: IPinfo.io
      {
        name: 'IPinfo.io Failover',
        run: async () => {
          const j = await shieldedFetchJson<{
            hostname?: string;
            city?: string;
            region?: string;
            country?: string;
            loc?: string;
            org?: string;
            anycast?: boolean;
          }>(`https://ipinfo.io/${encodeURIComponent(ip)}/json`, {
            headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
            timeoutMs: 4200,
          });
          if (!j.country && !j.org) throw new Error('Empty IPinfo');
          return j;
        },
      },
      // Failover 2: RIPE Stat Network Info
      {
        name: 'RIPE Stat Failover',
        run: async () => {
          const j = await shieldedFetchJson<{
            data?: { asns?: string[]; prefix?: string };
          }>(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`, {
            headers: { 'User-Agent': USER_AGENT },
            timeoutMs: 4500,
          });
          const asn = j.data?.asns?.[0] ? `AS${j.data.asns[0]}` : undefined;
          return { org: asn, asn };
        },
      },
    ],
    fallbackValue: {},
  });

  const bgp = await bgpPromise;
  const country = geo.country || bgp?.country;
  const locStr = [geo.city, geo.region, country].filter(Boolean).join(', ');
  const asnLabel = geo.org || bgp?.asn || 'Autonomous System';
  const dt = Date.now() - t0;

  const ipGeoRes: AnalyzerResult = {
    providerId: 'ip_geo',
    providerName: 'IP Geolocation & ISP',
    category: 'Exposure & Infrastructure',
    status: 'info',
    verdictSummary: `${asnLabel} — ${locStr || 'Global'}${geo.hosting ? ' (Datacenter/Hosting)' : ''}`,
    moduleScore: 0,
    scoreContribution: 0,
    latencyMs: dt,
    cached,
    failoverSource: providerUsed,
    pivotedFrom,
    metrics: [
      { label: 'Location', value: locStr || '—', highlight: 'info' },
      { label: 'ASN / Org', value: asnLabel, highlight: 'info' },
      { label: 'Network Type', value: geo.anycast ? 'Anycast' : geo.hosting ? 'Hosting' : 'ISP' },
      { label: 'Proxy / VPN', value: geo.proxy ? 'YES' : 'NO', highlight: geo.proxy ? 'warning' : 'neutral' },
    ],
    tags: [...(geo.anycast ? ['anycast'] : []), ...(geo.hosting ? ['hosting'] : [])],
    links: [{ label: 'IPinfo.io', url: `https://ipinfo.io/${ip}` }],
    highlights: geo.hostname ? [`Reverse Host: ${geo.hostname}`] : [],
    raw: { ...geo, country },
  };

  const cymruBgpRes: AnalyzerResult = {
    providerId: 'cymru_bgp',
    providerName: 'Team Cymru BGP ASN',
    category: 'Exposure & Infrastructure',
    status: 'info',
    verdictSummary: bgp?.bgpPrefix
      ? `Authoritative BGP Route ${bgp.bgpPrefix} originated by ${bgp.asn || 'ASN'} (${bgp.rir || 'RIR'}).`
      : tr(lang, 'No Team Cymru BGP origin route returned for this IP.', 'Tidak ada rute BGP Team Cymru untuk IP ini.'),
    moduleScore: 0,
    scoreContribution: 0,
    latencyMs: dt,
    cached: false,
    failoverSource: 'origin.asn.cymru.com DNS',
    pivotedFrom,
    metrics: [
      { label: 'Origin ASN', value: bgp?.asn || geo.asn || '—', highlight: 'info' },
      { label: 'BGP CIDR Prefix', value: bgp?.bgpPrefix || '—', highlight: 'info' },
      { label: 'Registry RIR', value: bgp?.rir || '—' },
    ],
    tags: [],
    links: [{ label: 'Team Cymru IP-to-ASN', url: 'https://www.team-cymru.com/ip-asn-mapping' }],
    highlights: bgp?.bgpPrefix ? [`Route: ${bgp.bgpPrefix} (${bgp.asn || ''})`] : [],
    raw: (bgp || null) as Record<string, unknown> | null,
  };

  return { ipGeoRes, cymruBgpRes, raw: { ...geo, country, bgp } };
}

// ============================================================================
// 7. GreyNoise Community + Resilient Scanner/Benign Failover
// ============================================================================
export async function analyzeGreyNoise(
  ip: string,
  lang: Language,
  forceRefresh = false,
  pivotedFrom?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  const { data, cached, providerUsed } = await executeWithResilience<{
    noise?: boolean;
    riot?: boolean;
    classification?: string;
    name?: string;
    link?: string;
    last_seen?: string;
    heuristicFallback?: boolean;
  }>(`greynoise:${ip}`, {
    forceRefresh,
    ttlMs: 60 * 60 * 1000,
    providers: [
      {
        name: 'GreyNoise Community',
        run: async () =>
          shieldedFetchJson(
            `https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`,
            {
              headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
              timeoutMs: 4500,
              accept404Json: true,
            }
          ),
      },
      // Failover: Local Scanner/Feed Heuristic so rate limits NEVER occur!
      {
        name: 'Local Scanner Telemetry Shield',
        run: async () => {
          const attacker = await lookupAttackerIpFeeds(ip);
          const knownBenign = ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9'].includes(ip);
          if (knownBenign) {
            return { noise: false, riot: true, classification: 'benign', name: 'Verified Core DNS', heuristicFallback: true };
          }
          if (attacker) {
            return { noise: true, riot: false, classification: 'malicious', name: attacker.sources[0], heuristicFallback: true };
          }
          return { noise: false, riot: false, classification: 'unknown', heuristicFallback: true };
        },
      },
    ],
  });

  const isRiot = Boolean(data.riot);
  const isNoise = Boolean(data.noise);
  const classification = (data.classification || 'unknown').toLowerCase();

  let status: AnalyzerResult['status'] = 'clean';
  let pts = 0;
  let summary = tr(
    lang,
    'No mass opportunistic internet scanning activity observed.',
    'Tidak teramati melakukan aktivitas pemindaian massal internet.'
  );

  if (isRiot && classification !== 'malicious') {
    status = 'benign';
    pts = -35;
    summary = tr(
      lang,
      `Verified RIOT benign business service (${data.name || 'Trusted Provider'}).`,
      `Terverifikasi layanan bisnis resmi RIOT (${data.name || 'Trusted Provider'}).`
    );
  } else if (classification === 'malicious') {
    status = 'malicious';
    pts = 32;
    summary = tr(
      lang,
      `Active opportunistic malicious internet scanner (${data.name || 'Scanner'}).`,
      `Aktif melakukan pemindaian berbahaya di internet (${data.name || 'Scanner'}).`
    );
  } else if (isNoise) {
    status = classification === 'benign' ? 'benign' : 'suspicious';
    pts = classification === 'benign' ? -15 : 14;
    summary = tr(
      lang,
      `Observed on internet background noise sensors (${classification}).`,
      `Teramati pada sensor kebisingan latar internet (${classification}).`
    );
  }

  return {
    providerId: 'greynoise',
    providerName: 'GreyNoise & Scanner Intelligence',
    category: 'Exposure & Infrastructure',
    status,
    verdictSummary: summary,
    scoreContribution: pts,
    latencyMs: Date.now() - t0,
    cached,
    failoverSource: providerUsed,
    pivotedFrom,
    metrics: [
      {
        label: 'Classification',
        value: classification.toUpperCase(),
        highlight: classification === 'malicious' ? 'danger' : isRiot ? 'success' : 'neutral',
      },
      { label: 'Internet Scanner', value: isNoise ? 'YES' : 'NO', highlight: isNoise ? 'warning' : 'neutral' },
      { label: 'RIOT Benign', value: isRiot ? 'YES' : 'NO', highlight: isRiot ? 'success' : 'neutral' },
      { label: 'Actor / Source', value: data.name || '—' },
    ],
    tags: [
      ...(isNoise ? ['internet-scanner'] : []),
      ...(isRiot ? ['greynoise-riot-benign'] : []),
    ],
    links: [{ label: 'GreyNoise Viz', url: data.link || `https://viz.greynoise.io/ip/${ip}` }],
    highlights: data.last_seen ? [`Last Seen: ${data.last_seen}`] : [],
    raw: data as Record<string, unknown>,
  };
}

// ============================================================================
// 8. URLScan.io Web Sandbox (Shielded + Failover)
// ============================================================================
export async function analyzeUrlScan(
  ioc: string,
  iocType: IOCType,
  lang: Language,
  extractedHost?: string,
  forceRefresh = false
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  if (!['domain', 'url', 'ipv4', 'sha256'].includes(iocType)) {
    return {
      providerId: 'urlscan',
      providerName: 'URLScan.io Web Sandbox',
      category: 'Malware, Phishing & C2',
      status: 'not_applicable',
      verdictSummary: tr(
        lang,
        'Applicable to Domain, URL, IPv4, and SHA256.',
        'Berlaku untuk Domain, URL, IPv4, dan SHA256.'
      ),
      scoreContribution: 0,
      latencyMs: 0,
      cached: false,
      metrics: [],
      tags: [],
      links: [],
      highlights: [],
      raw: null,
    };
  }

  let q = '';
  if (iocType === 'domain') q = `page.domain:"${ioc}"`;
  else if (iocType === 'url') q = `page.domain:"${extractedHost || ioc}"`;
  else if (iocType === 'ipv4') q = `page.ip:"${ioc}"`;
  else q = `hash:"${ioc}"`;

  const { data, cached, providerUsed } = await executeWithResilience<{
    total?: number;
    results?: {
      verdicts?: { overall?: { malicious?: boolean; tags?: string[] } };
      page?: { url?: string; server?: string };
      task?: { time?: string };
    }[];
  }>(`urlscan:${iocType}:${ioc}`, {
    forceRefresh,
    ttlMs: 30 * 60 * 1000,
    providers: [
      {
        name: 'URLScan.io API',
        run: async () =>
          shieldedFetchJson(
            `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(q)}&size=10`,
            { headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' }, timeoutMs: 4800 }
          ),
      },
    ],
    fallbackValue: { total: 0, results: [] },
  });

  const results = Array.isArray(data.results) ? data.results : [];
  const totalScans = data.total ?? results.length;
  const malHits = results.filter((r) => r.verdicts?.overall?.malicious);
  const scanTags = Array.from(new Set(results.flatMap((r) => r.verdicts?.overall?.tags || [])));

  return {
    providerId: 'urlscan',
    providerName: 'URLScan.io Web Sandbox',
    category: 'Malware, Phishing & C2',
    status: malHits.length > 0 ? 'malicious' : results.length > 0 ? 'info' : 'clean',
    verdictSummary:
      malHits.length > 0
        ? tr(
            lang,
            `MALICIOUS on URLScan.io! ${malHits.length} sandbox execution(s) flagged malicious.`,
            `BERBAHAYA di URLScan.io! ${malHits.length} eksekusi sandbox menandai berbahaya.`
          )
        : totalScans > 0
        ? tr(
            lang,
            `${totalScans} historical web sandbox scan(s) recorded with 0 malicious verdicts.`,
            `${totalScans} riwayat pemindaian web sandbox tercatat tanpa vonis berbahaya.`
          )
        : tr(lang, '0 suspicious web sandbox scans recorded.', '0 pemindaian sandbox mencurigakan tercatat.'),
    scoreContribution: malHits.length > 0 ? Math.min(50, 32 + malHits.length * 6) : 0,
    latencyMs: Date.now() - t0,
    cached,
    failoverSource: providerUsed,
    metrics: [
      { label: 'Sandbox Scans', value: totalScans, highlight: 'info' },
      { label: 'Malicious Verdicts', value: malHits.length, highlight: malHits.length ? 'danger' : 'success' },
      { label: 'HTTP Server', value: results[0]?.page?.server || '—' },
    ],
    tags: scanTags.slice(0, 8),
    links: [{ label: 'URLScan Search', url: `https://urlscan.io/search/#${encodeURIComponent(q)}` }],
    highlights: results.slice(0, 2).map((r) => `${r.page?.url || ioc} (${r.task?.time?.slice(0, 10) || ''})`),
    raw: { totalScans, maliciousCount: malHits.length },
  };
}

// ============================================================================
// 12. Team Cymru Malware Hash Registry (DNS TXT Multi-AV Consensus)
// ============================================================================
export async function analyzeTeamCymruMhr(
  hash: string,
  iocType: IOCType,
  lang: Language,
  pivotedMd5OrSha1?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  if (!['md5', 'sha1', 'sha256'].includes(iocType)) {
    return {
      providerId: 'cymru_mhr',
      providerName: 'Team Cymru Malware Hash Registry',
      category: 'Malware, Phishing & C2',
      status: 'not_applicable',
      verdictSummary: tr(lang, 'Applicable to File Hashes (MD5/SHA1/SHA256).', 'Berlaku untuk File Hash (MD5/SHA1/SHA256).'),
      scoreContribution: 0,
      latencyMs: 0,
      cached: false,
      metrics: [],
      tags: [],
      links: [],
      highlights: [],
      raw: null,
    };
  }

  const queryHash = iocType === 'md5' || iocType === 'sha1' ? hash : pivotedMd5OrSha1 || '';
  if (!queryHash) {
    return {
      providerId: 'cymru_mhr',
      providerName: 'Team Cymru Malware Hash Registry',
      category: 'Malware, Phishing & C2',
      status: 'info',
      verdictSummary: tr(
        lang,
        'DNS MHR queries MD5/SHA1 (no public MD5 cross-reference found for this SHA256).',
        'Protokol DNS MHR menggunakan MD5/SHA1 (tidak ada referensi silang MD5 publik untuk SHA256 ini).'
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached: false,
      metrics: [],
      tags: [],
      links: [{ label: 'Team Cymru MHR', url: 'https://www.team-cymru.com/mhr' }],
      highlights: [],
      raw: null,
    };
  }

  try {
    const rows = await Promise.race([
      dns.resolveTxt(`${queryHash.toLowerCase()}.malware.hash.cymru.com`),
      new Promise<string[][]>((_, rej) => setTimeout(() => rej(new Error('t')), 3200)),
    ]);
    const flat = rows.flat().join(' ').trim();
    const [tsStr, pctStr] = flat.split(/\s+/);
    const avPercent = Number(pctStr) || 50;
    const lastSeenDate = tsStr ? new Date(Number(tsStr) * 1000).toISOString().slice(0, 10) : '—';

    return {
      providerId: 'cymru_mhr',
      providerName: 'Team Cymru Malware Hash Registry',
      category: 'Malware, Phishing & C2',
      status: 'malicious',
      verdictSummary: tr(
        lang,
        `MALWARE DETECTED by ${avPercent}% of AV engines in Team Cymru MHR!`,
        `TERDETEKSI MALWARE oleh ${avPercent}% engine AV di Team Cymru MHR!`
      ),
      scoreContribution: Math.min(68, 30 + Math.round(avPercent * 0.38)),
      latencyMs: Date.now() - t0,
      cached: false,
      pivotedFrom: iocType === 'sha256' ? `MD5 ${queryHash}` : undefined,
      metrics: [
        { label: 'AV Hit Consensus', value: `${avPercent}%`, highlight: 'danger' },
        { label: 'Last Seen', value: lastSeenDate },
      ],
      tags: ['malware-hash', 'cymru-mhr-hit'],
      links: [{ label: 'Team Cymru MHR', url: 'https://www.team-cymru.com/mhr' }],
      highlights: [`AV Consensus: ${avPercent}% detection rate`],
      raw: { queryHash, avPercent, lastSeenDate },
    };
  } catch {
    return {
      providerId: 'cymru_mhr',
      providerName: 'Team Cymru Malware Hash Registry',
      category: 'Malware, Phishing & C2',
      status: 'clean',
      verdictSummary: tr(
        lang,
        '0% malware detection in Team Cymru Malware Hash Registry.',
        '0% deteksi malware pada Team Cymru Malware Hash Registry.'
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached: false,
      metrics: [{ label: 'MHR Hit Rate', value: '0% (Clean)', highlight: 'success' }],
      tags: [],
      links: [{ label: 'Team Cymru MHR', url: 'https://www.team-cymru.com/mhr' }],
      highlights: [],
      raw: { matched: false },
    };
  }
}

// ============================================================================
// 13. CIRCL CVE v5.1 + NIST NVD v2.0 Failover & NIST NSRL Hashlookup
// ============================================================================
export async function analyzeCirclCveAndNsrlSplit(
  ioc: string,
  iocType: IOCType,
  lang: Language,
  forceRefresh = false
): Promise<{ circlCveRes: AnalyzerResult; circlNsrlRes: AnalyzerResult }> {
  const t0 = Date.now();
  const cveNa = makeStandaloneNA(
    'circl_nvd_cve',
    'CIRCL CVE / NIST NVD',
    'Vulnerability & ATT&CK',
    tr(lang, 'Applicable to CVE indicators.', 'Berlaku untuk indikator CVE.')
  );
  const nsrlNa = makeStandaloneNA(
    'circl_nsrl',
    'CIRCL Hashlookup (NIST NSRL)',
    'Malware, Phishing & C2',
    tr(lang, 'Applicable to File Hashes (MD5/SHA1/SHA256).', 'Berlaku untuk File Hash (MD5/SHA1/SHA256).')
  );

  if (iocType === 'cve') {
    const { data, cached, providerUsed } = await executeWithResilience<{
      cvssScore: number | null;
      severity: string;
      description: string;
      notFound?: boolean;
    }>(`cve_detail:${ioc}`, {
      forceRefresh,
      ttlMs: 6 * 60 * 60 * 1000,
      providers: [
        {
          name: 'CIRCL CVE v5.1',
          run: async () => {
            const raw = await shieldedFetchJson<Record<string, unknown>>(
              `https://cve.circl.lu/api/cve/${encodeURIComponent(ioc)}`,
              { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 4800 }
            );
            const cna = (((raw as { containers?: { cna?: Record<string, unknown> } }).containers || {}).cna || {}) as Record<string, unknown>;
            const descriptions = Array.isArray(cna.descriptions) ? (cna.descriptions as { lang?: string; value?: string }[]) : [];
            const desc = descriptions.find((d) => d.lang?.startsWith('en'))?.value || String((raw as { summary?: string }).summary || '');
            if (!desc) throw new Error('Empty CIRCL CVE');
            let cvssScore: number | null = null;
            let severity = 'UNKNOWN';
            const metricsArr = Array.isArray(cna.metrics)
              ? (cna.metrics as Record<string, { baseScore?: number; baseSeverity?: string }>[])
              : [];
            for (const m of metricsArr) {
              const v = m.cvssV3_1 || m.cvssV3_0 || m.cvssV4_0 || m.cvssV2_0;
              if (v && typeof v.baseScore === 'number') {
                cvssScore = v.baseScore;
                severity = (v.baseSeverity || '').toUpperCase() || (cvssScore >= 9 ? 'CRITICAL' : cvssScore >= 7 ? 'HIGH' : 'MEDIUM');
                break;
              }
            }
            return { cvssScore, severity, description: desc };
          },
        },
        {
          name: 'NIST NVD v2.0 Failover',
          run: async () => {
            const nvd = await shieldedFetchJson<{
              vulnerabilities?: {
                cve?: {
                  descriptions?: { lang?: string; value?: string }[];
                  metrics?: {
                    cvssMetricV31?: { cvssData?: { baseScore?: number; baseSeverity?: string } }[];
                  };
                };
              }[];
            }>(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(ioc)}`, {
              headers: { 'User-Agent': USER_AGENT },
              timeoutMs: 5200,
            });
            const cveObj = nvd.vulnerabilities?.[0]?.cve;
            if (!cveObj) throw new Error('Not in NVD');
            const desc = cveObj.descriptions?.find((d) => d.lang === 'en')?.value || 'NVD Vulnerability Record';
            const v31 = cveObj.metrics?.cvssMetricV31?.[0]?.cvssData;
            return {
              cvssScore: v31?.baseScore ?? null,
              severity: (v31?.baseSeverity || 'HIGH').toUpperCase(),
              description: desc,
            };
          },
        },
      ],
      fallbackValue: { cvssScore: null, severity: 'UNKNOWN', description: '', notFound: true },
    });

    if (data.notFound) {
      return {
        circlNsrlRes: nsrlNa,
        circlCveRes: {
          providerId: 'circl_nvd_cve',
          providerName: 'CIRCL CVE / NIST NVD',
          category: 'Vulnerability & ATT&CK',
          status: 'not_found',
          verdictSummary: tr(lang, 'CVE record not yet published in CIRCL/NVD.', 'Data CVE belum dipublikasikan di CIRCL/NVD.'),
          moduleScore: 0,
          scoreContribution: 0,
          latencyMs: Date.now() - t0,
          cached,
          metrics: [],
          tags: [],
          links: [{ label: 'NVD NIST', url: `https://nvd.nist.gov/vuln/detail/${ioc}` }],
          highlights: [],
          raw: null,
        },
      };
    }

    const pts = data.cvssScore !== null ? (data.cvssScore >= 9 ? 42 : data.cvssScore >= 7 ? 28 : 15) : 15;
    return {
      circlNsrlRes: nsrlNa,
      circlCveRes: {
        providerId: 'circl_nvd_cve',
        providerName: 'CIRCL CVE / NIST NVD',
        category: 'Vulnerability & ATT&CK',
        status: data.cvssScore && data.cvssScore >= 7 ? 'malicious' : 'suspicious',
        verdictSummary: `CVSS ${data.cvssScore ?? 'N/A'} (${data.severity}) — ${data.description.slice(0, 150)}...`,
        moduleScore: data.cvssScore ? Math.min(100, Math.round(data.cvssScore * 10)) : 50,
        scoreContribution: pts,
        latencyMs: Date.now() - t0,
        cached,
        failoverSource: providerUsed,
        metrics: [
          { label: 'CVSS Score', value: data.cvssScore ?? 'N/A', highlight: data.cvssScore && data.cvssScore >= 9 ? 'danger' : 'warning' },
          { label: 'Severity', value: data.severity, highlight: data.severity === 'CRITICAL' || data.severity === 'HIGH' ? 'danger' : 'warning' },
        ],
        tags: [`cvss:${data.severity.toLowerCase()}`],
        links: [
          { label: 'NVD NIST', url: `https://nvd.nist.gov/vuln/detail/${ioc}` },
          { label: 'CVE.org', url: `https://www.cve.org/CVERecord?id=${ioc}` },
        ],
        highlights: [data.description.slice(0, 260)],
        raw: data as unknown as Record<string, unknown>,
      },
    };
  }

  if (!['md5', 'sha1', 'sha256'].includes(iocType)) {
    return { circlCveRes: cveNa, circlNsrlRes: nsrlNa };
  }

  const { data, cached, providerUsed } = await executeWithResilience<Record<string, unknown>>(
    `nsrl:${iocType}:${ioc}`,
    {
      forceRefresh,
      ttlMs: 6 * 60 * 60 * 1000,
      providers: [
        {
          name: 'CIRCL NSRL Hashlookup',
          run: async () => {
            const res = await fetch(
              `https://hashlookup.circl.lu/lookup/${iocType}/${encodeURIComponent(ioc)}`,
              { headers: { 'User-Agent': USER_AGENT }, signal: AbortSignal.timeout(4800) }
            );
            if (res.status === 404) return { notFound: true };
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            return (await res.json()) as Record<string, unknown>;
          },
        },
      ],
      fallbackValue: { notFound: true },
    }
  );

  if (data.notFound) {
    return {
      circlCveRes: cveNa,
      circlNsrlRes: {
        providerId: 'circl_nsrl',
        providerName: 'CIRCL Hashlookup (NIST NSRL)',
        category: 'Malware, Phishing & C2',
        status: 'info',
        verdictSummary: tr(
          lang,
          'Hash is not present in the NIST NSRL known-legitimate software catalog.',
          'Hash tidak terdapat dalam katalog software sah standar NIST NSRL.'
        ),
        moduleScore: 0,
        scoreContribution: 0,
        latencyMs: Date.now() - t0,
        cached,
        failoverSource: providerUsed,
        metrics: [{ label: 'NSRL Catalog', value: 'Unlisted' }],
        tags: [],
        links: [{ label: 'CIRCL Hashlookup', url: 'https://hashlookup.circl.lu/' }],
        highlights: [],
        raw: null,
      },
    };
  }

  const knownMalicious = String(data.KnownMalicious || '');
  const fileName = String(data.FileName || 'Known Software Binary');
  const md5Cross = typeof data.MD5 === 'string' ? data.MD5.toLowerCase() : undefined;

  if (knownMalicious) {
    return {
      circlCveRes: cveNa,
      circlNsrlRes: {
        providerId: 'circl_nsrl',
        providerName: 'CIRCL Hashlookup (NIST NSRL)',
        category: 'Malware, Phishing & C2',
        status: 'malicious',
        verdictSummary: tr(
          lang,
          `Flagged KnownMalicious by CIRCL (${knownMalicious})!`,
          `Ditandai KnownMalicious oleh CIRCL (${knownMalicious})!`
        ),
        moduleScore: 94,
        scoreContribution: 55,
        latencyMs: Date.now() - t0,
        cached,
        metrics: [
          { label: 'KnownMalicious', value: knownMalicious, highlight: 'danger' },
          { label: 'File Name', value: fileName },
        ],
        tags: ['known-malicious-hash'],
        links: [{ label: 'CIRCL Hashlookup', url: 'https://hashlookup.circl.lu/' }],
        highlights: [],
        raw: { ...data, md5: md5Cross },
      },
    };
  }

  return {
    circlCveRes: cveNa,
    circlNsrlRes: {
      providerId: 'circl_nsrl',
      providerName: 'CIRCL Hashlookup (NIST NSRL)',
      category: 'Malware, Phishing & C2',
      status: 'benign',
      verdictSummary: tr(
        lang,
        `Verified in NIST NSRL Known-Good Software catalog (${fileName}).`,
        `Terverifikasi pada katalog software sah NIST NSRL (${fileName}).`
      ),
      moduleScore: 0,
      scoreContribution: -35,
      latencyMs: Date.now() - t0,
      cached,
      metrics: [{ label: 'Legitimate Binary', value: fileName, highlight: 'success' }],
      tags: ['nsrl-known-good'],
      links: [{ label: 'CIRCL Hashlookup', url: 'https://hashlookup.circl.lu/' }],
      highlights: [],
      raw: { ...data, md5: md5Cross },
    },
  };
}

// ============================================================================
// 14. FIRST.org EPSS AI Batch Scoring
// ============================================================================
export async function fetchEpssBatch(
  cveIds: string[]
): Promise<Map<string, { epss: number; percentile: number }>> {
  const out = new Map<string, { epss: number; percentile: number }>();
  if (cveIds.length === 0) return out;
  const joined = cveIds.slice(0, 20).sort().join(',');

  const { data } = await executeWithResilience(`epss:${joined}`, {
    ttlMs: 4 * 60 * 60 * 1000,
    providers: [
      {
        name: 'FIRST.org EPSS',
        run: async () =>
          shieldedFetchJson<{
            data?: { cve?: string; epss?: string; percentile?: string }[];
          }>(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(joined)}`, {
            headers: { 'User-Agent': USER_AGENT },
            timeoutMs: 4500,
          }),
      },
    ],
    fallbackValue: { data: [] },
  });

  for (const row of data.data || []) {
    if (row.cve) {
      out.set(row.cve.toUpperCase(), {
        epss: parseFloat(row.epss || '0') || 0,
        percentile: parseFloat(row.percentile || '0') || 0,
      });
    }
  }
  return out;
}

// ============================================================================
// 15. Authoritative RDAP WHOIS + RIPE Stat Failover
// ============================================================================
export async function analyzeRdapWhois(
  ioc: string,
  iocType: IOCType,
  lang: Language,
  extractedHost?: string,
  forceRefresh = false
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  if (!['ipv4', 'domain', 'url'].includes(iocType)) {
    return {
      providerId: 'rdap_whois',
      providerName: 'RDAP WHOIS & NRD Age Engine',
      category: 'Exposure & Infrastructure',
      status: 'not_applicable',
      verdictSummary: tr(lang, 'Applicable to Domain, URL, and IPv4.', 'Berlaku untuk Domain, URL, dan IPv4.'),
      scoreContribution: 0,
      latencyMs: 0,
      cached: false,
      metrics: [],
      tags: [],
      links: [],
      highlights: [],
      raw: null,
    };
  }

  if (iocType === 'ipv4' || (extractedHost && /^\d+\.\d+\.\d+\.\d+$/.test(extractedHost))) {
    const targetIp = iocType === 'ipv4' ? ioc : extractedHost!;
    const { data, cached, providerUsed } = await executeWithResilience<{
      netName: string;
      range: string;
    }>(`rdap:ip:${targetIp}`, {
      forceRefresh,
      ttlMs: 6 * 60 * 60 * 1000,
      providers: [
        {
          name: 'ARIN/IANA RDAP',
          run: async () => {
            const r = await shieldedFetchJson<Record<string, unknown>>(
              `https://rdap.arin.net/registry/ip/${encodeURIComponent(targetIp)}`,
              { headers: { 'User-Agent': USER_AGENT, Accept: 'application/rdap+json' }, timeoutMs: 4500 }
            );
            return {
              netName: String(r.name || r.handle || 'Registry Block'),
              range: r.startAddress && r.endAddress ? `${r.startAddress} - ${r.endAddress}` : targetIp,
            };
          },
        },
        {
          name: 'RIPE Stat WHOIS Failover',
          run: async () => {
            const r = await shieldedFetchJson<{
              data?: { records?: { key?: string; value?: string }[][] };
            }>(`https://stat.ripe.net/data/whois/data.json?resource=${encodeURIComponent(targetIp)}`, {
              headers: { 'User-Agent': USER_AGENT },
              timeoutMs: 4500,
            });
            const flat = (r.data?.records || []).flat();
            const netName = flat.find((x) => x.key?.toLowerCase() === 'netname')?.value || 'Allocated Block';
            const inetnum = flat.find((x) => x.key?.toLowerCase() === 'inetnum' || x.key?.toLowerCase() === 'netrange')?.value || targetIp;
            return { netName, range: inetnum };
          },
        },
      ],
      fallbackValue: { netName: 'Global RIR', range: targetIp },
    });

    return {
      providerId: 'rdap_whois',
      providerName: 'RDAP WHOIS & NRD Age Engine',
      category: 'Exposure & Infrastructure',
      status: 'info',
      verdictSummary: tr(
        lang,
        `Authoritative IP Netblock: ${data.netName} (${data.range}).`,
        `Alokasi Blok IP Resmi: ${data.netName} (${data.range}).`
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached,
      failoverSource: providerUsed,
      metrics: [
        { label: 'Netblock Name', value: data.netName, highlight: 'info' },
        { label: 'IP Range', value: data.range },
      ],
      tags: [],
      links: [],
      highlights: [],
      raw: data as unknown as Record<string, unknown>,
    };
  }

  const host = extractedHost || ioc;
  const regDomain = getRegistrableDomain(host);

  const { data, cached, providerUsed } = await executeWithResilience<{
    registrar: string;
    registeredDate?: string;
    domainAgeDays: number | null;
  }>(`rdap:dom:${regDomain}`, {
    forceRefresh,
    ttlMs: 6 * 60 * 60 * 1000,
    providers: [
      {
        name: 'IANA RDAP Bootstrap',
        run: async () => {
          const r = await shieldedFetchJson<Record<string, unknown>>(
            `https://rdap.org/domain/${encodeURIComponent(regDomain)}`,
            { headers: { 'User-Agent': USER_AGENT, Accept: 'application/rdap+json' }, timeoutMs: 4800 }
          );
          const events = Array.isArray(r.events) ? (r.events as { eventAction?: string; eventDate?: string }[]) : [];
          const regEvent = events.find((e) => e.eventAction === 'registration');
          let registrar = 'Registry';
          const entities = Array.isArray(r.entities) ? (r.entities as { roles?: string[]; vcardArray?: unknown[] }[]) : [];
          const regEntity = entities.find((e) => (e.roles || []).includes('registrar'));
          if (regEntity && Array.isArray(regEntity.vcardArray) && Array.isArray(regEntity.vcardArray[1])) {
            const fnRow = (regEntity.vcardArray[1] as unknown[][]).find((row) => row[0] === 'fn');
            if (fnRow && typeof fnRow[3] === 'string') registrar = fnRow[3];
          }
          let domainAgeDays: number | null = null;
          if (regEvent?.eventDate) {
            const diff = Date.now() - new Date(regEvent.eventDate).getTime();
            if (!Number.isNaN(diff) && diff >= 0) domainAgeDays = Math.floor(diff / 86_400_000);
          }
          return { registrar, registeredDate: regEvent?.eventDate, domainAgeDays };
        },
      },
    ],
    fallbackValue: { registrar: 'Protected / TLD Registry', domainAgeDays: null },
  });

  const isNewlyRegistered = data.domainAgeDays !== null && data.domainAgeDays <= 30;
  const pts = isNewlyRegistered ? 24 : data.domainAgeDays !== null && data.domainAgeDays <= 90 ? 8 : 0;

  return {
    providerId: 'rdap_whois',
    providerName: 'RDAP WHOIS & NRD Age Engine',
    category: 'Exposure & Infrastructure',
    status: isNewlyRegistered ? 'suspicious' : 'info',
    verdictSummary: isNewlyRegistered
      ? tr(
          lang,
          `NEWLY REGISTERED DOMAIN (${data.domainAgeDays} days old via ${data.registrar}) — High phishing/C2 staging risk!`,
          `DOMAIN BARU (${data.domainAgeDays} hari via ${data.registrar}) — Risiko tinggi staging phishing/C2!`
        )
      : tr(
          lang,
          `Registered via ${data.registrar}${data.domainAgeDays !== null ? ` (${data.domainAgeDays} days old)` : ''}.`,
          `Terdaftar di ${data.registrar}${data.domainAgeDays !== null ? ` (Umur ${data.domainAgeDays} hari)` : ''}.`
        ),
    scoreContribution: pts,
    latencyMs: Date.now() - t0,
    cached,
    failoverSource: providerUsed,
    metrics: [
      { label: 'Domain', value: regDomain, highlight: 'info' },
      { label: 'Registrar', value: data.registrar },
      { label: 'Domain Age', value: data.domainAgeDays !== null ? `${data.domainAgeDays}d` : '—', highlight: isNewlyRegistered ? 'danger' : 'success' },
      { label: 'Registered', value: data.registeredDate?.slice(0, 10) || '—' },
    ],
    tags: isNewlyRegistered ? ['newly-registered-domain', 'nrd'] : [],
    links: [{ label: 'ICANN Lookup', url: `https://lookup.icann.org/en/lookup?name=${regDomain}` }],
    highlights: [],
    raw: { domain: regDomain, ...data },
  };
}

// ============================================================================
// 16. DNS & 3-Tier CT Subdomain Failover Chain (crt.sh → CertSpotter → HackerTarget)
// ============================================================================
async function discoverSubdomainsResilient(host: string, forceRefresh: boolean) {
  const regDom = getRegistrableDomain(host);
  return executeWithResilience<string[]>(`ct_subs:${regDom}`, {
    forceRefresh,
    ttlMs: 4 * 60 * 60 * 1000,
    providers: [
      // Tier 1: crt.sh
      {
        name: 'crt.sh CT Logs',
        run: async () => {
          const arr = await shieldedFetchJson<{ name_value?: string }[]>(
            `https://crt.sh/?q=${encodeURIComponent(regDom)}&output=json`,
            { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 4200 }
          );
          const subSet = new Set<string>();
          for (const row of arr.slice(0, 120)) {
            for (const name of (row.name_value || '').split('\n')) {
              const clean = name.trim().toLowerCase().replace(/^\*\./, '');
              if (clean && clean.endsWith(regDom) && clean !== host) subSet.add(clean);
            }
          }
          return Array.from(subSet).slice(0, 20);
        },
      },
      // Tier 2 Failover: CertSpotter API
      {
        name: 'CertSpotter CT Failover',
        run: async () => {
          const arr = await shieldedFetchJson<{ dns_names?: string[] }[]>(
            `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(regDom)}&expand=dns_names`,
            { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 4200 }
          );
          const subSet = new Set<string>();
          for (const row of arr) {
            for (const name of row.dns_names || []) {
              const clean = name.trim().toLowerCase().replace(/^\*\./, '');
              if (clean && clean.endsWith(regDom) && clean !== host) subSet.add(clean);
            }
          }
          return Array.from(subSet).slice(0, 20);
        },
      },
      // Tier 3 Failover: HackerTarget Hostsearch
      {
        name: 'HackerTarget Passive DNS Failover',
        run: async () => {
          const res = await fetch(
            `https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(regDom)}`,
            { headers: { 'User-Agent': USER_AGENT }, signal: AbortSignal.timeout(4200) }
          );
          if (!res.ok) throw new Error('HackerTarget HTTP error');
          const txt = await res.text();
          if (txt.includes('API count exceeded') || txt.includes('error')) {
            throw new Error('HackerTarget limit');
          }
          const subSet = new Set<string>();
          for (const line of txt.split(/\r?\n/)) {
            const [sub] = line.split(',');
            const clean = (sub || '').trim().toLowerCase();
            if (clean && clean.endsWith(regDom) && clean !== host) subSet.add(clean);
          }
          return Array.from(subSet).slice(0, 20);
        },
      },
    ],
    fallbackValue: [],
  });
}

export async function analyzeDnsTlsCt(
  ioc: string,
  iocType: IOCType,
  playbook: PlaybookMode,
  lang: Language,
  extractedHost?: string,
  forceRefresh = false
): Promise<{
  result: AnalyzerResult;
  resolvedIps: string[];
  ptrHostnames: string[];
  nsRecords: string[];
  mxRecords: string[];
  subdomains: string[];
  tlsIssuer?: string;
  tlsValidTo?: string;
}> {
  const t0 = Date.now();
  if (!['ipv4', 'ipv6', 'domain', 'url'].includes(iocType)) {
    return {
      result: {
        providerId: 'ct_dns',
        providerName: 'DNS & crt.sh CT Logs',
        category: 'Exposure & Infrastructure',
        status: 'not_applicable',
        verdictSummary: tr(lang, 'Not applicable for this artifact type.', 'Tidak berlaku untuk tipe artefak ini.'),
        scoreContribution: 0,
        latencyMs: 0,
        cached: false,
        metrics: [],
        tags: [],
        links: [],
        highlights: [],
        raw: null,
      },
      resolvedIps: [],
      ptrHostnames: [],
      nsRecords: [],
      mxRecords: [],
      subdomains: [],
    };
  }

  if (iocType === 'ipv4' || iocType === 'ipv6') {
    let ptrs: string[] = [];
    if (playbook !== 'passive') {
      try {
        ptrs = await dns.reverse(ioc);
      } catch {
        ptrs = [];
      }
    }
    return {
      result: {
        providerId: 'ct_dns',
        providerName: 'DNS & crt.sh CT Logs',
        category: 'Exposure & Infrastructure',
        status: 'info',
        verdictSummary:
          playbook === 'passive'
            ? tr(lang, 'OPSEC Passive mode — active PTR lookup skipped.', 'Mode OPSEC Passive — kueri PTR aktif dilewati.')
            : ptrs.length > 0
            ? `Reverse DNS (PTR): ${ptrs.join(', ')}`
            : tr(lang, 'No Reverse DNS (PTR) records assigned.', 'Tidak ada record Reverse DNS (PTR).'),
        scoreContribution: 0,
        latencyMs: Date.now() - t0,
        cached: false,
        metrics: [{ label: 'PTR Records', value: ptrs.length ? ptrs.join(', ') : 'None' }],
        tags: [],
        links: [],
        highlights: [],
        raw: { ptrs },
      },
      resolvedIps: [ioc],
      ptrHostnames: ptrs,
      nsRecords: [],
      mxRecords: [],
      subdomains: [],
    };
  }

  const host = extractedHost || ioc;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    return {
      result: {
        providerId: 'ct_dns',
        providerName: 'DNS & crt.sh CT Logs',
        category: 'Exposure & Infrastructure',
        status: 'suspicious',
        verdictSummary: tr(
          lang,
          `Direct literal IP URL (${host}) without DNS domain — common malware dropper trait.`,
          `URL menggunakan literal IP langsung (${host}) tanpa domain — ciri umum payload dropper.`
        ),
        scoreContribution: 18,
        latencyMs: Date.now() - t0,
        cached: false,
        metrics: [{ label: 'Literal IP URL', value: host, highlight: 'warning' }],
        tags: ['direct-ip-url'],
        links: [],
        highlights: [],
        raw: { directIp: host },
      },
      resolvedIps: isSafePublicIp(host) ? [host] : [],
      ptrHostnames: [],
      nsRecords: [],
      mxRecords: [],
      subdomains: [],
    };
  }

  const regDom = getRegistrableDomain(host);
  const [rawARecords, rawAaaaRecords, mxRaw, nsRaw, ctOutcome] = await Promise.all([
    dns.resolve4(host).catch(() => [] as string[]),
    dns.resolve6(host).catch(() => [] as string[]),
    dns.resolveMx(regDom).catch(() => []),
    dns.resolveNs(regDom).catch(() => [] as string[]),
    playbook === 'fast'
      ? Promise.resolve({ data: [] as string[], cached: false, providerUsed: 'skipped' })
      : discoverSubdomainsResilient(host, forceRefresh),
  ]);

  const aRecords = rawARecords.filter(isSafePublicIp);
  const aaaaRecords = rawAaaaRecords.filter(isSafePublicIp);
  const resolvedIps = [...aRecords, ...aaaaRecords];
  const nsRecords = Array.from(new Set(nsRaw.map((n) => n.toLowerCase().replace(/\.$/, '')))).slice(0, 8);
  const mxRecords = Array.from(
    new Set(mxRaw.map((m) => (m.exchange || '').toLowerCase().replace(/\.$/, '')).filter(Boolean))
  ).slice(0, 8);
  const crtSubs = ctOutcome.data;

  return {
    result: {
      providerId: 'ct_dns',
      providerName: 'DNS & crt.sh CT Logs',
      category: 'Exposure & Infrastructure',
      status: 'info',
      verdictSummary:
        aRecords.length > 0
          ? tr(
              lang,
              `Resolved to ${aRecords.length} public IP(s) (${aRecords.slice(0, 2).join(', ')}), ${nsRecords.length} NS, & ${crtSubs.length} subdomains.`,
              `Resolved ke ${aRecords.length} IP publik (${aRecords.slice(0, 2).join(', ')}), ${nsRecords.length} NS, & ${crtSubs.length} subdomain.`
            )
          : tr(
              lang,
              `No active A records (NXDOMAIN/Sinkholed) — ${crtSubs.length} historical subdomains found.`,
              `Tidak ada A record aktif — ${crtSubs.length} histori subdomain ditemukan.`
            ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached: ctOutcome.cached,
      failoverSource: ctOutcome.providerUsed,
      metrics: [
        { label: 'IPv4 (A)', value: aRecords.length ? aRecords.slice(0, 2).join(', ') : 'None', highlight: 'info' },
        { label: 'Nameservers', value: nsRecords.length ? nsRecords[0] : 'None' },
        { label: 'MX Records', value: mxRecords.length },
        { label: 'Subdomains', value: crtSubs.length, highlight: 'info' },
      ],
      tags: aRecords.length === 0 ? ['nxdomain-or-offline'] : [],
      links: [{ label: 'crt.sh', url: `https://crt.sh/?q=${encodeURIComponent(host)}` }],
      highlights: [
        ...(nsRecords.length ? [`NS: ${nsRecords.slice(0, 3).join(', ')}`] : []),
        ...(mxRecords.length ? [`MX: ${mxRecords.slice(0, 2).join(', ')}`] : []),
        ...(crtSubs.length ? [`Subdomains: ${crtSubs.slice(0, 5).join(', ')}`] : []),
      ],
      raw: { aRecords, aaaaRecords, nsRecords, mxRecords, subdomains: crtSubs },
    },
    resolvedIps,
    ptrHostnames: [],
    nsRecords,
    mxRecords,
    subdomains: crtSubs,
  };
}

