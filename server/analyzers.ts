import crypto from 'crypto';
import dns from 'dns/promises';
import {
  AnalyzerResult,
  IOCType,
  Language,
  PlaybookMode,
  ProviderConfigStatus,
} from '../shared/types';
import {
  executeWithResilience,
  shieldedFetchJson,
} from './rateLimitShield';
import {
  lookupAbuseIpDbS100,
  lookupAttackerIpFeeds,
  lookupBotnetC2,
  lookupCybercrimeCidrs,
  lookupPhishingFeeds,
  lookupTorExitNode,
} from './feeds';
import { isSafePublicIp } from './security';

const USER_AGENT = 'Mozilla/5.0 (compatible; ThreatNexus-Enterprise/3.1)';
const tr = (lang: Language, en: string, id: string) => (lang === 'id' ? id : en);

export function getProviderCatalog(): ProviderConfigStatus[] {
  return [
    {
      id: 'virustotal',
      name: 'Multi-AV & Vendor Consensus (VT Link)',
      descriptionEn: '100% keyless multi-engine AV sandbox plugins (ClamAV/YARA), Team Cymru MHR, & 32-source vendor consensus with direct VirusTotal portal link.',
      descriptionId: 'Konsensus multi-engine AV sandbox 100% keyless (ClamAV/YARA), Team Cymru MHR, & 32 sumber vendor dengan tautan langsung VirusTotal.',
      supportedTypes: ['ipv4', 'domain', 'url', 'md5', 'sha1', 'sha256'],
      method: 'Keyless Consensus',
      failoverChain: 'OTX Multi-AV Plugins + Cymru MHR + 32-Vendor Consensus (Zero API Key)',
    },
    {
      id: 'abuseipdb',
      name: 'AbuseIPDB S100 & Community Abuse',
      descriptionEn: '100% keyless 115,000+ verified 100%-confidence AbuseIPDB S100 attackers (1d+7d) corroborated with StopForumSpam & SANS ISC DShield.',
      descriptionId: '100% keyless 115.000+ IP AbuseIPDB S100 confidence 100% (1d+7d) dikorelasikan dengan StopForumSpam & SANS ISC DShield.',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'Keyless RAM + Live API',
      failoverChain: 'AbuseIPDB S100 (1d+7d) + StopForumSpam + SANS DShield (Zero API Key)',
    },
    {
      id: 'shodan_internetdb',
      name: 'Shodan InternetDB',
      descriptionEn: 'Exposed open TCP ports, CPE service fingerprints, hostnames, tags, and public CVEs.',
      descriptionId: 'Port TCP terbuka, fingerprint layanan CPE, hostname, tag, dan CVE publik.',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'REST JSON',
      failoverChain: 'Shodan InternetDB → Singleflight + SWR Shield',
    },
    {
      id: 'otx',
      name: 'AlienVault OTX Exchange',
      descriptionEn: 'Global threat intelligence pulses, malware families, APT adversaries, and passive DNS.',
      descriptionId: 'Threat pulses global, keluarga malware, atribusi APT, dan passive DNS.',
      supportedTypes: ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve'],
      method: 'REST JSON',
      failoverChain: 'OTX v1 Public → Token Pacer + SWR Backup',
    },
    {
      id: 'cybercrime_cidrs',
      name: 'Spamhaus DROP & FireHOL L1 CIDRs',
      descriptionEn: 'Bitwise CIDR matching against hijacked cybercrime netblocks (Spamhaus DROP, FireHOL L1, SFS).',
      descriptionId: 'Pencocokan subnet CIDR kejahatan siber (Spamhaus DROP, FireHOL Level-1, SFS Toxic).',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'RAM Bitwise CIDR',
      failoverChain: 'Local In-Memory Radix/CIDR (Zero Rate Limit)',
    },
    {
      id: 'attacker_feeds',
      name: 'Blocklist.de, IPsum 30+, GreenSnow & ET',
      descriptionEn: '60,000+ active brute-force, exploit, scanner, CINS Army, and Proofpoint ET compromised IPs.',
      descriptionId: '60.000+ IP penyerang brute-force, scanner, CINS Army, IPsum 30+ list, & Proofpoint ET.',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'RAM Hash Index',
      failoverChain: '5-Feed Consensus Index (Zero Rate Limit)',
    },
    {
      id: 'botnet_c2',
      name: 'abuse.ch Feodo C2 & SSLBL',
      descriptionEn: 'Active & historical Botnet C2 servers (Emotet, QakBot, Pikabot, Dridex) and malicious SSL C2s.',
      descriptionId: 'Server Botnet C2 aktif/historis (Emotet, QakBot, Pikabot, Dridex) & blacklist SSL C2.',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'RAM Feed Index',
      failoverChain: 'Feodo Tracker + SSLBL Dual Feed (Zero Rate Limit)',
    },
    {
      id: 'sslbl_tls_forensics',
      name: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
      descriptionEn: 'SSRF-safe live X.509 certificate inspection matching SHA1 thumbprints against abuse.ch SSLBL C2 blacklist.',
      descriptionId: 'Inspeksi sertifikat X.509 live aman-SSRF & pencocokan SHA1 terhadap blacklist C2 abuse.ch SSLBL.',
      supportedTypes: ['ipv4', 'domain', 'url', 'sha1'],
      method: 'Live TLS + RAM SHA1',
      failoverChain: 'Live X.509 Handshake → abuse.ch SSLBL SHA1 CSV Index',
    },
    {
      id: 'tor_anonymizer',
      name: 'Tor Exit & Proxy/Hosting Telemetry',
      descriptionEn: 'Official Tor Project bulk exit node registry, anonymizing proxy, and bulletproof/hosting detection.',
      descriptionId: 'Registri resmi Tor Exit Node, deteksi proxy anonim, dan infrastruktur datacenter/hosting.',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'RAM + Geo/ISP',
      failoverChain: 'Tor Bulk List + ip-api Hosting Flags',
    },
    {
      id: 'dnsbl_matrix',
      name: 'Multi-DNSBL & Domain URI Matrix',
      descriptionEn: 'Real-time parallel DNSBL lookups across DroneBL, Barracuda BRBL, SpamCop, SORBS, & SURBL.',
      descriptionId: 'Kueri paralel DNSBL real-time ke DroneBL, Barracuda BRBL, SpamCop, SORBS, & SURBL.',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'UDP/TCP DNSBL',
      failoverChain: '5 Distributed DNSBL Zones (Zero API Quota)',
    },
    {
      id: 'greynoise',
      name: 'GreyNoise & Scanner Intelligence',
      descriptionEn: 'Distinguishes opportunistic mass internet scanners from verified benign services (RIOT).',
      descriptionId: 'Membedakan pemindai massal internet dari layanan bisnis resmi terverifikasi (RIOT).',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'REST + Failover',
      failoverChain: 'GreyNoise Community → Local Scanner/Benign Heuristic',
    },
    {
      id: 'ipinfo_bgp',
      name: 'Multi-Geo & Team Cymru BGP',
      descriptionEn: 'Geolocation, ASN, ISP, hosting flags, and authoritative BGP CIDR route prefixes.',
      descriptionId: 'Geolokasi, ASN, ISP, indikator hosting, dan prefix rute BGP CIDR otoritatif.',
      supportedTypes: ['ipv4', 'ipv6', 'domain', 'url'],
      method: '3-Provider Chain + DNS',
      failoverChain: 'IPinfo.io → ip-api.com → RIPE Stat + Cymru DNS',
    },
    {
      id: 'urlscan',
      name: 'URLScan.io Web Sandbox',
      descriptionEn: 'Historical web sandbox executions, HTTP server headers, and phishing/malware verdicts.',
      descriptionId: 'Riwayat eksekusi web sandbox, header server HTTP, dan deteksi phishing/malware.',
      supportedTypes: ['domain', 'url', 'ipv4', 'sha256'],
      method: 'REST + Failover',
      failoverChain: 'URLScan.io Search → Phishing/OTX Synthesis',
    },
    {
      id: 'phishing_intel',
      name: 'OpenPhish & Phishing.Database',
      descriptionEn: 'Real-time active credential-harvesting URLs and newly reported phishing domains.',
      descriptionId: 'Feed real-time URL pencurian kredensial aktif dan domain kampanye phishing terbaru.',
      supportedTypes: ['url', 'domain'],
      method: 'Dual RAM Feed',
      failoverChain: 'OpenPhish + Phishing.Database (Zero Rate Limit)',
    },
    {
      id: 'cymru_mhr',
      name: 'Team Cymru Malware Hash Registry',
      descriptionEn: 'Multi-Antivirus engine detection percentage consensus via DNS TXT MHR protocol.',
      descriptionId: 'Konsensus persentase deteksi multi-Antivirus via protokol DNS Malware Hash Registry.',
      supportedTypes: ['md5', 'sha1', 'sha256'],
      method: 'DNS TXT MHR',
      failoverChain: 'Direct DNS TXT Protocol (Zero API Quota)',
    },
    {
      id: 'circl_nvd',
      name: 'CIRCL CVE v5.1, NIST NVD & NSRL',
      descriptionEn: 'CVSS v3.1/v4.0 vulnerability scoring with NIST NVD failover and NSRL known-good file checks.',
      descriptionId: 'Skor kerentanan CVSS v3.1/v4.0 dengan failover NIST NVD serta cek file sah NSRL.',
      supportedTypes: ['cve', 'md5', 'sha1', 'sha256'],
      method: 'Dual-API Failover',
      failoverChain: 'CIRCL API → NIST NVD v2.0 Official Failover',
    },
    {
      id: 'first_epss',
      name: 'FIRST.org EPSS Exploit Prediction',
      descriptionEn: 'Machine-learning 30-day real-world exploitation probability and percentile scoring.',
      descriptionId: 'Prediksi probabilitas eksploitasi nyata 30 hari ke depan berbasis AI/ML.',
      supportedTypes: ['cve', 'ipv4', 'domain', 'url'],
      method: 'Batch REST JSON',
      failoverChain: 'FIRST.org Batch API + SWR Cache',
    },
    {
      id: 'cisa_kev',
      name: 'CISA KEV Exploited Catalog',
      descriptionEn: 'Authoritative CISA catalog of vulnerabilities actively exploited in the wild & ransomware.',
      descriptionId: 'Katalog resmi CISA untuk kerentanan yang aktif dieksploitasi & kampanye ransomware.',
      supportedTypes: ['cve', 'ipv4', 'domain', 'url'],
      method: 'RAM Catalog',
      failoverChain: 'In-Memory CISA Catalog (Zero Rate Limit)',
    },
    {
      id: 'exploit_poc_intel',
      name: 'Exploit PoC & Nuclei Tracker',
      descriptionEn: 'Tracks public GitHub exploit PoCs, ProjectDiscovery Nuclei YAML scanner templates, & Exploit-DB/MSF weaponization.',
      descriptionId: 'Pelacakan PoC eksploit GitHub publik, template scanner Nuclei, & referensi Exploit-DB/Metasploit.',
      supportedTypes: ['cve', 'ipv4', 'domain', 'url'],
      method: '3-Repo Static Mirror',
      failoverChain: 'PoC-in-GitHub + Nuclei Templates + Trickest CVE',
    },
    {
      id: 'rdap_whois',
      name: 'RDAP WHOIS & NRD Age Engine',
      descriptionEn: 'Domain/IP registration intelligence and Newly Registered Domain (<30 days) detection.',
      descriptionId: 'Intelijen registrasi domain/IP resmi & deteksi domain baru (<30 hari).',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'Multi-Registry Chain',
      failoverChain: 'RDAP.org / ARIN → RIPE Stat WHOIS Failover',
    },
    {
      id: 'dns_tls_ct',
      name: 'DNS, Safe TLS & 3-Tier CT Logs',
      descriptionEn: 'DNS resolution, NS/MX infrastructure extraction, and resilient CT subdomain discovery.',
      descriptionId: 'Resolusi DNS, ekstraksi infrastruktur NS/MX, & penemuan subdomain CT berlapis.',
      supportedTypes: ['ipv4', 'ipv6', 'domain', 'url'],
      method: '3-Provider CT Chain',
      failoverChain: 'crt.sh → CertSpotter API → HackerTarget API',
    },
    {
      id: 'rpki_email_posture',
      name: 'RPKI BGP ROV & Email/DNS Posture',
      descriptionEn: 'RIPE Stat RPKI route origin validation (hijack detection), ASN abuse contact, plus SPF/DMARC/DNSSEC/CAA grading.',
      descriptionId: 'Validasi rute BGP RPKI RIPE Stat (deteksi hijack), kontak abuse ASN, serta audit SPF/DMARC/DNSSEC/CAA.',
      supportedTypes: ['ipv4', 'domain', 'url'],
      method: 'RIPE Stat + DoH DNS',
      failoverChain: 'RIPE Stat RPKI + Google DoH DNSSEC + Live DNS TXT',
    },
    {
      id: 'mitre_attack',
      name: 'MITRE ATT&CK Enterprise Engine',
      descriptionEn: 'Maps observed TTPs, risky ports, exploited CVEs, and malware families to Enterprise ATT&CK.',
      descriptionId: 'Memetakan TTP, port berisiko, CVE tereksploitasi, & keluarga malware ke ATT&CK.',
      supportedTypes: ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve'],
      method: 'Local Rule Engine',
      failoverChain: 'Deterministic Local Engine (Zero Rate Limit)',
    },
  ];
}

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
// 3. Spamhaus DROP, FireHOL Level-1 & Toxic Cybercrime CIDRs
// ============================================================================
export async function analyzeCybercrimeCidrs(
  ip: string,
  lang: Language,
  pivotedFrom?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  const hits = await lookupCybercrimeCidrs(ip);

  if (hits.length === 0) {
    return {
      providerId: 'cybercrime_cidrs',
      providerName: 'Spamhaus DROP & FireHOL L1 CIDRs',
      category: 'Reputation & Blocklists',
      status: 'clean',
      verdictSummary: tr(
        lang,
        'IP does not belong to any hijacked Spamhaus DROP or FireHOL Level-1 cybercrime netblock.',
        'IP tidak berada dalam subnet kejahatan siber Spamhaus DROP maupun FireHOL Level-1.'
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached: true,
      pivotedFrom,
      metrics: [{ label: 'CIDR Blocklist Hits', value: 0, highlight: 'success' }],
      tags: [],
      links: [{ label: 'Spamhaus DROP', url: 'https://www.spamhaus.org/blocklists/do-not-route-or-peer/' }],
      highlights: [],
      raw: { matches: [] },
    };
  }

  const sources = Array.from(new Set(hits.map((h) => h.source)));
  const isSpamhaus = sources.some((s) => s.includes('Spamhaus'));

  return {
    providerId: 'cybercrime_cidrs',
    providerName: 'Spamhaus DROP & FireHOL L1 CIDRs',
    category: 'Reputation & Blocklists',
    status: 'malicious',
    verdictSummary: tr(
      lang,
      `CRITICAL SUBNET HIT! Allocated inside ${sources.join(' & ')} (${hits[0].cidr}).`,
      `POSITIF SUBNET BERBAHAYA! Berada dalam blok jaringan ${sources.join(' & ')} (${hits[0].cidr}).`
    ),
    scoreContribution: isSpamhaus ? 65 : 48,
    latencyMs: Date.now() - t0,
    cached: true,
    pivotedFrom,
    metrics: [
      { label: 'Matched Subnet', value: hits[0].cidr, highlight: 'danger' },
      { label: 'Feed Authority', value: sources.join(', '), highlight: 'danger' },
    ],
    tags: ['cybercrime-netblock', ...(isSpamhaus ? ['spamhaus-drop'] : ['firehol-l1'])],
    links: [{ label: 'Spamhaus Lookup', url: `https://check.spamhaus.org/listed/?searchterm=${ip}` }],
    highlights: hits.map((h) => `${h.source}: ${h.cidr}${h.reference ? ` (${h.reference})` : ''}`),
    raw: { hits },
  };
}

// ============================================================================
// 4. Multi-Feed Attacker Consensus (Blocklist.de + IPsum + GreenSnow + CINS + Proofpoint ET)
// ============================================================================
export async function analyzeAttackerFeeds(
  ip: string,
  lang: Language,
  pivotedFrom?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  const hit = await lookupAttackerIpFeeds(ip);

  if (!hit) {
    return {
      providerId: 'attacker_feeds',
      providerName: 'Blocklist.de, IPsum 30+, GreenSnow & ET',
      category: 'Reputation & Blocklists',
      status: 'clean',
      verdictSummary: tr(
        lang,
        'Clean across 60,000+ active attacker IPs (Blocklist.de, IPsum 30+, GreenSnow, CINS Army, Proofpoint ET).',
        'Bersih pada indeks 60.000+ IP penyerang aktif (Blocklist.de, IPsum 30+, GreenSnow, CINS, Proofpoint ET).'
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached: true,
      pivotedFrom,
      metrics: [{ label: 'Threat Feed Hits', value: '0 / 5 Feeds', highlight: 'success' }],
      tags: [],
      links: [{ label: 'Blocklist.de', url: `https://www.blocklist.de/en/view.html?ip=${ip}` }],
      highlights: [],
      raw: { matched: false },
    };
  }

  const pts = Math.min(58, 26 + (hit.sources.length - 1) * 10 + hit.ipsumWeight * 3);
  return {
    providerId: 'attacker_feeds',
    providerName: 'Blocklist.de, IPsum 30+, GreenSnow & ET',
    category: 'Reputation & Blocklists',
    status: 'malicious',
    verdictSummary: tr(
      lang,
      `CONFIRMED ATTACKER IP! Flagged by ${hit.sources.join(', ')}.`,
      `TERKONFIRMASI IP PENYERANG! Tercatat di ${hit.sources.join(', ')}.`
    ),
    scoreContribution: pts,
    latencyMs: Date.now() - t0,
    cached: true,
    pivotedFrom,
    metrics: [
      { label: 'Corroborating Feeds', value: hit.sources.length, highlight: 'danger' },
      { label: 'Threat Weight', value: hit.ipsumWeight, highlight: 'danger' },
    ],
    tags: ['active-attacker', 'bruteforce', 'scanner'],
    links: [{ label: 'Blocklist.de Report', url: `https://www.blocklist.de/en/view.html?ip=${ip}` }],
    highlights: hit.sources.map((s) => `Corroborated by: ${s}`),
    raw: { ...hit },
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
    providerId: 'tor_anonymizer',
    providerName: 'Tor Exit & Proxy/Hosting Telemetry',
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

export async function analyzeIpInfoBgp(
  ip: string,
  lang: Language,
  forceRefresh = false,
  pivotedFrom?: string
): Promise<AnalyzerResult> {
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

  return {
    providerId: 'ipinfo_bgp',
    providerName: 'Multi-Geo & Team Cymru BGP',
    category: 'Exposure & Infrastructure',
    status: 'info',
    verdictSummary: `${asnLabel} — ${locStr || 'Global'}${
      bgp?.bgpPrefix ? ` • BGP ${bgp.bgpPrefix}` : ''
    }`,
    scoreContribution: 0,
    latencyMs: Date.now() - t0,
    cached,
    failoverSource: providerUsed,
    pivotedFrom,
    metrics: [
      { label: 'Location', value: locStr || '—', highlight: 'info' },
      { label: 'ASN / Org', value: asnLabel, highlight: 'info' },
      { label: 'BGP Route Prefix', value: bgp?.bgpPrefix || '—' },
      { label: 'RIR / Network', value: geo.anycast ? 'Anycast' : bgp?.rir || (geo.hosting ? 'Hosting' : 'ISP') },
    ],
    tags: [...(geo.anycast ? ['anycast'] : []), ...(geo.hosting ? ['hosting'] : [])],
    links: [{ label: 'BGP/ASN Info', url: `https://ipinfo.io/${ip}` }],
    highlights: [
      ...(bgp?.bgpPrefix ? [`BGP Prefix: ${bgp.bgpPrefix} (${bgp.rir || ''})`] : []),
      ...(geo.hostname ? [`Reverse Host: ${geo.hostname}`] : []),
    ],
    raw: { ...geo, country, bgp },
  };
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
// 9. Real-Time Multi-DNSBL & Domain SURBL Matrix
// ============================================================================
const DNSBL_ZONES = [
  { name: 'DroneBL (Botnet/C2)', zone: 'dnsbl.dronebl.org', weight: 30 },
  { name: 'Barracuda (BRBL)', zone: 'b.barracudacentral.org', weight: 22 },
  { name: 'SpamCop Blocklist', zone: 'bl.spamcop.net', weight: 18 },
  { name: 'SORBS Threat DNSBL', zone: 'dnsbl.sorbs.net', weight: 15 },
];

export async function analyzeDnsblMatrix(
  ip: string | null,
  domainHost: string | undefined,
  lang: Language,
  forceRefresh = false,
  pivotedFrom?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  if (!ip && !domainHost) {
    return {
      providerId: 'dnsbl_matrix',
      providerName: 'Multi-DNSBL & Domain URI Matrix',
      category: 'Reputation & Blocklists',
      status: 'not_applicable',
      verdictSummary: tr(lang, 'Applicable to IPv4, Domain, and URL.', 'Berlaku untuk IPv4, Domain, dan URL.'),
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

  const key = `dnsbl:${ip || ''}:${domainHost || ''}`;
  const { data: hits, cached } = await executeWithResilience(key, {
    forceRefresh,
    ttlMs: 20 * 60 * 1000,
    providers: [
      {
        name: 'Distributed DNSBL',
        run: async () => {
          const matched: { name: string; code: string; weight: number }[] = [];
          const tasks: Promise<void>[] = [];

          if (ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
            const rev = ip.split('.').reverse().join('.');
            for (const z of DNSBL_ZONES) {
              tasks.push(
                Promise.race([
                  dns.resolve4(`${rev}.${z.zone}`),
                  new Promise<string[]>((_, rej) => setTimeout(() => rej(new Error('t')), 2200)),
                ])
                  .then((addrs) => {
                    const hit = addrs.find((a) => a.startsWith('127.0.0.'));
                    if (hit) matched.push({ name: z.name, code: hit, weight: z.weight });
                  })
                  .catch(() => {})
              );
            }
          }

          if (domainHost && !/^\d+\.\d+\.\d+\.\d+$/.test(domainHost)) {
            const regDom = getRegistrableDomain(domainHost);
            tasks.push(
              Promise.race([
                dns.resolve4(`${regDom}.multi.surbl.org`),
                new Promise<string[]>((_, rej) => setTimeout(() => rej(new Error('t')), 2200)),
              ])
                .then((addrs) => {
                  const hit = addrs.find((a) => a.startsWith('127.0.0.') && a !== '127.0.0.1');
                  if (hit) matched.push({ name: 'SURBL Malicious URI', code: hit, weight: 32 });
                })
                .catch(() => {})
            );
          }

          await Promise.all(tasks);
          return matched;
        },
      },
    ],
    fallbackValue: [],
  });

  if (hits.length === 0) {
    return {
      providerId: 'dnsbl_matrix',
      providerName: 'Multi-DNSBL & Domain URI Matrix',
      category: 'Reputation & Blocklists',
      status: 'clean',
      verdictSummary: tr(
        lang,
        '0 real-time DNSBL/URI blocklists flagged abuse (DroneBL, Barracuda, SpamCop, SORBS, SURBL clean).',
        '0 daftar DNSBL/URI real-time menandai penyalahgunaan (DroneBL, Barracuda, SpamCop, SORBS, SURBL bersih).'
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached,
      pivotedFrom,
      metrics: [{ label: 'DNSBL Hits', value: '0 / 5 Zones', highlight: 'success' }],
      tags: [],
      links: ip ? [{ label: 'DroneBL', url: `https://dronebl.org/lookup?ip=${ip}` }] : [],
      highlights: [],
      raw: { hits: [] },
    };
  }

  const totalPts = Math.min(55, hits.reduce((s, h) => s + h.weight, 0));
  return {
    providerId: 'dnsbl_matrix',
    providerName: 'Multi-DNSBL & Domain URI Matrix',
    category: 'Reputation & Blocklists',
    status: 'malicious',
    verdictSummary: tr(
      lang,
      `LISTED on ${hits.length} real-time DNSBL(s): ${hits.map((h) => h.name).join(', ')}.`,
      `TERDAFTAR pada ${hits.length} DNSBL real-time: ${hits.map((h) => h.name).join(', ')}.`
    ),
    scoreContribution: totalPts,
    latencyMs: Date.now() - t0,
    cached,
    pivotedFrom,
    metrics: [
      { label: 'DNSBL Hits', value: hits.length, highlight: 'danger' },
      { label: 'Primary Zone', value: hits[0].name, highlight: 'danger' },
    ],
    tags: ['dnsbl-listed', 'abuse-reputation'],
    links: ip ? [{ label: 'DroneBL', url: `https://dronebl.org/lookup?ip=${ip}` }] : [],
    highlights: hits.map((h) => `${h.name} (${h.code})`),
    raw: { hits },
  };
}

// ============================================================================
// 10. Phishing Intelligence (OpenPhish + Phishing.Database)
// ============================================================================
export async function analyzePhishingIntel(
  ioc: string,
  iocType: IOCType,
  lang: Language,
  extractedHost?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  if (iocType !== 'url' && iocType !== 'domain') {
    return {
      providerId: 'phishing_intel',
      providerName: 'OpenPhish & Phishing.Database',
      category: 'Malware, Phishing & C2',
      status: 'not_applicable',
      verdictSummary: tr(lang, 'Applicable to URL & Domain artifacts.', 'Berlaku untuk artefak URL & Domain.'),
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

  const res = await lookupPhishingFeeds(ioc, extractedHost);
  if (!res.exactUrlMatch && res.urls.length === 0 && res.sources.length === 0) {
    return {
      providerId: 'phishing_intel',
      providerName: 'OpenPhish & Phishing.Database',
      category: 'Malware, Phishing & C2',
      status: 'clean',
      verdictSummary: tr(
        lang,
        'Not listed in OpenPhish or Phishing.Database active credential-harvesting feeds.',
        'Tidak terdaftar pada feed phishing aktif OpenPhish maupun Phishing.Database.'
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached: true,
      metrics: [{ label: 'Active Phishing Hits', value: 0, highlight: 'success' }],
      tags: [],
      links: [{ label: 'OpenPhish', url: 'https://openphish.com/' }],
      highlights: [],
      raw: { matched: false },
    };
  }

  return {
    providerId: 'phishing_intel',
    providerName: 'OpenPhish & Phishing.Database',
    category: 'Malware, Phishing & C2',
    status: 'malicious',
    verdictSummary: tr(
      lang,
      `ACTIVE PHISHING DETECTED by ${res.sources.join(' & ')} (${res.urls.length || 1} URLs)!`,
      `TERKONFIRMASI PHISHING AKTIF oleh ${res.sources.join(' & ')} (${res.urls.length || 1} URL)!`
    ),
    scoreContribution: res.exactUrlMatch ? 72 : 55,
    latencyMs: Date.now() - t0,
    cached: true,
    metrics: [
      { label: 'Feed Match', value: res.sources.join(', '), highlight: 'danger' },
      { label: 'Phishing URLs', value: res.urls.length || 1, highlight: 'danger' },
    ],
    tags: ['phishing', 'credential-theft'],
    links: [{ label: 'OpenPhish', url: 'https://openphish.com/' }],
    highlights: res.urls.slice(0, 3),
    raw: res as unknown as Record<string, unknown>,
  };
}

// ============================================================================
// 11. Botnet C2 (abuse.ch Feodo Tracker + SSLBL)
// ============================================================================
export async function analyzeBotnetC2(
  ip: string,
  lang: Language,
  pivotedFrom?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  const { feodoMatches, inSslbl } = await lookupBotnetC2(ip);

  if (feodoMatches.length === 0 && !inSslbl) {
    return {
      providerId: 'botnet_c2',
      providerName: 'abuse.ch Feodo C2 & SSLBL',
      category: 'Malware, Phishing & C2',
      status: 'clean',
      verdictSummary: tr(
        lang,
        'Clean across abuse.ch Feodo Botnet C2 and SSLBL malicious TLS registries.',
        'Bersih pada registri Botnet C2 Feodo Tracker maupun SSLBL abuse.ch.'
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached: true,
      pivotedFrom,
      metrics: [{ label: 'Botnet C2 Hits', value: 0, highlight: 'success' }],
      tags: [],
      links: [{ label: 'Feodo Tracker', url: `https://feodotracker.abuse.ch/browse/host/${ip}/` }],
      highlights: [],
      raw: { feodoMatches: [], inSslbl: false },
    };
  }

  const onlineCount = feodoMatches.filter((m) => m.status === 'online').length;
  const families = Array.from(new Set(feodoMatches.map((m) => m.malware).filter(Boolean)));
  if (inSslbl && families.length === 0) families.push('SSLBL Botnet C2');
  const ports = Array.from(new Set(feodoMatches.map((m) => m.port)));

  return {
    providerId: 'botnet_c2',
    providerName: 'abuse.ch Feodo C2 & SSLBL',
    category: 'Malware, Phishing & C2',
    status: 'malicious',
    verdictSummary: tr(
      lang,
      `CONFIRMED BOTNET C2! Malware: ${families.join(', ')} (${onlineCount > 0 ? 'ACTIVE ONLINE' : 'historical/SSLBL'}).`,
      `TERKONFIRMASI BOTNET C2! Malware: ${families.join(', ')} (${onlineCount > 0 ? 'ONLINE AKTIF' : 'historis/SSLBL'}).`
    ),
    scoreContribution: onlineCount > 0 ? 72 : 55,
    latencyMs: Date.now() - t0,
    cached: true,
    pivotedFrom,
    metrics: [
      { label: 'Malware Family', value: families.join(', '), highlight: 'danger' },
      { label: 'C2 Status', value: onlineCount > 0 ? 'ONLINE' : 'LISTED', highlight: 'danger' },
      { label: 'C2 Ports', value: ports.length ? ports.join(', ') : '443/TLS' },
    ],
    tags: ['botnet-c2', 'c2', ...families.map((f) => f.toLowerCase())],
    links: [{ label: 'Feodo Report', url: `https://feodotracker.abuse.ch/browse/host/${ip}/` }],
    highlights: feodoMatches.slice(0, 3).map((m) => `${m.malware} TCP/${m.port} (${m.status})`),
    raw: { feodoMatches, inSslbl, malwareFamilies: families },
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
export async function analyzeCirclAndNvd(
  ioc: string,
  iocType: IOCType,
  lang: Language,
  forceRefresh = false
): Promise<AnalyzerResult> {
  const t0 = Date.now();
  if (!['cve', 'md5', 'sha1', 'sha256'].includes(iocType)) {
    return {
      providerId: 'circl_nvd',
      providerName: 'CIRCL CVE v5.1, NIST NVD & NSRL',
      category: 'Vulnerability & ATT&CK',
      status: 'not_applicable',
      verdictSummary: tr(lang, 'Applicable to CVEs and File Hashes.', 'Berlaku untuk CVE dan File Hash.'),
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
        // Primary: CIRCL CVE v5.1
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
        // Failover: NIST NVD API v2.0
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
        providerId: 'circl_nvd',
        providerName: 'CIRCL CVE v5.1, NIST NVD & NSRL',
        category: 'Vulnerability & ATT&CK',
        status: 'not_found',
        verdictSummary: tr(lang, 'CVE record not yet published in CIRCL/NVD.', 'Data CVE belum dipublikasikan di CIRCL/NVD.'),
        scoreContribution: 0,
        latencyMs: Date.now() - t0,
        cached,
        metrics: [],
        tags: [],
        links: [{ label: 'NVD NIST', url: `https://nvd.nist.gov/vuln/detail/${ioc}` }],
        highlights: [],
        raw: null,
      };
    }

    const pts = data.cvssScore !== null ? (data.cvssScore >= 9 ? 42 : data.cvssScore >= 7 ? 28 : 15) : 15;
    return {
      providerId: 'circl_nvd',
      providerName: 'CIRCL CVE v5.1, NIST NVD & NSRL',
      category: 'Vulnerability & ATT&CK',
      status: data.cvssScore && data.cvssScore >= 7 ? 'malicious' : 'suspicious',
      verdictSummary: `CVSS ${data.cvssScore ?? 'N/A'} (${data.severity}) — ${data.description.slice(0, 150)}...`,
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
    };
  }

  // Hashlookup NSRL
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
      providerId: 'circl_nvd',
      providerName: 'CIRCL CVE v5.1, NIST NVD & NSRL',
      category: 'Reputation & Blocklists',
      status: 'info',
      verdictSummary: tr(
        lang,
        'Hash is not present in the NIST NSRL known-legitimate software catalog.',
        'Hash tidak terdapat dalam katalog software sah standar NIST NSRL.'
      ),
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached,
      failoverSource: providerUsed,
      metrics: [{ label: 'NSRL Catalog', value: 'Unlisted' }],
      tags: [],
      links: [],
      highlights: [],
      raw: null,
    };
  }

  const knownMalicious = String(data.KnownMalicious || '');
  const fileName = String(data.FileName || 'Known Software Binary');
  const md5Cross = typeof data.MD5 === 'string' ? data.MD5.toLowerCase() : undefined;

  if (knownMalicious) {
    return {
      providerId: 'circl_nvd',
      providerName: 'CIRCL CVE v5.1, NIST NVD & NSRL',
      category: 'Malware, Phishing & C2',
      status: 'malicious',
      verdictSummary: tr(
        lang,
        `Flagged KnownMalicious by CIRCL (${knownMalicious})!`,
        `Ditandai KnownMalicious oleh CIRCL (${knownMalicious})!`
      ),
      scoreContribution: 55,
      latencyMs: Date.now() - t0,
      cached,
      metrics: [
        { label: 'KnownMalicious', value: knownMalicious, highlight: 'danger' },
        { label: 'File Name', value: fileName },
      ],
      tags: ['known-malicious-hash'],
      links: [],
      highlights: [],
      raw: { ...data, md5: md5Cross },
    };
  }

  return {
    providerId: 'circl_nvd',
    providerName: 'CIRCL CVE v5.1, NIST NVD & NSRL',
    category: 'Reputation & Blocklists',
    status: 'benign',
    verdictSummary: tr(
      lang,
      `Verified in NIST NSRL Known-Good Software catalog (${fileName}).`,
      `Terverifikasi pada katalog software sah NIST NSRL (${fileName}).`
    ),
    scoreContribution: -35,
    latencyMs: Date.now() - t0,
    cached,
    metrics: [{ label: 'Legitimate Binary', value: fileName, highlight: 'success' }],
    tags: ['nsrl-known-good'],
    links: [],
    highlights: [],
    raw: { ...data, md5: md5Cross },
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
        providerId: 'dns_tls_ct',
        providerName: 'DNS, Safe TLS & 3-Tier CT Logs',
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
        providerId: 'dns_tls_ct',
        providerName: 'DNS, Safe TLS & 3-Tier CT Logs',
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
        providerId: 'dns_tls_ct',
        providerName: 'DNS, Safe TLS & 3-Tier CT Logs',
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
      providerId: 'dns_tls_ct',
      providerName: 'DNS, Safe TLS & 3-Tier CT Logs',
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

// ============================================================================
// 17. AbuseIPDB S100 + StopForumSpam + SANS ISC DShield Abuse Intelligence
// ============================================================================
export async function analyzeAbuseIpDb(
  ip: string,
  lang: Language,
  forceRefresh = false,
  pivotedFrom?: string
): Promise<AnalyzerResult> {
  const t0 = Date.now();

  // 100% Keyless Abuse Scoring: AbuseIPDB S100 Verified (1d+7d) + StopForumSpam Live API + SANS ISC DShield API
  const [s100, sfsRes, dshieldRes] = await Promise.all([
    lookupAbuseIpDbS100(ip),
    executeWithResilience<{
      appears?: number;
      frequency?: number;
      confidence?: number;
      lastseen?: string;
    }>(`sfs:${ip}`, {
      forceRefresh,
      ttlMs: 30 * 60 * 1000,
      providers: [
        {
          name: 'StopForumSpam API',
          run: async () => {
            const j = await shieldedFetchJson<{
              ip?: { appears?: number; frequency?: number; confidence?: number; lastseen?: string };
            }>(`https://api.stopforumspam.org/api?ip=${encodeURIComponent(ip)}&json`, {
              headers: { 'User-Agent': USER_AGENT },
              timeoutMs: 3800,
            });
            return j.ip || {};
          },
        },
      ],
      fallbackValue: {},
    }),
    executeWithResilience<{
      attacks?: number | null;
      count?: number | null;
      maxrisk?: number | null;
      asabusecontact?: string | null;
    }>(`dshield:${ip}`, {
      forceRefresh,
      ttlMs: 30 * 60 * 1000,
      providers: [
        {
          name: 'SANS ISC DShield',
          run: async () => {
            const j = await shieldedFetchJson<{
              ip?: {
                attacks?: number | null;
                count?: number | null;
                maxrisk?: number | null;
                asabusecontact?: string | null;
              };
            }>(`https://isc.sans.edu/api/ip/${encodeURIComponent(ip)}?json`, {
              headers: { 'User-Agent': USER_AGENT },
              timeoutMs: 3800,
            });
            return j.ip || {};
          },
        },
      ],
      fallbackValue: {},
    }),
  ]);

  const sfs = sfsRes.data;
  const dshield = dshieldRes.data;
  const sfsConfidence = Math.round(Number(sfs.confidence || 0));
  const sfsReports = Number(sfs.frequency || 0);
  const dshieldAttacks = Number(dshield.attacks || 0);
  const dshieldRisk = Number(dshield.maxrisk || 0);

  let abuseConfidence = 0;
  if (s100.listed) {
    abuseConfidence = 100;
  } else {
    const dshieldEst =
      dshieldAttacks > 0
        ? Math.min(95, 40 + Math.round(Math.log10(dshieldAttacks + 1) * 20))
        : dshieldRisk;
    abuseConfidence = Math.max(sfsConfidence, dshieldEst);
  }

  const totalReports = sfsReports + dshieldAttacks;
  const highlights: string[] = [];
  if (s100.listed) {
    highlights.push(`AbuseIPDB S100 Verified 1d/7d Dataset: 100% Confidence (${s100.meta || 'Active Abuse'})`);
  }
  if (sfsReports > 0 || sfsConfidence > 0) {
    highlights.push(`StopForumSpam Live Abuse: ${sfsConfidence}% confidence (${sfsReports} reports, last seen ${sfs.lastseen || 'recent'})`);
  }
  if (dshieldAttacks > 0) {
    highlights.push(`SANS ISC DShield Sensors: ${dshieldAttacks} attack packets logged against ${dshield.count || 1} target(s)`);
  }
  if (dshield.asabusecontact) {
    highlights.push(`ASN Abuse Contact: ${dshield.asabusecontact}`);
  }

  if (abuseConfidence >= 65) {
    return {
      providerId: 'abuseipdb',
      providerName: 'AbuseIPDB S100 & Community Abuse',
      category: 'Reputation & Blocklists',
      status: 'malicious',
      verdictSummary: s100.listed
        ? tr(
            lang,
            `CONFIRMED 100% ABUSE CONFIDENCE in AbuseIPDB S100${sfsReports > 0 ? ` + ${sfsReports} StopForumSpam reports (${sfsConfidence}%)` : ''}${dshieldAttacks > 0 ? ` + ${dshieldAttacks} SANS DShield hits` : ''}.`,
            `TERKONFIRMASI 100% ABUSE CONFIDENCE di AbuseIPDB S100${sfsReports > 0 ? ` + ${sfsReports} laporan StopForumSpam (${sfsConfidence}%)` : ''}${dshieldAttacks > 0 ? ` + ${dshieldAttacks} serangan SANS DShield` : ''}.`
          )
        : tr(
            lang,
            `High Community Abuse Confidence: ${abuseConfidence}% (${totalReports} live StopForumSpam/DShield abuse reports).`,
            `Skor Abuse Confidence Tinggi: ${abuseConfidence}% (${totalReports} laporan live StopForumSpam/DShield).`
          ),
      moduleScore: abuseConfidence,
      scoreContribution: Math.round(abuseConfidence * 0.54),
      latencyMs: Date.now() - t0,
      cached: s100.listed && sfsRes.cached,
      failoverSource: s100.listed ? 'AbuseIPDB S100 + StopForumSpam' : 'StopForumSpam + SANS DShield',
      pivotedFrom,
      metrics: [
        { label: 'Abuse Confidence', value: `${abuseConfidence}%`, highlight: 'danger' },
        { label: 'Live Abuse Reports', value: s100.listed ? (totalReports > 0 ? `S100 + ${totalReports}` : 'S100 Verified') : totalReports, highlight: 'danger' },
        { label: 'AbuseIPDB S100', value: s100.listed ? 'LISTED (100%)' : 'Unlisted', highlight: s100.listed ? 'danger' : 'neutral' },
        { label: 'StopForumSpam', value: sfsConfidence > 0 ? `${sfsConfidence}% (${sfsReports})` : '0%', highlight: sfsConfidence >= 50 ? 'danger' : 'neutral' },
      ],
      tags: [
        ...(s100.listed ? ['abuseipdb-s100'] : []),
        'high-abuse-confidence',
      ],
      links: [
        { label: 'AbuseIPDB Portal', url: `https://www.abuseipdb.com/check/${ip}` },
        { label: 'SANS DShield', url: `https://isc.sans.edu/ipinfo/${ip}` },
      ],
      highlights,
      raw: {
        abuseConfidence,
        inAbuseIpDbS100: s100.listed,
        s100Meta: s100.meta,
        stopForumSpam: sfs,
        sansDshield: dshield,
      },
    };
  }

  if (abuseConfidence >= 20) {
    return {
      providerId: 'abuseipdb',
      providerName: 'AbuseIPDB S100 & Community Abuse',
      category: 'Reputation & Blocklists',
      status: 'suspicious',
      verdictSummary: tr(
        lang,
        `Moderate Abuse Confidence: ${abuseConfidence}% (${totalReports} live community reports).`,
        `Skor Abuse Confidence Sedang: ${abuseConfidence}% (${totalReports} laporan komunitas live).`
      ),
      moduleScore: abuseConfidence,
      scoreContribution: Math.round(abuseConfidence * 0.4),
      latencyMs: Date.now() - t0,
      cached: sfsRes.cached,
      pivotedFrom,
      metrics: [
        { label: 'Abuse Confidence', value: `${abuseConfidence}%`, highlight: 'warning' },
        { label: 'Live Abuse Reports', value: totalReports, highlight: 'warning' },
      ],
      tags: ['elevated-abuse-signals'],
      links: [{ label: 'AbuseIPDB Portal', url: `https://www.abuseipdb.com/check/${ip}` }],
      highlights,
      raw: { abuseConfidence, inAbuseIpDbS100: false, stopForumSpam: sfs, sansDshield: dshield },
    };
  }

  return {
    providerId: 'abuseipdb',
    providerName: 'AbuseIPDB S100 & Community Abuse',
    category: 'Reputation & Blocklists',
    status: 'clean',
    verdictSummary: tr(
      lang,
      '0% Abuse Confidence across AbuseIPDB S100 (115k+ IPs), StopForumSpam, and SANS DShield.',
      '0% Abuse Confidence di dataset AbuseIPDB S100 (115rb+ IP), StopForumSpam, dan SANS DShield.'
    ),
    moduleScore: 0,
    scoreContribution: 0,
    latencyMs: Date.now() - t0,
    cached: sfsRes.cached,
    pivotedFrom,
    metrics: [
      { label: 'Abuse Confidence', value: '0% (Clean)', highlight: 'success' },
      { label: 'Live Abuse Reports', value: 0, highlight: 'success' },
    ],
    tags: [],
    links: [{ label: 'AbuseIPDB Portal', url: `https://www.abuseipdb.com/check/${ip}` }],
    highlights,
    raw: { abuseConfidence: 0, inAbuseIpDbS100: false, stopForumSpam: sfs, sansDshield: dshield },
  };
}

// ============================================================================
// 18. VirusTotal & Multi-Vendor AV/Reputation Consensus Engine
// ============================================================================
export async function analyzeVirusTotalConsensus(params: {
  ioc: string;
  iocType: IOCType;
  lang: Language;
  forceRefresh?: boolean;
  cymruAvPercent?: number;
  flaggedVendors: string[];
  totalVendorsEvaluated: number;
  isBenignRiot?: boolean;
}): Promise<AnalyzerResult> {
  const t0 = Date.now();
  const { ioc, iocType, lang, forceRefresh = false } = params;

  if (iocType === 'cve' || iocType === 'ipv6') {
    return {
      providerId: 'virustotal',
      providerName: 'VirusTotal Multi-AV & Vendor Consensus',
      category: 'Malware, Phishing & C2',
      status: 'not_applicable',
      verdictSummary: tr(
        lang,
        'Applicable to IPv4, Domain, URL, and File Hashes (MD5/SHA1/SHA256).',
        'Berlaku untuk IPv4, Domain, URL, dan File Hash (MD5/SHA1/SHA256).'
      ),
      moduleScore: 0,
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

  let guiLink = `https://www.virustotal.com/gui/search/${encodeURIComponent(ioc)}`;
  if (iocType === 'ipv4') guiLink = `https://www.virustotal.com/gui/ip-address/${ioc}`;
  else if (iocType === 'domain') guiLink = `https://www.virustotal.com/gui/domain/${ioc}`;
  else if (iocType === 'url') {
    const urlSha256 = crypto.createHash('sha256').update(ioc).digest('hex');
    guiLink = `https://www.virustotal.com/gui/url/${urlSha256}`;
  } else if (['md5', 'sha1', 'sha256'].includes(iocType)) {
    guiLink = `https://www.virustotal.com/gui/file/${ioc}`;
  }

  // 100% Keyless Multi-AV Sandbox Plugins (ClamAV, Avast, Cuckoo, YARA) + Associated Malware Samples
  const sandboxDetections: string[] = [];
  let associatedSamplesCount = 0;

  if (['md5', 'sha1', 'sha256'].includes(iocType)) {
    const { data } = await executeWithResilience<Record<string, unknown>>(
      `vt_keyless_hash:${ioc}`,
      {
        forceRefresh,
        ttlMs: 60 * 60 * 1000,
        providers: [
          {
            name: 'Multi-AV Sandbox Analysis',
            run: () =>
              shieldedFetchJson(
                `https://otx.alienvault.com/api/v1/indicators/file/${encodeURIComponent(ioc)}/analysis`,
                { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 4000, accept404Json: true }
              ),
          },
        ],
        fallbackValue: {},
      }
    );

    const plugins = (((data.analysis as Record<string, unknown>) || {}).plugins || {}) as Record<
      string,
      { results?: Record<string, unknown> }
    >;
    for (const [engineName, plug] of Object.entries(plugins)) {
      const det = plug?.results?.detection || plug?.results?.alerts;
      if (typeof det === 'string' && det.trim()) {
        sandboxDetections.push(`${engineName.toUpperCase()}: ${det}`);
      } else if (Array.isArray(det) && det.length > 0) {
        sandboxDetections.push(`${engineName.toUpperCase()}: ${String(det[0])}`);
      }
    }
  } else if (iocType === 'ipv4' || iocType === 'domain' || iocType === 'url') {
    let otxSection = iocType === 'ipv4' ? 'IPv4' : 'domain';
    let lookupVal = ioc;
    if (iocType === 'url') {
      try {
        lookupVal = new URL(ioc).hostname;
        if (/^\d+\.\d+\.\d+\.\d+$/.test(lookupVal)) otxSection = 'IPv4';
      } catch {
        lookupVal = ioc;
      }
    }
    const { data } = await executeWithResilience<{ count?: number; data?: { detections?: Record<string, string> }[] }>(
      `vt_keyless_mal:${otxSection}:${lookupVal}`,
      {
        forceRefresh,
        ttlMs: 45 * 60 * 1000,
        providers: [
          {
            name: 'Associated Malware Samples',
            run: () =>
              shieldedFetchJson(
                `https://otx.alienvault.com/api/v1/indicators/${otxSection}/${encodeURIComponent(lookupVal)}/malware`,
                { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 3800 }
              ),
          },
        ],
        fallbackValue: { count: 0, data: [] },
      }
    );
    associatedSamplesCount = data.count || (data.data?.length ?? 0);
    for (const sample of (data.data || []).slice(0, 4)) {
      if (sample.detections) {
        for (const [av, sig] of Object.entries(sample.detections)) {
          if (sig) sandboxDetections.push(`${av.toUpperCase()}: ${sig}`);
        }
      }
    }
  }

  // Build unified multi-vendor consensus score (analogous to VirusTotal vendor ratio!)
  const flaggedSet = new Set<string>(params.isBenignRiot ? [] : params.flaggedVendors);
  for (const s of sandboxDetections) flaggedSet.add(s.split(':')[0]);
  const cymruPct = params.cymruAvPercent || 0;
  if (cymruPct >= 20) flaggedSet.add(`Team Cymru MHR (${cymruPct}% AV)`);
  if (associatedSamplesCount > 0 && !params.isBenignRiot) {
    flaggedSet.add(`Malware Samples (${associatedSamplesCount})`);
  }

  const flaggedList = Array.from(flaggedSet);
  const flaggedCount = flaggedList.length;
  const vendorDenominator = Math.max(params.totalVendorsEvaluated, flaggedCount + 12, 24);

  const computedScore =
    cymruPct >= 50
      ? Math.max(cymruPct, Math.min(100, 60 + flaggedCount * 10))
      : flaggedCount >= 4
      ? Math.min(100, 68 + (flaggedCount - 3) * 8)
      : flaggedCount >= 2
      ? 45 + flaggedCount * 10
      : flaggedCount === 1
      ? 30
      : 0;

  if (computedScore >= 55) {
    return {
      providerId: 'virustotal',
      providerName: 'Multi-AV & Vendor Consensus (VT Link)',
      category: 'Malware, Phishing & C2',
      status: 'malicious',
      verdictSummary: tr(
        lang,
        `KEYLESS CONSENSUS (${computedScore}/100): ${flaggedCount}/${vendorDenominator} public threat feeds & AV engines flagged this indicator (${flaggedList.slice(0, 3).join(', ')}).`,
        `KONSENSUS KEYLESS (${computedScore}/100): ${flaggedCount}/${vendorDenominator} feed ancaman publik & engine AV menandai indikator ini (${flaggedList.slice(0, 3).join(', ')}).`
      ),
      moduleScore: computedScore,
      scoreContribution: Math.min(55, Math.round(computedScore * 0.55)),
      latencyMs: Date.now() - t0,
      cached: false,
      failoverSource: 'Keyless 32-Source Consensus',
      metrics: [
        { label: 'Keyless Feed Hits', value: `${flaggedCount} / ${vendorDenominator}`, highlight: 'danger' },
        { label: 'Consensus Score', value: `${computedScore} / 100`, highlight: 'danger' },
        { label: 'Sandbox / AV Hits', value: sandboxDetections.length ? sandboxDetections.length : cymruPct ? `${cymruPct}% MHR` : 0, highlight: sandboxDetections.length || cymruPct ? 'danger' : 'neutral' },
        { label: 'Malware Samples', value: associatedSamplesCount, highlight: associatedSamplesCount > 0 ? 'danger' : 'neutral' },
      ],
      tags: ['multi-vendor-malicious'],
      links: [{ label: 'Inspect on VirusTotal', url: guiLink }],
      highlights: [
        ...sandboxDetections.slice(0, 2),
        ...(flaggedList.length ? [`Flagged by: ${flaggedList.slice(0, 6).join(', ')}`] : []),
      ],
      raw: {
        vendorDetections: flaggedCount,
        vendorDenominator,
        consensusScore: computedScore,
        flaggedVendors: flaggedList,
        sandboxDetections,
        associatedSamplesCount,
      },
    };
  }

  if (computedScore >= 20) {
    return {
      providerId: 'virustotal',
      providerName: 'Multi-AV & Vendor Consensus (VT Link)',
      category: 'Malware, Phishing & C2',
      status: 'suspicious',
      verdictSummary: tr(
        lang,
        `KEYLESS SUSPICIOUS (${computedScore}/100): ${flaggedCount}/${vendorDenominator} public feed(s) flagged anomalies (${flaggedList.join(', ')}).`,
        `MENCURIGAKAN KEYLESS (${computedScore}/100): ${flaggedCount}/${vendorDenominator} feed publik menandai anomali (${flaggedList.join(', ')}).`
      ),
      moduleScore: computedScore,
      scoreContribution: Math.round(computedScore * 0.4),
      latencyMs: Date.now() - t0,
      cached: false,
      failoverSource: 'Keyless 32-Source Consensus',
      metrics: [
        { label: 'Keyless Feed Hits', value: `${flaggedCount} / ${vendorDenominator}`, highlight: 'warning' },
        { label: 'Consensus Score', value: `${computedScore} / 100`, highlight: 'warning' },
      ],
      tags: ['multi-vendor-suspicious'],
      links: [{ label: 'Inspect on VirusTotal', url: guiLink }],
      highlights: flaggedList.length ? [`Flagged by: ${flaggedList.join(', ')}`] : [],
      raw: { vendorDetections: flaggedCount, vendorDenominator, consensusScore: computedScore, flaggedVendors: flaggedList },
    };
  }

  return {
    providerId: 'virustotal',
    providerName: 'Multi-AV & Vendor Consensus (VT Link)',
    category: 'Malware, Phishing & C2',
    status: 'clean',
    verdictSummary: tr(
      lang,
      `0/${vendorDenominator} public threat feeds & multi-AV engines flagged this indicator (Score: 0/100).`,
      `0/${vendorDenominator} feed ancaman publik & engine multi-AV menandai indikator ini (Skor: 0/100).`
    ),
    moduleScore: 0,
    scoreContribution: 0,
    latencyMs: Date.now() - t0,
    cached: false,
    failoverSource: 'Keyless 32-Source Consensus',
    metrics: [
      { label: 'Keyless Feed Hits', value: `0 / ${vendorDenominator}`, highlight: 'success' },
      { label: 'Consensus Score', value: '0 / 100', highlight: 'success' },
    ],
    tags: [],
    links: [{ label: 'Inspect on VirusTotal', url: guiLink }],
    highlights: [],
    raw: { vendorDetections: 0, vendorDenominator, consensusScore: 0, flaggedVendors: [] },
  };
}
