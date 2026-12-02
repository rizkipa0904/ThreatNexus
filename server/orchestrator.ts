import crypto from 'crypto';
import {
  AnalyzerResult,
  BulkTriageItem,
  CorrelatedVulnerability,
  GraphEdge,
  GraphNode,
  InfrastructureSummary,
  InvestigationReport,
  Language,
  PlaybookMode,
  RiskFactor,
  VerdictLevel,
} from '../shared/types';
import { extractIocsFromText, parseIOC } from './iocParser';
import {
  analyzeAbuseIpDb,
  analyzeAlienVaultOtx,
  analyzeAttackerFeeds,
  analyzeBotnetC2,
  analyzeCirclAndNvd,
  analyzeCybercrimeCidrs,
  analyzeDnsblMatrix,
  analyzeDnsTlsCt,
  analyzeGreyNoise,
  analyzeIpInfoBgp,
  analyzePhishingIntel,
  analyzeRdapWhois,
  analyzeShodanInternetDb,
  analyzeTeamCymruMhr,
  analyzeTorAndAnonymizer,
  analyzeUrlScan,
  analyzeVirusTotalConsensus,
  fetchEpssBatch,
} from './analyzers';
import { lookupCisaKev } from './feeds';
import { enrichVulnerabilitiesAndBuildAnalyzer } from './exploitIntel';
import {
  analyzeRpkiAndEmailPosture,
  analyzeSslblAndTlsForensics,
} from './postureAnalyzers';
import { correlateMitreAttack } from './mitreEngine';
import { buildDetectionAndResponsePlaybook } from './detectionBuilder';
import { isSafePublicIp } from './security';
import { executeWithResilience, shieldedFetchJson } from './rateLimitShield';

const tr = (lang: Language, en: string, id: string) => (lang === 'id' ? id : en);

const KNOWN_PUBLIC_BENIGN_IPS: Record<string, string> = {
  '1.1.1.1': 'Cloudflare Public DNS',
  '1.0.0.1': 'Cloudflare Public DNS',
  '8.8.8.8': 'Google Public DNS',
  '8.8.4.4': 'Google Public DNS',
  '9.9.9.9': 'Quad9 Filtered DNS',
  '149.112.112.112': 'Quad9 Public DNS',
  '208.67.222.222': 'Cisco OpenDNS',
};

function makeNotApplicable(
  providerId: AnalyzerResult['providerId'],
  providerName: string,
  category: AnalyzerResult['category'],
  reason: string
): AnalyzerResult {
  return {
    providerId,
    providerName,
    category,
    status: 'not_applicable',
    verdictSummary: reason,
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

async function enrichCveQuickSummary(cveId: string): Promise<{
  cvssScore: number | null;
  severity: CorrelatedVulnerability['severity'];
  summary: string;
}> {
  const { data } = await executeWithResilience(`cve_quick:${cveId}`, {
    ttlMs: 12 * 60 * 60 * 1000,
    providers: [
      {
        name: 'CIRCL CVE',
        run: async () => {
          const data = await shieldedFetchJson<Record<string, unknown>>(
            `https://cve.circl.lu/api/cve/${encodeURIComponent(cveId)}`,
            { headers: { 'User-Agent': 'AegisOwl-Enterprise/3.0' }, timeoutMs: 3800 }
          );
          const cna = (((data as { containers?: { cna?: Record<string, unknown> } }).containers || {}).cna || {}) as Record<string, unknown>;
          const descriptions = Array.isArray(cna.descriptions) ? (cna.descriptions as { lang?: string; value?: string }[]) : [];
          const summary = descriptions.find((d) => d.lang?.startsWith('en'))?.value || String((data as { summary?: string }).summary || 'Public vulnerability record.');
          let cvssScore: number | null = null;
          let severity: CorrelatedVulnerability['severity'] = 'UNKNOWN';
          const metricsArr = Array.isArray(cna.metrics)
            ? (cna.metrics as Record<string, { baseScore?: number; baseSeverity?: string }>[])
            : [];
          for (const m of metricsArr) {
            const v = m.cvssV3_1 || m.cvssV3_0 || m.cvssV4_0 || m.cvssV2_0;
            if (v && typeof v.baseScore === 'number') {
              cvssScore = v.baseScore;
              const rawSev = (v.baseSeverity || '').toUpperCase();
              if (rawSev === 'CRITICAL' || rawSev === 'HIGH' || rawSev === 'MEDIUM' || rawSev === 'LOW') {
                severity = rawSev;
              } else {
                severity = cvssScore >= 9 ? 'CRITICAL' : cvssScore >= 7 ? 'HIGH' : cvssScore >= 4 ? 'MEDIUM' : 'LOW';
              }
              break;
            }
          }
          return { cvssScore, severity, summary: summary.slice(0, 280) };
        },
      },
    ],
    fallbackValue: {
      cvssScore: null,
      severity: 'UNKNOWN' as CorrelatedVulnerability['severity'],
      summary: 'Detected on exposed network service; inspect vendor security advisories.',
    },
  });
  return data;
}

export async function runInvestigation(
  rawInput: string,
  options: { playbook?: PlaybookMode; forceRefresh?: boolean; lang?: Language } = {}
): Promise<InvestigationReport> {
  const startTime = Date.now();
  const playbook: PlaybookMode = options.playbook || 'deep';
  const forceRefresh = Boolean(options.forceRefresh);
  const lang: Language = options.lang === 'id' ? 'id' : 'en';

  const parsed = parseIOC(rawInput);
  if (!parsed) {
    throw new Error(
      tr(
        lang,
        'Unrecognized IOC format. Enter a valid IPv4, IPv6, Domain, URL, File Hash (MD5/SHA1/SHA256), or CVE ID (e.g., CVE-2024-3400).',
        'Format IOC tidak dikenali. Masukkan IPv4, IPv6, Domain, URL, File Hash (MD5/SHA1/SHA256), atau CVE ID (misal CVE-2024-3400).'
      )
    );
  }

  if (parsed.isPrivateOrInternal) {
    throw new Error(
      tr(
        lang,
        `Indicator "${parsed.ioc}" belongs to a private/internal/loopback range (SSRF protection active) and cannot be queried publicly.`,
        `Indikator "${parsed.ioc}" merupakan jaringan privat/internal/loopback (proteksi SSRF aktif) dan tidak dapat dipindai pada jaringan publik.`
      )
    );
  }

  const { ioc, defanged, type: iocType, extractedHost } = parsed;

  // ==========================================================================
  // STAGE 1: Direct Artifact Analyzers + Resilient DNS/TLS/CT
  // ==========================================================================
  const [
    dnsBundle,
    otxRes,
    urlscanRes,
    phishingRes,
    circlNvdRes,
    rdapRes,
  ] = await Promise.all([
    analyzeDnsTlsCt(ioc, iocType, playbook, lang, extractedHost, forceRefresh),
    analyzeAlienVaultOtx(ioc, iocType, lang, forceRefresh),
    analyzeUrlScan(ioc, iocType, lang, extractedHost, forceRefresh),
    analyzePhishingIntel(ioc, iocType, lang, extractedHost),
    analyzeCirclAndNvd(ioc, iocType, lang, forceRefresh),
    playbook === 'fast'
      ? Promise.resolve(
          makeNotApplicable(
            'rdap_whois',
            'RDAP WHOIS & NRD Age Engine',
            'Exposure & Infrastructure',
            tr(lang, 'Skipped in Fast Triage mode.', 'Dilewati pada mode Fast Triage.')
          )
        )
      : analyzeRdapWhois(ioc, iocType, lang, extractedHost, forceRefresh),
  ]);

  const crossMd5 =
    (typeof circlNvdRes.raw?.md5 === 'string' && /^[a-f0-9]{32}$/i.test(circlNvdRes.raw.md5)
      ? circlNvdRes.raw.md5
      : undefined) ||
    (typeof otxRes.raw?.md5 === 'string' && /^[a-f0-9]{32}$/i.test(otxRes.raw.md5)
      ? otxRes.raw.md5
      : undefined);

  const cymruMhrPromise = analyzeTeamCymruMhr(ioc, iocType, lang, crossMd5);

  let targetIp: string | null = null;
  let pivotedFrom: string | undefined = undefined;

  if (iocType === 'ipv4' || iocType === 'ipv6') {
    targetIp = ioc;
  } else if (iocType === 'domain' || iocType === 'url') {
    const ipv4Candidate = dnsBundle.resolvedIps.find(
      (ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && isSafePublicIp(ip)
    );
    if (ipv4Candidate) {
      targetIp = ipv4Candidate;
      pivotedFrom = ioc;
    } else if (otxRes.raw && Array.isArray(otxRes.raw.passiveIps)) {
      const passiveIpv4 = (otxRes.raw.passiveIps as string[]).find(
        (ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && isSafePublicIp(ip)
      );
      if (passiveIpv4) {
        targetIp = passiveIpv4;
        pivotedFrom = `${ioc} (Passive DNS)`;
      }
    }
  }

  // ==========================================================================
  // STAGE 2: Parallel Infrastructure, Blocklist, CIDR, Tor, DNSBL & C2 Engines
  // ==========================================================================
  const isIpv4 = Boolean(targetIp && /^\d+\.\d+\.\d+\.\d+$/.test(targetIp));
  const naReason =
    iocType === 'domain' || iocType === 'url'
      ? tr(
          lang,
          'Domain did not resolve to an active public IPv4 address.',
          'Domain tidak me-resolve ke alamat IPv4 publik aktif.'
        )
      : tr(
          lang,
          `Not applicable for ${iocType.toUpperCase()} artifacts.`,
          `Tidak berlaku untuk artefak ${iocType.toUpperCase()}.`
        );

  const [
    cymruMhrRes,
    abuseIpDbRes,
    shodanRes,
    greynoiseRes,
    ipinfoRes,
    cidrRes,
    attackerRes,
    dnsblRes,
    botnetC2Res,
  ] = await Promise.all([
    cymruMhrPromise,
    targetIp && isIpv4
      ? analyzeAbuseIpDb(targetIp, lang, forceRefresh, pivotedFrom)
      : Promise.resolve(makeNotApplicable('abuseipdb', 'AbuseIPDB S100 Reputation', 'Reputation & Blocklists', naReason)),
    targetIp && isIpv4
      ? analyzeShodanInternetDb(targetIp, lang, forceRefresh, pivotedFrom)
      : Promise.resolve(makeNotApplicable('shodan_internetdb', 'Shodan InternetDB', 'Exposure & Infrastructure', naReason)),
    targetIp && isIpv4
      ? analyzeGreyNoise(targetIp, lang, forceRefresh, pivotedFrom)
      : Promise.resolve(makeNotApplicable('greynoise', 'GreyNoise & Scanner Intelligence', 'Exposure & Infrastructure', naReason)),
    targetIp
      ? analyzeIpInfoBgp(targetIp, lang, forceRefresh, pivotedFrom)
      : Promise.resolve(makeNotApplicable('ipinfo_bgp', 'Multi-Geo & Team Cymru BGP', 'Exposure & Infrastructure', naReason)),
    targetIp && isIpv4
      ? analyzeCybercrimeCidrs(targetIp, lang, pivotedFrom)
      : Promise.resolve(makeNotApplicable('cybercrime_cidrs', 'Spamhaus DROP & FireHOL L1 CIDRs', 'Reputation & Blocklists', naReason)),
    targetIp && isIpv4
      ? analyzeAttackerFeeds(targetIp, lang, pivotedFrom)
      : Promise.resolve(makeNotApplicable('attacker_feeds', 'Blocklist.de, IPsum 30+, GreenSnow & ET', 'Reputation & Blocklists', naReason)),
    targetIp || extractedHost
      ? analyzeDnsblMatrix(isIpv4 ? targetIp : null, extractedHost, lang, forceRefresh, pivotedFrom)
      : Promise.resolve(makeNotApplicable('dnsbl_matrix', 'Multi-DNSBL & Domain URI Matrix', 'Reputation & Blocklists', naReason)),
    targetIp && isIpv4
      ? analyzeBotnetC2(targetIp, lang, pivotedFrom)
      : Promise.resolve(makeNotApplicable('botnet_c2', 'abuse.ch Feodo C2 & SSLBL', 'Malware, Phishing & C2', naReason)),
  ]);

  const ipinfoRaw = (ipinfoRes.raw || {}) as Record<string, unknown>;
  const torRes =
    targetIp && isIpv4
      ? await analyzeTorAndAnonymizer(
          targetIp,
          lang,
          Boolean(ipinfoRaw.proxy),
          Boolean(ipinfoRaw.hosting),
          pivotedFrom
        )
      : makeNotApplicable('tor_anonymizer', 'Tor Exit & Proxy/Hosting Telemetry', 'Exposure & Infrastructure', naReason);

  // ==========================================================================
  // STAGE 3: CISA KEV + FIRST.org EPSS + Multi-CVE Correlation
  // ==========================================================================
  const discoveredCveIds = new Set<string>();
  if (iocType === 'cve') discoveredCveIds.add(ioc.toUpperCase());
  if (shodanRes.raw && Array.isArray(shodanRes.raw.vulns)) {
    for (const v of shodanRes.raw.vulns as string[]) {
      if (typeof v === 'string' && v.toUpperCase().startsWith('CVE-')) {
        discoveredCveIds.add(v.toUpperCase());
      }
    }
  }

  const cveList = Array.from(discoveredCveIds).slice(0, 20);
  const vulnT0 = Date.now();
  const epssMap = await fetchEpssBatch(cveList);
  const correlatedVulns: CorrelatedVulnerability[] = [];

  await Promise.all(
    cveList.map(async (cveId, idx) => {
      const kevHit = await lookupCisaKev(cveId);
      const epssEntry = epssMap.get(cveId);
      let cvssScore: number | null = null;
      let severity: CorrelatedVulnerability['severity'] = kevHit ? 'CRITICAL' : 'HIGH';
      let summary =
        kevHit?.shortDescription ||
        tr(
          lang,
          'Public vulnerability identified on exposed service.',
          'Kerentanan publik teridentifikasi pada layanan host.'
        );

      if (iocType === 'cve' && circlNvdRes.raw) {
        cvssScore = (circlNvdRes.raw.cvssScore as number | null) ?? null;
        const s = String(circlNvdRes.raw.severity || '');
        if (s === 'CRITICAL' || s === 'HIGH' || s === 'MEDIUM' || s === 'LOW') severity = s;
        if (circlNvdRes.raw.description) summary = String(circlNvdRes.raw.description);
      } else if (idx < 4 && playbook !== 'fast') {
        const quick = await enrichCveQuickSummary(cveId);
        cvssScore = quick.cvssScore;
        if (quick.severity !== 'UNKNOWN') severity = quick.severity;
        if (!kevHit && quick.summary) summary = quick.summary;
      }

      correlatedVulns.push({
        cveId,
        cvssScore,
        epssScore: epssEntry?.epss ?? null,
        epssPercentile: epssEntry?.percentile ?? null,
        severity,
        inCisaKev: Boolean(kevHit),
        kevVendor: kevHit?.vendorProject,
        kevProduct: kevHit?.product,
        kevVulnerabilityName: kevHit?.vulnerabilityName,
        kevDateAdded: kevHit?.dateAdded,
        kevDueDate: kevHit?.dueDate,
        kevRansomwareUse: kevHit?.knownRansomwareCampaignUse,
        kevRequiredAction: kevHit?.requiredAction,
        summary,
        cwe: kevHit?.cwes?.[0],
        source: iocType === 'cve' ? 'Direct CVE Lookup' : 'Shodan InternetDB',
      });
    })
  );

  correlatedVulns.sort((a, b) => {
    if (a.inCisaKev && !b.inCisaKev) return -1;
    if (!a.inCisaKev && b.inCisaKev) return 1;
    return (b.epssScore || 0) - (a.epssScore || 0) || (b.cvssScore || 0) - (a.cvssScore || 0);
  });

  const kevMatches = correlatedVulns.filter((v) => v.inCisaKev);
  const ransomKevCount = kevMatches.filter((v) => v.kevRansomwareUse?.toLowerCase() === 'known').length;
  const maxEpss = correlatedVulns.reduce((m, v) => Math.max(m, v.epssScore || 0), 0);

  const firstEpssAnalyzer: AnalyzerResult =
    ['md5', 'sha1', 'sha256'].includes(iocType)
      ? makeNotApplicable(
          'first_epss',
          'FIRST.org EPSS Exploit Prediction',
          'Vulnerability & ATT&CK',
          tr(lang, 'Applicable to CVE, IP, Domain, & URL.', 'Berlaku untuk CVE, IP, Domain, & URL.')
        )
      : {
          providerId: 'first_epss',
          providerName: 'FIRST.org EPSS Exploit Prediction',
          category: 'Vulnerability & ATT&CK',
          status:
            maxEpss >= 0.5
              ? 'malicious'
              : maxEpss >= 0.1
              ? 'suspicious'
              : cveList.length > 0
              ? 'info'
              : 'clean',
          verdictSummary:
            cveList.length > 0
              ? tr(
                  lang,
                  `Peak 30-day real-world exploitation probability: ${(maxEpss * 100).toFixed(2)}% across ${cveList.length} CVE(s).`,
                  `Probabilitas eksploitasi tertinggi 30-hari ke depan: ${(maxEpss * 100).toFixed(2)}% dari ${cveList.length} CVE.`
                )
              : tr(
                  lang,
                  '0 CVEs detected — 0% active EPSS exploitation probability.',
                  '0 CVE terdeteksi — 0% probabilitas eksploitasi EPSS.'
                ),
          scoreContribution: maxEpss >= 0.7 ? 24 : maxEpss >= 0.3 ? 14 : 0,
          latencyMs: Date.now() - vulnT0,
          cached: false,
          metrics: [
            {
              label: 'Peak EPSS (30d)',
              value: cveList.length ? `${(maxEpss * 100).toFixed(2)}%` : '0%',
              highlight: maxEpss >= 0.5 ? 'danger' : maxEpss >= 0.1 ? 'warning' : 'success',
            },
            { label: 'Scored CVEs', value: epssMap.size, highlight: 'info' },
          ],
          tags: maxEpss >= 0.5 ? ['high-epss-risk'] : [],
          links: [{ label: 'FIRST.org EPSS', url: 'https://www.first.org/epss/' }],
          highlights: correlatedVulns
            .filter((v) => v.epssScore)
            .slice(0, 3)
            .map((v) => `${v.cveId}: ${((v.epssScore || 0) * 100).toFixed(2)}% probability`),
          raw: { maxEpss, scoredCount: epssMap.size },
        };

  const cisaKevAnalyzer: AnalyzerResult =
    ['md5', 'sha1', 'sha256'].includes(iocType)
      ? makeNotApplicable(
          'cisa_kev',
          'CISA KEV Exploited Catalog',
          'Vulnerability & ATT&CK',
          tr(lang, 'Applicable to CVE, IP, Domain, & URL.', 'Berlaku untuk CVE, IP, Domain, & URL.')
        )
      : {
          providerId: 'cisa_kev',
          providerName: 'CISA KEV Exploited Catalog',
          category: 'Vulnerability & ATT&CK',
          status: kevMatches.length > 0 ? 'malicious' : cveList.length > 0 ? 'info' : 'clean',
          verdictSummary:
            kevMatches.length > 0
              ? tr(
                  lang,
                  `CRITICAL: ${kevMatches.length} CVE(s) confirmed actively exploited in the wild (CISA KEV)!`,
                  `KRITIS: ${kevMatches.length} CVE terbukti aktif dieksploitasi pada katalog CISA KEV!`
                )
              : cveList.length > 0
              ? tr(
                  lang,
                  `Out of ${cveList.length} detected CVE(s), 0 are currently listed in CISA KEV.`,
                  `Dari ${cveList.length} CVE terdeteksi, 0 terdaftar di CISA KEV.`
                )
              : tr(
                  lang,
                  '0 CISA KEV exploited vulnerabilities associated with this target.',
                  '0 kerentanan CISA KEV pada target ini.'
                ),
          scoreContribution:
            kevMatches.length > 0
              ? Math.min(58, 35 + kevMatches.length * 8 + ransomKevCount * 10)
              : 0,
          latencyMs: Date.now() - vulnT0,
          cached: true,
          metrics: [
            { label: 'CISA KEV Hits', value: kevMatches.length, highlight: kevMatches.length ? 'danger' : 'success' },
            { label: 'Ransomware Linked', value: ransomKevCount, highlight: ransomKevCount ? 'danger' : 'neutral' },
            { label: 'Checked CVEs', value: cveList.length, highlight: 'info' },
          ],
          tags: [
            ...(kevMatches.length > 0 ? ['cisa-kev-exploited'] : []),
            ...(ransomKevCount > 0 ? ['ransomware-cve'] : []),
          ],
          links: [{ label: 'CISA KEV Catalog', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' }],
          highlights: kevMatches
            .slice(0, 3)
            .map((k) => `${k.cveId} (${k.kevVendor} ${k.kevProduct}) — Ransomware: ${k.kevRansomwareUse}`),
          raw: { kevMatches, totalChecked: cveList.length },
        };

  // ==========================================================================
  // STAGE 4: Parallel Deep Forensics (Exploit PoC/Nuclei + RPKI/Email + SSLBL SHA1 TLS) & Unified Infra
  // ==========================================================================
  const bgpRaw = (ipinfoRaw.bgp || {}) as { asn?: string; bgpPrefix?: string };
  const shodanRaw = (shodanRes.raw || {}) as Record<string, unknown>;
  const rdapRaw = (rdapRes.raw || {}) as Record<string, unknown>;
  const gnRaw = (greynoiseRes.raw || {}) as Record<string, unknown>;
  const torRaw = (torRes.raw || {}) as { isTor?: boolean };

  let coordinates: { lat: number; lon: number } | undefined;
  if (typeof ipinfoRaw.loc === 'string' && ipinfoRaw.loc.includes(',')) {
    const [latS, lonS] = ipinfoRaw.loc.split(',');
    const lat = parseFloat(latS);
    const lon = parseFloat(lonS);
    if (!Number.isNaN(lat) && !Number.isNaN(lon)) coordinates = { lat, lon };
  }

  const orgStr = String(ipinfoRaw.org || '');
  const asnMatch = orgStr.match(/^(AS\d+)\s*(.*)$/i);
  const asn =
    (typeof ipinfoRaw.asn === 'string' && ipinfoRaw.asn) ||
    (asnMatch ? asnMatch[1].toUpperCase() : bgpRaw.asn);
  const orgName = asnMatch ? asnMatch[2] : orgStr || undefined;

  const shodanPorts = Array.isArray(shodanRaw.ports) ? (shodanRaw.ports as number[]) : [];
  const shodanHosts = Array.isArray(shodanRaw.hostnames) ? (shodanRaw.hostnames as string[]) : [];
  const shodanCpes = Array.isArray(shodanRaw.cpes) ? (shodanRaw.cpes as string[]) : [];
  const shodanTags = Array.isArray(shodanRaw.tags) ? (shodanRaw.tags as string[]) : [];

  const [exploitPocRes, rpkiEmailOutcome, sslblTlsOutcome] = await Promise.all([
    enrichVulnerabilitiesAndBuildAnalyzer({
      iocType,
      vulnerabilities: correlatedVulns,
      lang,
      forceRefresh,
      maxCvesToCheck: playbook === 'fast' ? 2 : 5,
    }),
    analyzeRpkiAndEmailPosture({
      ioc,
      iocType,
      targetIp: isIpv4 ? targetIp : null,
      asn,
      bgpPrefix: bgpRaw.bgpPrefix,
      extractedHost,
      lang,
      forceRefresh,
      pivotedFrom,
    }),
    analyzeSslblAndTlsForensics({
      ioc,
      iocType,
      targetIp: isIpv4 ? targetIp : null,
      hostname: extractedHost || (iocType === 'domain' ? ioc : undefined),
      openPorts: shodanPorts,
      playbook,
      lang,
      pivotedFrom,
    }),
  ]);

  const allHostnames = Array.from(
    new Set(
      [
        ...dnsBundle.ptrHostnames,
        ...shodanHosts,
        typeof ipinfoRaw.hostname === 'string' ? ipinfoRaw.hostname : '',
      ].filter(Boolean)
    )
  );

  const isKnownPublicBenign = Boolean(targetIp && KNOWN_PUBLIC_BENIGN_IPS[targetIp]);
  const isOtxWhitelistedBenign =
    otxRes.status === 'benign' &&
    phishingRes.status !== 'malicious' &&
    botnetC2Res.status !== 'malicious' &&
    sslblTlsOutcome.result.status !== 'malicious' &&
    abuseIpDbRes.status !== 'malicious';
  const isBenignRiot = Boolean(gnRaw.riot) || isKnownPublicBenign || isOtxWhitelistedBenign;

  const liveCert = sslblTlsOutcome.cert;
  const infrastructure: InfrastructureSummary = {
    ipAddresses: dnsBundle.resolvedIps.length
      ? dnsBundle.resolvedIps
      : targetIp
      ? [targetIp]
      : [],
    primaryIp: targetIp || undefined,
    asn,
    bgpPrefix: bgpRaw.bgpPrefix,
    org: orgName,
    isp: orgName,
    country: String(ipinfoRaw.country || '') || undefined,
    countryCode: String(ipinfoRaw.country || '') || undefined,
    city: String(ipinfoRaw.city || '') || undefined,
    region: String(ipinfoRaw.region || '') || undefined,
    coordinates,
    hostnames: allHostnames,
    nameservers: dnsBundle.nsRecords,
    mxRecords: dnsBundle.mxRecords,
    openPorts: shodanPorts,
    cpes: shodanCpes,
    registrar: typeof rdapRaw.registrar === 'string' ? rdapRaw.registrar : undefined,
    registeredDate:
      typeof rdapRaw.registeredDate === 'string' ? rdapRaw.registeredDate.slice(0, 10) : undefined,
    domainAgeDays: typeof rdapRaw.domainAgeDays === 'number' ? rdapRaw.domainAgeDays : null,
    tlsSubject: liveCert?.subject,
    tlsIssuer: liveCert?.issuer || dnsBundle.tlsIssuer,
    tlsValidTo: liveCert?.validTo || dnsBundle.tlsValidTo,
    tlsSha1: liveCert?.sha1,
    tlsSha256: liveCert?.sha256,
    tlsSerial: liveCert?.serialNumber,
    tlsSelfSigned: liveCert?.selfSigned,
    tlsExpired: liveCert?.expired,
    tlsPort: liveCert?.port,
    tlsSslblMatch: sslblTlsOutcome.sslblMatch,
    rpkiStatus: rpkiEmailOutcome.rpkiStatus,
    rpkiRoas: rpkiEmailOutcome.rpkiRoas,
    abuseContactEmail: rpkiEmailOutcome.abuseContactEmail,
    emailPosture: rpkiEmailOutcome.emailPosture,
    subdomains: dnsBundle.subdomains,
    isTor: Boolean(torRaw.isTor) || shodanTags.includes('tor'),
    isVpnOrProxy: Boolean(ipinfoRaw.proxy) || shodanTags.includes('vpn') || shodanTags.includes('proxy'),
    isHosting: Boolean(ipinfoRaw.hosting),
    isBenignRiot,
  };

  // Collect all independent vendor/feed flags to feed Keyless Multi-Vendor Consensus (100% honest source attribution)
  const flaggedVendors: string[] = [];
  if (Boolean(abuseIpDbRes.raw?.inAbuseIpDbS100)) {
    flaggedVendors.push('AbuseIPDB S100 (100%)');
  }
  const sfsConf = Number(((abuseIpDbRes.raw?.stopForumSpam as { confidence?: number } | undefined)?.confidence) || 0);
  if (sfsConf >= 50) flaggedVendors.push(`StopForumSpam (${Math.round(sfsConf)}%)`);
  const dshieldAttacks = Number(((abuseIpDbRes.raw?.sansDshield as { attacks?: number } | undefined)?.attacks) || 0);
  if (dshieldAttacks > 0) flaggedVendors.push(`SANS ISC DShield (${dshieldAttacks})`);
  if (greynoiseRes.status === 'malicious') flaggedVendors.push('GreyNoise Malicious');
  if (torRes.status === 'malicious') flaggedVendors.push('Tor Project Exit');
  if (cidrRes.status === 'malicious') flaggedVendors.push('Spamhaus/FireHOL CIDR');
  if (attackerRes.status === 'malicious' && Array.isArray(attackerRes.raw?.sources)) {
    for (const s of (attackerRes.raw.sources as string[]).slice(0, 4)) flaggedVendors.push(s);
  }
  if (dnsblRes.status === 'malicious' && Array.isArray(dnsblRes.raw?.hits)) {
    for (const h of (dnsblRes.raw.hits as { name: string }[]).slice(0, 4)) flaggedVendors.push(h.name);
  }
  if (botnetC2Res.status === 'malicious') flaggedVendors.push('abuse.ch Botnet C2');
  if (sslblTlsOutcome.result.status === 'malicious') flaggedVendors.push('abuse.ch SSLBL Cert SHA1');
  if (rpkiEmailOutcome.rpkiStatus === 'invalid') flaggedVendors.push('RIPE RPKI Invalid');
  if (phishingRes.status === 'malicious') flaggedVendors.push('OpenPhish');
  if (urlscanRes.status === 'malicious') flaggedVendors.push('URLScan.io');
  if (otxRes.status === 'malicious') flaggedVendors.push('AlienVault OTX');
  if (shodanRes.status === 'malicious') flaggedVendors.push('Shodan Vuln/Tag');

  const vtRes = await analyzeVirusTotalConsensus({
    ioc,
    iocType,
    lang,
    forceRefresh,
    cymruAvPercent: typeof cymruMhrRes.raw?.avPercent === 'number' ? cymruMhrRes.raw.avPercent : 0,
    flaggedVendors,
    totalVendorsEvaluated: 32,
    isBenignRiot,
  });

  // ==========================================================================
  // STAGE 5: MITRE ATT&CK Correlation & Calibrated Risk Scoring
  // ==========================================================================
  const preliminaryAnalyzers: AnalyzerResult[] = [
    vtRes,
    abuseIpDbRes,
    shodanRes,
    otxRes,
    cybercrimeCidrsFirst(cidrRes),
    attackerRes,
    botnetC2Res,
    sslblTlsOutcome.result,
    torRes,
    dnsblRes,
    greynoiseRes,
    ipinfoRes,
    urlscanRes,
    phishingRes,
    cymruMhrRes,
    circlNvdRes,
    firstEpssAnalyzer,
    cisaKevAnalyzer,
    exploitPocRes,
    rdapRes,
    dnsBundle.result,
    rpkiEmailOutcome.result,
  ];

  const allTagsSet = new Set<string>();
  const malwareFamiliesSet = new Set<string>();
  const threatActorsSet = new Set<string>();
  const explicitAttackIds: string[] = [];

  for (const a of preliminaryAnalyzers) {
    for (const t of a.tags) if (t?.trim()) allTagsSet.add(t.trim().toLowerCase());
    if (a.raw && a.status !== 'benign') {
      if (Array.isArray(a.raw.malwareFamilies)) {
        for (const m of a.raw.malwareFamilies as string[]) if (m) malwareFamiliesSet.add(m);
      }
      if (Array.isArray(a.raw.adversaries)) {
        for (const adv of a.raw.adversaries as string[]) if (adv) threatActorsSet.add(adv);
      }
      if (Array.isArray(a.raw.attackIds)) {
        for (const id of a.raw.attackIds as string[]) if (id) explicitAttackIds.push(id);
      }
    }
  }

  const tagsArray = Array.from(allTagsSet);
  const tagBlob = tagsArray.join(' ');

  const mitreMappings = correlateMitreAttack({
    ioc,
    iocType,
    lang,
    tags: tagsArray,
    malwareFamilies: Array.from(malwareFamiliesSet),
    infra: infrastructure,
    vulnerabilities: correlatedVulns,
    isScanner:
      Boolean(gnRaw.noise && gnRaw.classification !== 'benign') ||
      attackerRes.status === 'malicious' ||
      shodanTags.includes('scanner') ||
      tagBlob.includes('scanner'),
    isBruteforce:
      attackerRes.status === 'malicious' ||
      tagBlob.includes('bruteforce'),
    isPhishing:
      phishingRes.status === 'malicious' ||
      tagBlob.includes('phishing'),
    isC2:
      botnetC2Res.status === 'malicious' ||
      sslblTlsOutcome.result.status === 'malicious' ||
      dnsblRes.status === 'malicious' ||
      cidrRes.status === 'malicious' ||
      tagBlob.includes('c2') ||
      tagBlob.includes('botnet'),
    isRansomware:
      ransomKevCount > 0 ||
      tagBlob.includes('ransomware'),
    isMalwareDistribution:
      cymruMhrRes.status === 'malicious' ||
      urlscanRes.status === 'malicious' ||
      malwareFamiliesSet.size > 0,
    explicitAttackIds,
  });

  const mitreAnalyzer: AnalyzerResult = {
    providerId: 'mitre_attack',
    providerName: 'MITRE ATT&CK Enterprise Engine',
    category: 'Vulnerability & ATT&CK',
    status: mitreMappings.length > 0 ? 'info' : 'clean',
    verdictSummary:
      mitreMappings.length > 0
        ? tr(
            lang,
            `Mapped to ${mitreMappings.length} Enterprise ATT&CK technique(s) (${mitreMappings
              .slice(0, 3)
              .map((m) => m.techniqueId)
              .join(', ')}).`,
            `Terpetakan ke ${mitreMappings.length} teknik Enterprise ATT&CK (${mitreMappings
              .slice(0, 3)
              .map((m) => m.techniqueId)
              .join(', ')}).`
          )
        : tr(lang, '0 active adversarial techniques mapped.', '0 teknik serangan aktif terpetakan.'),
    scoreContribution: 0,
    latencyMs: 2,
    cached: false,
    metrics: [
      { label: 'Mapped TTPs', value: mitreMappings.length, highlight: mitreMappings.length ? 'warning' : 'neutral' },
      {
        label: 'High Priority',
        value: mitreMappings.filter((m) => m.confidence === 'High').length,
        highlight: mitreMappings.some((m) => m.confidence === 'High') ? 'danger' : 'neutral',
      },
    ],
    tags: mitreMappings.slice(0, 5).map((m) => m.techniqueId.toLowerCase()),
    links: [{ label: 'MITRE ATT&CK', url: 'https://attack.mitre.org/' }],
    highlights: mitreMappings.slice(0, 3).map((m) => `[${m.techniqueId}] ${m.name} (${m.tactic})`),
    raw: { mappings: mitreMappings },
  };

  const allAnalyzers: AnalyzerResult[] = [...preliminaryAnalyzers, mitreAnalyzer].map(
    (a) => ({
      ...a,
      moduleScore: computeNormalizedModuleScore(a, maxEpss, kevMatches.length, mitreMappings.length),
    })
  );

  const riskFactors: RiskFactor[] = [];
  let rawScore = 0;

  for (const a of allAnalyzers) {
    if (a.scoreContribution !== 0) {
      rawScore += a.scoreContribution;
      riskFactors.push({
        id: `rf-${a.providerId}`,
        source: a.providerName,
        label:
          a.scoreContribution > 0
            ? tr(lang, `Threat Signal (${a.providerName})`, `Sinyal Ancaman (${a.providerName})`)
            : tr(lang, `Benign Dampening (${a.providerName})`, `Reduksi Benign (${a.providerName})`),
        points: a.scoreContribution,
        severity:
          a.scoreContribution >= 45
            ? 'critical'
            : a.scoreContribution >= 25
            ? 'high'
            : a.scoreContribution >= 10
            ? 'medium'
            : a.scoreContribution > 0
            ? 'low'
            : 'benign',
        detail: a.verdictSummary,
      });
    }
  }

  if (targetIp && KNOWN_PUBLIC_BENIGN_IPS[targetIp] && iocType === 'ipv4') {
    const label = KNOWN_PUBLIC_BENIGN_IPS[targetIp];
    rawScore -= 65;
    riskFactors.push({
      id: 'rf-known-public-dns',
      source: 'Infrastructure Allowlist',
      label: tr(lang, `Authoritative Public Service (${label})`, `Layanan Publik Resmi (${label})`),
      points: -65,
      severity: 'benign',
      detail: tr(
        lang,
        `${targetIp} is a verified ${label} resolver.`,
        `${targetIp} adalah resolver publik ${label} terverifikasi.`
      ),
    });
  }

  const maliciousFeedCount = allAnalyzers.filter((a) => a.status === 'malicious').length;
  if (maliciousFeedCount >= 2 && !isBenignRiot) {
    const bonus = Math.min(24, (maliciousFeedCount - 1) * 9);
    rawScore += bonus;
    riskFactors.push({
      id: 'rf-corroboration',
      source: 'Multi-Source Consensus',
      label: tr(
        lang,
        `Corroborated across ${maliciousFeedCount} Independent Engines`,
        `Terkonfirmasi Silang pada ${maliciousFeedCount} Mesin Independen`
      ),
      points: bonus,
      severity: 'critical',
      detail: tr(
        lang,
        `${maliciousFeedCount} independent intelligence engines confirmed malicious activity.`,
        `${maliciousFeedCount} mesin intelijen independen mengonfirmasi aktivitas berbahaya.`
      ),
    });
  }

  // Calibrated floor: never mark CLEAN if malware families, Tor exit, or malicious feed hit exist!
  if (!isBenignRiot) {
    if (malwareFamiliesSet.size > 0 && rawScore < 58) {
      const delta = 58 - rawScore;
      rawScore = 58;
      riskFactors.push({
        id: 'rf-malware-attribution-floor',
        source: 'Malware Attribution Guard',
        label: tr(lang, 'Confirmed Malware Family Association', 'Afiliasi Keluarga Malware Terkonfirmasi'),
        points: delta,
        severity: 'high',
        detail: `Attributed families: ${Array.from(malwareFamiliesSet).slice(0, 4).join(', ')}`,
      });
    } else if ((infrastructure.isTor || maliciousFeedCount >= 1) && rawScore < 35) {
      rawScore = 35;
    }
  }

  const finalScore = Math.max(0, Math.min(100, Math.round(rawScore)));

  let verdict: VerdictLevel = 'CLEAN';
  if (isBenignRiot && finalScore <= 15 && maliciousFeedCount === 0) {
    verdict = 'BENIGN';
  } else if (circlNvdRes.status === 'benign' && finalScore <= 10 && ['md5', 'sha1', 'sha256'].includes(iocType)) {
    verdict = 'BENIGN';
  } else if (finalScore >= 80) {
    verdict = 'CRITICAL';
  } else if (finalScore >= 55) {
    verdict = 'MALICIOUS';
  } else if (finalScore >= 25) {
    verdict = 'SUSPICIOUS';
  } else {
    verdict = 'CLEAN';
  }

  riskFactors.sort((a, b) => Math.abs(b.points) - Math.abs(a.points));

  const executedAnalyzers = allAnalyzers.filter((a) =>
    ['malicious', 'suspicious', 'clean', 'benign', 'info', 'not_found'].includes(a.status)
  );

  const reportId = crypto.randomUUID();

  const graph = buildThreatGraph({
    ioc,
    iocType,
    verdict,
    infrastructure,
    malwareFamilies: Array.from(malwareFamiliesSet),
    threatActors: Array.from(threatActorsSet),
    vulnerabilities: correlatedVulns,
    mitreMappings,
  });

  const totalPocRepos = correlatedVulns.reduce((acc, v) => acc + (v.pocCount || 0), 0);
  const nucleiCount = correlatedVulns.filter((v) => Boolean(v.nucleiTemplate)).length;

  const executiveSummary = buildExecutiveSummary({
    ioc,
    iocType,
    lang,
    verdict,
    riskScore: finalScore,
    infrastructure,
    malwareFamilies: Array.from(malwareFamiliesSet),
    threatActors: Array.from(threatActorsSet),
    kevCount: kevMatches.length,
    vulnCount: correlatedVulns.length,
    pocCount: totalPocRepos,
    nucleiCount,
    maliciousFeedCount,
    activeCount: executedAnalyzers.length,
  });

  const responsePlaybook = buildDetectionAndResponsePlaybook({
    id: reportId,
    ioc,
    iocType,
    lang,
    verdict,
    infra: infrastructure,
    vulns: correlatedVulns,
    mitre: mitreMappings,
    malwareFamilies: Array.from(malwareFamiliesSet),
  });

  return {
    id: reportId,
    ioc,
    defangedIoc: defanged,
    rawInput,
    iocType,
    playbook,
    lang,
    createdAt: new Date().toISOString(),
    durationMs: Date.now() - startTime,
    riskScore: finalScore,
    verdict,
    tlp: 'TLP:AMBER',
    executiveSummary,
    tags: tagsArray.slice(0, 24),
    malwareFamilies: Array.from(malwareFamiliesSet),
    threatActors: Array.from(threatActorsSet),
    riskFactors,
    infrastructure,
    analyzers: allAnalyzers,
    vulnerabilities: correlatedVulns,
    mitreAttack: mitreMappings,
    graph,
    responsePlaybook,
  };
}

function cybercrimeCidrsFirst(r: AnalyzerResult) {
  return r;
}

function computeNormalizedModuleScore(
  a: AnalyzerResult,
  maxEpss: number,
  kevCount: number,
  mitreCount: number
): number {
  if (typeof a.moduleScore === 'number') {
    return Math.max(0, Math.min(100, Math.round(a.moduleScore)));
  }
  if (a.status === 'not_applicable' || a.status === 'clean' || a.status === 'benign' || a.status === 'not_found') {
    return 0;
  }
  if (a.providerId === 'first_epss') return Math.round(maxEpss * 100);
  if (a.providerId === 'cisa_kev') return kevCount > 0 ? 100 : 0;
  if (a.providerId === 'cymru_mhr' && typeof a.raw?.avPercent === 'number') {
    return Math.min(100, Math.round(a.raw.avPercent));
  }
  if (a.providerId === 'circl_nvd' && typeof a.raw?.cvssScore === 'number') {
    return Math.min(100, Math.round(a.raw.cvssScore * 10));
  }
  if (a.providerId === 'mitre_attack') {
    return mitreCount > 0 ? Math.min(95, 25 + mitreCount * 15) : 0;
  }
  if (a.providerId === 'tor_anonymizer') {
    if (a.status === 'malicious') return 85;
    if (a.status === 'suspicious') return 45;
    return 10;
  }
  if (a.providerId === 'greynoise') {
    if (a.status === 'malicious') return 88;
    if (a.status === 'suspicious') return 48;
    return 0;
  }
  if (a.providerId === 'cybercrime_cidrs' || a.providerId === 'botnet_c2' || a.providerId === 'phishing_intel') {
    return a.status === 'malicious' ? 98 : 0;
  }
  if (a.providerId === 'attacker_feeds' || a.providerId === 'dnsbl_matrix') {
    if (a.status === 'malicious') return Math.min(100, Math.max(70, Math.round(a.scoreContribution * 1.65)));
    if (a.status === 'suspicious') return Math.min(65, Math.max(35, Math.round(a.scoreContribution * 1.6)));
    return 0;
  }
  if (a.scoreContribution > 0) {
    return Math.min(100, Math.max(20, Math.round(a.scoreContribution * 1.7)));
  }
  return 0;
}

function buildThreatGraph(params: {
  ioc: string;
  iocType: InvestigationReport['iocType'];
  verdict: VerdictLevel;
  infrastructure: InfrastructureSummary;
  malwareFamilies: string[];
  threatActors: string[];
  vulnerabilities: CorrelatedVulnerability[];
  mitreMappings: InvestigationReport['mitreAttack'];
}): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const nodes: GraphNode[] = [];
  const edges: GraphEdge[] = [];
  const nodeIds = new Set<string>();

  const addNode = (node: GraphNode) => {
    if (!nodeIds.has(node.id)) {
      nodeIds.add(node.id);
      nodes.push(node);
    }
  };
  const addEdge = (source: string, target: string, label: string) => {
    edges.push({ id: `e-${source}-${target}`, source, target, label });
  };

  const rootRisk: GraphNode['risk'] =
    params.verdict === 'CRITICAL'
      ? 'critical'
      : params.verdict === 'MALICIOUS'
      ? 'high'
      : params.verdict === 'SUSPICIOUS'
      ? 'medium'
      : params.verdict === 'BENIGN'
      ? 'benign'
      : 'low';

  const rootId = 'root-ioc';
  addNode({
    id: rootId,
    label: params.ioc.length > 34 ? `${params.ioc.slice(0, 31)}...` : params.ioc,
    sublabel: params.iocType.toUpperCase(),
    type: 'ioc',
    risk: rootRisk,
  });

  if (params.iocType === 'domain' || params.iocType === 'url') {
    for (const ip of params.infrastructure.ipAddresses.slice(0, 4)) {
      const id = `ip-${ip}`;
      addNode({
        id,
        label: ip,
        sublabel: 'Resolved IP',
        type: 'ip',
        risk: 'info',
        pivotable: true,
        pivotValue: ip,
      });
      addEdge(rootId, id, 'RESOLVES_TO');
    }
  }

  for (const host of [
    ...params.infrastructure.hostnames.slice(0, 3),
    ...params.infrastructure.subdomains.slice(0, 3),
  ]) {
    if (host === params.ioc) continue;
    const id = `dom-${host}`;
    addNode({
      id,
      label: host.length > 28 ? `${host.slice(0, 25)}...` : host,
      sublabel: 'Hostname / CT',
      type: 'domain',
      risk: 'info',
      pivotable: true,
      pivotValue: host,
    });
    addEdge(rootId, id, 'ASSOCIATED_HOST');
  }

  if (params.infrastructure.asn || params.infrastructure.org) {
    const id = `asn-${params.infrastructure.asn || 'org'}`;
    addNode({
      id,
      label: params.infrastructure.asn || 'ASN',
      sublabel:
        params.infrastructure.rpkiStatus === 'invalid'
          ? 'RPKI INVALID (BGP HIJACK)'
          : (params.infrastructure.org || params.infrastructure.country || '').slice(0, 24),
      type: 'asn',
      risk:
        params.infrastructure.rpkiStatus === 'invalid'
          ? 'critical'
          : params.infrastructure.isBenignRiot
          ? 'benign'
          : 'info',
    });
    const ipParent =
      params.infrastructure.primaryIp && nodeIds.has(`ip-${params.infrastructure.primaryIp}`)
        ? `ip-${params.infrastructure.primaryIp}`
        : rootId;
    addEdge(ipParent, id, 'BGP_ASN');
  }

  if (params.infrastructure.tlsSslblMatch && params.infrastructure.tlsSha1) {
    const id = `sslbl-${params.infrastructure.tlsSha1.slice(0, 12)}`;
    addNode({
      id,
      label: `SHA1:${params.infrastructure.tlsSha1.slice(0, 10)}…`,
      sublabel: `SSLBL: ${params.infrastructure.tlsSslblMatch.reason.slice(0, 20)}`,
      type: 'malware',
      risk: 'critical',
    });
    addEdge(rootId, id, 'SSLBL_C2_CERT');
  }

  for (const port of params.infrastructure.openPorts.slice(0, 5)) {
    const id = `port-${port}`;
    const risky = [21, 23, 445, 1433, 3306, 3389, 4444, 6379, 27017].includes(port);
    addNode({
      id,
      label: `TCP/${port}`,
      sublabel: risky ? 'High-Risk Port' : 'Open Port',
      type: 'port',
      risk: risky ? 'medium' : 'info',
    });
    const ipParent =
      params.infrastructure.primaryIp && nodeIds.has(`ip-${params.infrastructure.primaryIp}`)
        ? `ip-${params.infrastructure.primaryIp}`
        : rootId;
    addEdge(ipParent, id, 'EXPOSES');
  }

  for (const vuln of params.vulnerabilities.slice(0, 4)) {
    if (vuln.cveId === params.ioc) continue;
    const id = `cve-${vuln.cveId}`;
    addNode({
      id,
      label: vuln.cveId,
      sublabel: vuln.inCisaKev ? 'CISA KEV EXPLOITED' : `CVSS ${vuln.cvssScore ?? '?'}`,
      type: 'cve',
      risk: vuln.inCisaKev ? 'critical' : 'high',
      pivotable: true,
      pivotValue: vuln.cveId,
    });
    addEdge(rootId, id, vuln.inCisaKev ? 'ACTIVE_KEV' : 'VULNERABLE_TO');
  }

  for (const fam of params.malwareFamilies.slice(0, 4)) {
    const id = `mal-${fam}`;
    addNode({ id, label: fam, sublabel: 'Malware Family', type: 'malware', risk: 'critical' });
    addEdge(rootId, id, 'MALWARE');
  }

  for (const actor of params.threatActors.slice(0, 3)) {
    const id = `actor-${actor}`;
    addNode({ id, label: actor, sublabel: 'Threat Actor', type: 'pulse', risk: 'critical' });
    addEdge(rootId, id, 'APT_ACTOR');
  }

  for (const m of params.mitreMappings.slice(0, 4)) {
    const id = `mitre-${m.techniqueId}`;
    addNode({
      id,
      label: m.techniqueId,
      sublabel: m.name.slice(0, 22),
      type: 'mitre',
      risk: m.confidence === 'High' ? 'high' : 'medium',
    });
    addEdge(rootId, id, 'USES_TTP');
  }

  return { nodes, edges };
}

function buildExecutiveSummary(params: {
  ioc: string;
  iocType: string;
  lang: Language;
  verdict: VerdictLevel;
  riskScore: number;
  infrastructure: InfrastructureSummary;
  malwareFamilies: string[];
  threatActors: string[];
  kevCount: number;
  vulnCount: number;
  pocCount: number;
  nucleiCount: number;
  maliciousFeedCount: number;
  activeCount: number;
}): string {
  const {
    ioc,
    iocType,
    lang,
    verdict,
    riskScore,
    infrastructure,
    malwareFamilies,
    threatActors,
    kevCount,
    vulnCount,
    pocCount,
    nucleiCount,
    maliciousFeedCount,
    activeCount,
  } = params;

  if (lang === 'id') {
    const infraDesc = infrastructure.org
      ? `pada jaringan ${infrastructure.org}${infrastructure.country ? ` (${infrastructure.country})` : ''}`
      : '';
    if (verdict === 'BENIGN') {
      return `Indikator ${iocType.toUpperCase()} "${ioc}" ${infraDesc} terverifikasi sebagai layanan sah/jinak (RIOT / NSRL Verified — Skor ${riskScore}/100 dari ${activeCount} modul intelijen). Pemblokiran tidak direkomendasikan agar tidak menimbulkan false positive.`;
    }
    if (verdict === 'CRITICAL' || verdict === 'MALICIOUS') {
      const parts = [
        `ANCAMAN TERKONFIRMASI (${verdict} — Skor Risiko ${riskScore}/100): Indikator ${iocType.toUpperCase()} "${ioc}" ${infraDesc} ditandai berbahaya oleh ${Math.max(1, maliciousFeedCount)} sumber independen dari ${activeCount} modul analyzer.`,
      ];
      if (malwareFamilies.length) parts.push(`Afiliasi malware: ${malwareFamilies.slice(0, 4).join(', ')}.`);
      if (infrastructure.tlsSslblMatch) parts.push(`Sertifikat TLS live cocok dengan abuse.ch SSLBL (${infrastructure.tlsSslblMatch.reason}).`);
      if (infrastructure.rpkiStatus === 'invalid') parts.push('Validasi RPKI BGP INVALID (risiko BGP Hijack).');
      if (threatActors.length) parts.push(`Atribusi aktor ancaman: ${threatActors.join(', ')}.`);
      if (infrastructure.isTor) parts.push('Beroperasi sebagai node exit jaringan anonimisasi Tor aktif.');
      if (kevCount > 0) parts.push(`Terkait ${kevCount} kerentanan aktif dalam katalog CISA KEV.`);
      if (pocCount > 0 || nucleiCount > 0) parts.push(`Tersedia ${pocCount} PoC GitHub publik & ${nucleiCount} template scanner Nuclei.`);
      parts.push('Segera terapkan blokir perimeter dan jalankan kueri hunting Apache Lucene / Sigma.');
      return parts.join(' ');
    }
    if (verdict === 'SUSPICIOUS') {
      return `Indikator ${iocType.toUpperCase()} "${ioc}" ${infraDesc} memperlihatkan sinyal anomali mencurigakan (Skor ${riskScore}/100 lintas ${activeCount} modul)${vulnCount > 0 ? `, termasuk eksposur ${vulnCount} CVE publik` : ''}. Korelasikan dengan kueri hunting Lucene pada SIEM sebelum pemblokiran permanen.`;
    }
    return `Korelasi otomatis lintas ${activeCount} modul Threat Intelligence menunjukkan tingkat risiko rendah (${riskScore}/100) untuk ${iocType.toUpperCase()} "${ioc}" ${infraDesc}, tanpa laporan berbahaya aktif.`;
  }

  const infraDesc = infrastructure.org
    ? `allocated to ${infrastructure.org}${infrastructure.country ? ` (${infrastructure.country})` : ''}`
    : '';
  if (verdict === 'BENIGN') {
    return `${iocType.toUpperCase()} "${ioc}" ${infraDesc} is verified as authoritative benign infrastructure (RIOT / NSRL Verified — Score ${riskScore}/100 across ${activeCount} intelligence modules). Perimeter blocking is NOT recommended.`;
  }
  if (verdict === 'CRITICAL' || verdict === 'MALICIOUS') {
    const parts = [
      `CONFIRMED THREAT (${verdict} — Risk Score ${riskScore}/100): ${iocType.toUpperCase()} "${ioc}" ${infraDesc} was flagged malicious across ${Math.max(1, maliciousFeedCount)} independent intelligence source(s) out of ${activeCount} executed modules.`,
    ];
    if (malwareFamilies.length) parts.push(`Malware attribution: ${malwareFamilies.slice(0, 4).join(', ')}.`);
    if (infrastructure.tlsSslblMatch) parts.push(`Live TLS certificate SHA1 matched abuse.ch SSLBL (${infrastructure.tlsSslblMatch.reason}).`);
    if (infrastructure.rpkiStatus === 'invalid') parts.push('RPKI BGP Route Origin Validation is INVALID (potential BGP hijack).');
    if (threatActors.length) parts.push(`Threat actor attribution: ${threatActors.join(', ')}.`);
    if (infrastructure.isTor) parts.push('Operates as an active Tor anonymization exit node.');
    if (kevCount > 0) parts.push(`Correlated with ${kevCount} actively exploited CISA KEV vulnerability(ies).`);
    if (pocCount > 0 || nucleiCount > 0) parts.push(`Weaponized with ${pocCount} public GitHub PoC repo(s) and ${nucleiCount} Nuclei template(s).`);
    parts.push('Enforce immediate perimeter containment and execute the generated Apache Lucene & Sigma hunts.');
    return parts.join(' ');
  }
  if (verdict === 'SUSPICIOUS') {
    return `${iocType.toUpperCase()} "${ioc}" ${infraDesc} exhibits elevated risk telemetry (Score ${riskScore}/100 across ${activeCount} modules)${vulnCount > 0 ? `, including ${vulnCount} exposed public CVE(s)` : ''}. Validate internal exposure using the Apache Lucene queries prior to containment.`;
  }
  return `Automated correlation across ${activeCount} threat intelligence modules indicates low risk (${riskScore}/100) for ${iocType.toUpperCase()} "${ioc}" ${infraDesc}, with zero active malicious detections.`;
}

export async function runBulkTriage(
  rawText: string,
  playbook: PlaybookMode = 'fast',
  lang: Language = 'en'
): Promise<{ items: BulkTriageItem[]; reports: InvestigationReport[] }> {
  const extracted = extractIocsFromText(rawText, 20);
  if (extracted.length === 0) {
    throw new Error(
      tr(
        lang,
        'No valid public IOCs found in the provided input.',
        'Tidak ditemukan IOC publik valid pada teks yang dimasukkan.'
      )
    );
  }

  const results: BulkTriageItem[] = [];
  const reports: InvestigationReport[] = [];
  const concurrency = 4;
  let cursor = 0;

  async function worker() {
    while (cursor < extracted.length) {
      const idx = cursor++;
      const item = extracted[idx];
      try {
        const rep = await runInvestigation(item.ioc, {
          playbook,
          forceRefresh: false,
          lang,
        });
        reports.push(rep);
        results.push({
          ioc: rep.ioc,
          iocType: rep.iocType,
          verdict: rep.verdict,
          riskScore: rep.riskScore,
          summary: rep.executiveSummary,
          topTags: rep.tags.slice(0, 4),
          country: rep.infrastructure.country,
          asn: rep.infrastructure.asn,
          kevCount: rep.vulnerabilities.filter((v) => v.inCisaKev).length,
          malwareFamilies: rep.malwareFamilies.slice(0, 3),
          reportId: rep.id,
        });
      } catch {
        // skip invalid
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, extracted.length) }, () => worker()));
  results.sort((a, b) => b.riskScore - a.riskScore);
  return { items: results, reports };
}
