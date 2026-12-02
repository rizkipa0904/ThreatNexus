/**
 * Enterprise Infrastructure Forensics & Security Posture Engines (100% Free & Keyless)
 *  1. RIPE Stat RPKI Route Origin Validation (ROV) + Authoritative ASN Abuse Contact
 *  2. Live Domain Email & DNS Security Posture (SPF, DMARC, DNSSEC AD via Google DoH, CAA, MTA-STS, BIMI)
 *  3. SSRF-Safe Live X.509 Certificate Forensics + abuse.ch SSLBL SHA1 C2 Fingerprint Matching
 */

import dns from 'dns/promises';
import tls from 'tls';
import {
  AnalyzerResult,
  EmailSecurityPosture,
  IOCType,
  Language,
  PlaybookMode,
} from '../shared/types';
import { executeWithResilience, shieldedFetchJson } from './rateLimitShield';
import { lookupSslblCertSha1 } from './feeds';
import { isSafePublicIp } from './security';

const USER_AGENT = 'Mozilla/5.0 (compatible; ThreatNexus-Enterprise/3.3)';
const tr = (lang: Language, en: string, id: string) => (lang === 'id' ? id : en);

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
// 1. RIPE Stat RPKI Route Origin Validation + Abuse Contact + Email/DNS Posture
// ============================================================================
interface RpkiLookupOutput {
  status?: 'valid' | 'invalid' | 'unknown';
  roas: string[];
  asnUsed?: string;
  prefixUsed?: string;
  abuseContact?: string;
  authoritativeRir?: string;
}

async function fetchRpkiAndAbuseContact(params: {
  targetIp: string;
  asn?: string;
  bgpPrefix?: string;
  forceRefresh?: boolean;
}): Promise<{ data: RpkiLookupOutput; cached: boolean }> {
  const { targetIp, forceRefresh = false } = params;
  const cacheKey = `rpki_abuse:${targetIp}:${params.asn || ''}:${params.bgpPrefix || ''}`;

  return executeWithResilience<RpkiLookupOutput>(cacheKey, {
    forceRefresh,
    ttlMs: 3 * 60 * 60 * 1000,
    providers: [
      {
        name: 'RIPE Stat RPKI & Abuse API',
        run: async () => {
          let asnNum = (params.asn || '').replace(/^AS/i, '').trim();
          let prefix = (params.bgpPrefix || '').trim();

          // If ASN or BGP prefix wasn't already supplied by Cymru/IPinfo, resolve from RIPE Stat network-info
          if (!asnNum || !prefix) {
            try {
              const netInfo = await shieldedFetchJson<{
                data?: { asns?: string[]; prefix?: string };
              }>(
                `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(targetIp)}`,
                { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 5500 }
              );
              if (!asnNum && netInfo.data?.asns?.[0]) asnNum = String(netInfo.data.asns[0]);
              if (!prefix && netInfo.data?.prefix) prefix = String(netInfo.data.prefix);
            } catch {
              // continue with whatever we have
            }
          }

          const [rpkiJson, abuseJson] = await Promise.all([
            asnNum && prefix
              ? shieldedFetchJson<{
                  data?: {
                    status?: string;
                    validating_roas?: { origin?: string; prefix?: string; max_length?: number; validity?: string }[];
                  };
                }>(
                  `https://stat.ripe.net/data/rpki-validation/data.json?resource=${encodeURIComponent(asnNum)}&prefix=${encodeURIComponent(prefix)}`,
                  { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 6000 }
                ).catch(() => null)
              : Promise.resolve(null),

            shieldedFetchJson<{
              data?: {
                abuse_contacts?: string[];
                authoritative_rir?: string;
              };
            }>(
              `https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=${encodeURIComponent(asnNum || targetIp)}`,
              { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 5500 }
            ).catch(() => null),
          ]);

          const rawStatus = (rpkiJson?.data?.status || '').toLowerCase();
          let status: 'valid' | 'invalid' | 'unknown' | undefined;
          if (rawStatus === 'valid') status = 'valid';
          else if (rawStatus.startsWith('invalid')) status = 'invalid';
          else if (rawStatus === 'unknown') status = 'unknown';

          const roas = (rpkiJson?.data?.validating_roas || [])
            .slice(0, 4)
            .map((r) => `AS${r.origin} -> ${r.prefix} (/${r.max_length}, ${r.validity})`);

          return {
            status,
            roas,
            asnUsed: asnNum ? `AS${asnNum}` : undefined,
            prefixUsed: prefix || undefined,
            abuseContact: abuseJson?.data?.abuse_contacts?.[0],
            authoritativeRir: abuseJson?.data?.authoritative_rir?.toUpperCase(),
          };
        },
      },
    ],
    fallbackValue: { roas: [] },
  });
}

async function evaluateDomainEmailDnsPosture(
  domain: string,
  lang: Language,
  forceRefresh = false
): Promise<{ data: EmailSecurityPosture; cached: boolean }> {
  const regDom = getRegistrableDomain(domain);

  return executeWithResilience<EmailSecurityPosture>(`email_posture:${regDom}`, {
    forceRefresh,
    ttlMs: 2 * 60 * 60 * 1000,
    providers: [
      {
        name: 'DNS TXT/CAA + Google DoH DNSSEC',
        run: async () => {
          const [rootTxt, dmarcTxt, mtaStsTxt, bimiTxt, caaRes, dohDnssec] = await Promise.all([
            dns.resolveTxt(regDom).catch(() => [] as string[][]),
            dns.resolveTxt(`_dmarc.${regDom}`).catch(() => [] as string[][]),
            dns.resolveTxt(`_mta-sts.${regDom}`).catch(() => [] as string[][]),
            dns.resolveTxt(`default._bimi.${regDom}`).catch(() => [] as string[][]),
            dns.resolveCaa(regDom).catch(() => []),
            shieldedFetchJson<{
              Status?: number;
              AD?: boolean;
              Answer?: { type?: number; data?: string }[];
            }>(`https://dns.google/resolve?name=${encodeURIComponent(regDom)}&type=DS&do=1`, {
              headers: { 'User-Agent': USER_AGENT },
              timeoutMs: 3600,
            }).catch(() => null),
          ]);

          const flatRoot = rootTxt.map((chunks) => chunks.join(''));
          const spfRecord = flatRoot.find((r) => /^v=spf1(\s|$)/i.test(r.trim()));
          const spfPresent = Boolean(spfRecord);

          let spfPolicy: EmailSecurityPosture['spfPolicy'] = 'missing';
          let spfLookupCount = 0;
          if (spfRecord) {
            const lower = spfRecord.toLowerCase();
            if (/\+all(\s|$)/.test(lower) || /\sall(\s|$)/.test(lower)) spfPolicy = 'pass-all (+all)';
            else if (/-all(\s|$)/.test(lower)) spfPolicy = 'hardfail (-all)';
            else if (/~all(\s|$)/.test(lower)) spfPolicy = 'softfail (~all)';
            else if (/\?all(\s|$)/.test(lower)) spfPolicy = 'neutral (?all)';
            else spfPolicy = 'other';

            const lookupTokens = lower.match(/\b(include:|a[:/\s]|mx[:/\s]|ptr[:/\s]|exists:|redirect=)|\b(a|mx)\b/g);
            spfLookupCount = lookupTokens ? lookupTokens.length : 0;
          }

          const flatDmarc = dmarcTxt.map((chunks) => chunks.join(''));
          const dmarcRecord = flatDmarc.find((r) => /^v=DMARC1/i.test(r.trim()));
          const dmarcPresent = Boolean(dmarcRecord);
          let dmarcPolicy: EmailSecurityPosture['dmarcPolicy'] = 'missing';
          let dmarcSubPolicy: string | undefined;
          let dmarcHasReporting = false;
          if (dmarcRecord) {
            const pMatch = dmarcRecord.match(/(?:^|;|\s)p\s*=\s*(reject|quarantine|none)/i);
            if (pMatch) dmarcPolicy = pMatch[1].toLowerCase() as 'reject' | 'quarantine' | 'none';
            const spMatch = dmarcRecord.match(/(?:^|;|\s)sp\s*=\s*(reject|quarantine|none)/i);
            if (spMatch) dmarcSubPolicy = spMatch[1].toLowerCase();
            dmarcHasReporting = /(?:^|;|\s)(rua|ruf)\s*=/i.test(dmarcRecord);
          }

          const hasMtaSts = mtaStsTxt.some((c) => /^v=STSv1/i.test(c.join('').trim()));
          const hasBimi = bimiTxt.some((c) => /^v=BIMI1/i.test(c.join('').trim()));
          const caaRecords = caaRes
            .map((c) => c.issue || c.issuewild || c.iodef || '')
            .filter(Boolean)
            .slice(0, 6);

          const hasDsRecord = Boolean(dohDnssec?.Answer?.some((a) => a.type === 43));
          const dnssecValid = Boolean(dohDnssec?.AD && hasDsRecord);

          // Authentic defensive scoring (0-100)
          let score = 0;
          const findings: string[] = [];

          // DMARC (40 pts max)
          if (dmarcPolicy === 'reject') {
            score += 40;
          } else if (dmarcPolicy === 'quarantine') {
            score += 30;
            findings.push(
              tr(
                lang,
                'DMARC policy is set to quarantine (upgrade to p=reject for strict anti-spoofing).',
                'Kebijakan DMARC adalah quarantine (tingkatkan ke p=reject untuk anti-spoofing penuh).'
              )
            );
          } else if (dmarcPolicy === 'none') {
            score += 12;
            findings.push(
              tr(
                lang,
                'DMARC is in monitor-only mode (p=none) — domain remains spoofable.',
                'DMARC hanya mode monitoring (p=none) — domain masih rentan spoofing email.'
              )
            );
          } else {
            findings.push(
              tr(
                lang,
                'Missing DMARC record — high business email compromise (BEC) & spoofing risk.',
                'Tidak ditemukan record DMARC — risiko tinggi spoofing email & BEC.'
              )
            );
          }

          // SPF (25 pts max)
          if (spfPolicy === 'hardfail (-all)') {
            score += 25;
          } else if (spfPolicy === 'softfail (~all)') {
            score += 20;
          } else if (spfPolicy === 'pass-all (+all)') {
            score -= 10;
            findings.push(
              tr(
                lang,
                'CRITICAL SPF MISCONFIGURATION: "+all" authorizes ANY server on the internet to spoof this domain!',
                'MISKONFIGURASI SPF KRITIS: "+all" mengizinkan server mana pun di internet memalsukan email domain ini!'
              )
            );
          } else if (spfPresent) {
            score += 8;
          } else {
            findings.push(
              tr(lang, 'No SPF TXT record published.', 'Tidak ada record SPF TXT yang dipublikasikan.')
            );
          }

          if (spfLookupCount > 10) {
            score -= 8;
            findings.push(
              tr(
                lang,
                `SPF exceeds RFC 7208 10-DNS-lookup limit (${spfLookupCount} mechanisms — causes PermError).`,
                `SPF melebihi batas 10 DNS lookup RFC 7208 (${spfLookupCount} mekanisme — memicu PermError).`
              )
            );
          }

          // DNSSEC (15 pts)
          if (dnssecValid) {
            score += 15;
          } else {
            findings.push(
              tr(
                lang,
                'DNSSEC not cryptographically signed/validated (DS AD=false).',
                'DNSSEC tidak tervalidasi secara kriptografis (DS AD=false).'
              )
            );
          }

          // CAA (10 pts)
          if (caaRecords.length > 0) score += 10;
          else {
            findings.push(
              tr(lang, 'No CAA records restricting TLS certificate issuance.', 'Belum ada CAA record pembatas penerbitan sertifikat TLS.')
            );
          }

          // MTA-STS + BIMI + DMARC Reporting (10 pts bonus)
          if (hasMtaSts) score += 5;
          if (dmarcHasReporting) score += 3;
          if (hasBimi) score += 2;

          score = Math.max(0, Math.min(100, score));
          const grade: EmailSecurityPosture['grade'] =
            score >= 92 ? 'A+' : score >= 80 ? 'A' : score >= 68 ? 'B' : score >= 52 ? 'C' : score >= 35 ? 'D' : 'F';

          const spoofingRisk: EmailSecurityPosture['spoofingRisk'] =
            spfPolicy === 'pass-all (+all)' || (!dmarcPresent && !spfPresent)
              ? 'CRITICAL'
              : dmarcPolicy === 'missing' || dmarcPolicy === 'none'
              ? 'HIGH'
              : dmarcPolicy === 'quarantine'
              ? 'MEDIUM'
              : 'LOW';

          return {
            grade,
            score,
            spfPresent,
            spfRecord,
            spfPolicy,
            spfLookupCount,
            dmarcPresent,
            dmarcRecord,
            dmarcPolicy,
            dmarcSubPolicy,
            dmarcHasReporting,
            dnssecValid,
            caaRecords,
            hasMtaSts,
            hasBimi,
            spoofingRisk,
            findings,
          };
        },
      },
    ],
    fallbackValue: {
      grade: 'F',
      score: 0,
      spfPresent: false,
      spfPolicy: 'missing',
      spfLookupCount: 0,
      dmarcPresent: false,
      dmarcPolicy: 'missing',
      dmarcHasReporting: false,
      dnssecValid: false,
      caaRecords: [],
      hasMtaSts: false,
      hasBimi: false,
      spoofingRisk: 'HIGH',
      findings: [],
    },
  });
}

export async function analyzeRpkiAndEmailPostureSplit(params: {
  ioc: string;
  iocType: IOCType;
  targetIp: string | null;
  asn?: string;
  bgpPrefix?: string;
  extractedHost?: string;
  lang: Language;
  forceRefresh?: boolean;
  pivotedFrom?: string;
}): Promise<{
  rpkiRes: AnalyzerResult;
  emailPostureRes: AnalyzerResult;
  rpkiStatus?: 'valid' | 'invalid' | 'unknown';
  rpkiRoas?: string[];
  abuseContactEmail?: string;
  emailPosture?: EmailSecurityPosture;
}> {
  const t0 = Date.now();
  const { ioc, iocType, targetIp, asn, bgpPrefix, extractedHost, lang, forceRefresh = false, pivotedFrom } = params;

  const isDomainLike =
    (iocType === 'domain' || iocType === 'url') &&
    Boolean(extractedHost || ioc) &&
    !/^\d+\.\d+\.\d+\.\d+$/.test(extractedHost || ioc);
  const canCheckRpki = Boolean(targetIp && /^\d+\.\d+\.\d+\.\d+$/.test(targetIp));

  const [rpkiOutcome, emailOutcome] = await Promise.all([
    canCheckRpki && targetIp
      ? fetchRpkiAndAbuseContact({ targetIp, asn, bgpPrefix, forceRefresh })
      : Promise.resolve(null),
    isDomainLike
      ? evaluateDomainEmailDnsPosture(extractedHost || ioc, lang, forceRefresh)
      : Promise.resolve(null),
  ]);

  const dt = Date.now() - t0;
  const rpki = rpkiOutcome?.data;
  const email = emailOutcome?.data;

  // 1. Standalone RIPE Stat RPKI BGP ROV card
  let rpkiRes: AnalyzerResult;
  if (!canCheckRpki) {
    rpkiRes = {
      providerId: 'ripe_rpki',
      providerName: 'RIPE Stat RPKI BGP ROV',
      category: 'Exposure & Infrastructure',
      status: 'not_applicable',
      verdictSummary: tr(lang, 'Applicable to public IPv4 / resolved domain hosts.', 'Berlaku untuk IPv4 publik / domain yang teresolusi.'),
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
  } else {
    const rpkiStatus = rpki?.status;
    const isInvalid = rpkiStatus === 'invalid';
    rpkiRes = {
      providerId: 'ripe_rpki',
      providerName: 'RIPE Stat RPKI BGP ROV',
      category: 'Exposure & Infrastructure',
      status: isInvalid ? 'malicious' : 'info',
      verdictSummary:
        isInvalid
          ? tr(
              lang,
              `CRITICAL: RPKI Route Origin Validation INVALID for ${rpki?.asnUsed} (${rpki?.prefixUsed}) — potential BGP hijack!`,
              `KRITIS: Validasi RPKI INVALID untuk ${rpki?.asnUsed} (${rpki?.prefixUsed}) — potensi pembajakan rute BGP!`
            )
          : rpkiStatus
          ? `RPKI ROV: ${rpkiStatus.toUpperCase()}${rpki?.prefixUsed ? ` (${rpki.prefixUsed})` : ''}${rpki?.abuseContact ? ` · Abuse: ${rpki.abuseContact}` : ''}`
          : tr(lang, 'RIPE Stat RPKI query completed with no covering ROA data.', 'Kueri RIPE Stat RPKI selesai tanpa data ROA.'),
      moduleScore: isInvalid ? 88 : rpkiStatus === 'unknown' ? 15 : 0,
      scoreContribution: isInvalid ? 34 : 0,
      latencyMs: dt,
      cached: Boolean(rpkiOutcome?.cached),
      failoverSource: 'stat.ripe.net',
      pivotedFrom,
      metrics: [
        {
          label: 'RPKI Status',
          value: (rpkiStatus || 'UNAVAILABLE').toUpperCase(),
          highlight: rpkiStatus === 'valid' ? 'success' : isInvalid ? 'danger' : 'warning',
        },
        {
          label: 'ASN Abuse Contact',
          value: rpki?.abuseContact || '—',
          highlight: rpki?.abuseContact ? 'info' : 'neutral',
        },
      ],
      tags: isInvalid
        ? ['rpki-invalid', 'bgp-hijack-risk']
        : rpkiStatus === 'valid'
        ? ['rpki-valid']
        : rpkiStatus === 'unknown'
        ? ['rpki-not-signed']
        : [],
      links: [
        {
          label: 'RIPE Stat BGPlay',
          url: `https://stat.ripe.net/app/launchpad/${encodeURIComponent(rpki?.prefixUsed || targetIp || '')}`,
        },
      ],
      highlights: rpki?.roas?.length ? [`Covering ROA: ${rpki.roas[0]}`] : [],
      raw: (rpki || null) as Record<string, unknown> | null,
    };
  }

  // 2. Standalone Email & DNS Security Posture card
  let emailPostureRes: AnalyzerResult;
  if (!isDomainLike || !email) {
    emailPostureRes = {
      providerId: 'email_dns_posture',
      providerName: 'Email & DNS Security Posture',
      category: 'Exposure & Infrastructure',
      status: 'not_applicable',
      verdictSummary: tr(lang, 'Applicable to Domain & URL indicators.', 'Berlaku untuk indikator Domain & URL.'),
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
  } else {
    const isCriticalSpf = email.spfPolicy === 'pass-all (+all)';
    emailPostureRes = {
      providerId: 'email_dns_posture',
      providerName: 'Email & DNS Security Posture',
      category: 'Exposure & Infrastructure',
      status: isCriticalSpf || email.spoofingRisk === 'CRITICAL' ? 'suspicious' : 'info',
      verdictSummary: `Grade ${email.grade} (${email.score}/100) — DMARC: ${email.dmarcPolicy}, SPF: ${email.spfPolicy}, DNSSEC: ${email.dnssecValid ? 'Signed Valid' : 'Unsigned'}, CAA: ${email.caaRecords.length}.`,
      moduleScore: isCriticalSpf ? 70 : email.spoofingRisk === 'CRITICAL' ? 42 : email.spoofingRisk === 'HIGH' ? 24 : 0,
      scoreContribution: isCriticalSpf ? 14 : 0,
      latencyMs: dt,
      cached: Boolean(emailOutcome?.cached),
      failoverSource: 'Live DNS + Google DoH DNSSEC',
      metrics: [
        {
          label: 'Security Grade',
          value: `${email.grade} (${email.score}/100)`,
          highlight: email.grade === 'A+' || email.grade === 'A' ? 'success' : email.grade === 'B' || email.grade === 'C' ? 'warning' : 'danger',
        },
        {
          label: 'DMARC / SPF',
          value: `${email.dmarcPolicy || 'missing'} / ${email.spfPolicy || 'missing'}`,
          highlight: email.spoofingRisk === 'LOW' ? 'success' : email.spoofingRisk === 'CRITICAL' ? 'danger' : 'warning',
        },
        {
          label: 'DNSSEC (AD)',
          value: email.dnssecValid ? 'SIGNED VALID' : 'Unsigned',
          highlight: email.dnssecValid ? 'success' : 'neutral',
        },
        {
          label: 'Spoofing Risk',
          value: email.spoofingRisk,
          highlight: email.spoofingRisk === 'LOW' ? 'success' : email.spoofingRisk === 'MEDIUM' ? 'warning' : 'danger',
        },
      ],
      tags: [
        ...(isCriticalSpf ? ['spf-pass-all-critical'] : []),
        ...(email.spoofingRisk === 'CRITICAL' ? ['domain-spoofable'] : []),
        ...(email.dnssecValid ? ['dnssec-signed'] : []),
      ],
      links: [{ label: 'Google DoH DNSSEC', url: `https://dns.google/query?name=${encodeURIComponent(extractedHost || ioc)}` }],
      highlights: email.findings.slice(0, 3),
      raw: email as unknown as Record<string, unknown>,
    };
  }

  return {
    rpkiRes,
    emailPostureRes,
    rpkiStatus: rpki?.status,
    rpkiRoas: rpki?.roas,
    abuseContactEmail: rpki?.abuseContact,
    emailPosture: email,
  };
}

// ============================================================================
// 2. SSRF-Safe Live X.509 Forensics + abuse.ch SSLBL SHA1 Fingerprint Matcher
// ============================================================================
export interface LiveTlsForensics {
  port: number;
  sha1: string;
  sha256: string;
  subject?: string;
  subjectOrg?: string;
  issuer?: string;
  serialNumber?: string;
  validFrom?: string;
  validTo?: string;
  selfSigned: boolean;
  expired: boolean;
  sans: string[];
  suspiciousC2Pattern?: string;
}

const SUSPICIOUS_C2_CERT_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /major\s*cobalt\s*strike|cobalt\s*strike/i, label: 'Default Cobalt Strike TLS Certificate' },
  { pattern: /metasploit/i, label: 'Metasploit Default TLS Certificate' },
  { pattern: /asyncrat|dcrat|quasarrat|njrat|remcos/i, label: 'RAT Default Self-Signed Certificate' },
  { pattern: /sliver|mythic|havoc|brute\s*ratel/i, label: 'C2 Framework TLS Certificate' },
  { pattern: /internet\s+widgits\s+pty\s+ltd/i, label: 'Default OpenSSL Unconfigured C2 Template' },
];

async function probeLiveTlsCertificate(
  connectIp: string,
  port: number,
  sniHostname?: string
): Promise<LiveTlsForensics | null> {
  if (!isSafePublicIp(connectIp)) return null;

  return new Promise((resolve) => {
    const useSni =
      sniHostname && !/^\d+\.\d+\.\d+\.\d+$/.test(sniHostname) && !sniHostname.includes(':')
        ? sniHostname
        : undefined;

    const socket = tls.connect(
      {
        host: connectIp,
        port,
        servername: useSni,
        rejectUnauthorized: false,
        timeout: 3200,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          socket.end();
          if (!cert || Object.keys(cert).length === 0 || !cert.fingerprint) {
            resolve(null);
            return;
          }
          const sha1 = cert.fingerprint.replace(/:/g, '').toLowerCase();
          const sha256 = (cert.fingerprint256 || '').replace(/:/g, '').toLowerCase();
          const subjCn = Array.isArray(cert.subject?.CN) ? cert.subject.CN[0] : cert.subject?.CN;
          const subjO = Array.isArray(cert.subject?.O) ? cert.subject.O[0] : cert.subject?.O;
          const issO = Array.isArray(cert.issuer?.O) ? cert.issuer.O[0] : cert.issuer?.O;
          const issCn = Array.isArray(cert.issuer?.CN) ? cert.issuer.CN[0] : cert.issuer?.CN;
          const issuer = issO || issCn || undefined;
          const subject = subjCn || subjO || undefined;

          const selfSigned =
            Boolean(cert.subject && cert.issuer) &&
            JSON.stringify(cert.subject) === JSON.stringify(cert.issuer);

          const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
          const expired = !Number.isNaN(validToMs) && validToMs < Date.now();

          const sans = (cert.subjectaltname || '')
            .split(',')
            .map((s) => s.trim().replace(/^DNS:/i, ''))
            .filter(Boolean)
            .slice(0, 12);

          const combinedIdentity = `${subject || ''} ${subjO || ''} ${issuer || ''}`;
          let suspiciousC2Pattern: string | undefined;
          for (const rule of SUSPICIOUS_C2_CERT_PATTERNS) {
            if (rule.pattern.test(combinedIdentity)) {
              suspiciousC2Pattern = rule.label;
              break;
            }
          }

          resolve({
            port,
            sha1,
            sha256,
            subject,
            subjectOrg: subjO || undefined,
            issuer,
            serialNumber: cert.serialNumber,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            selfSigned,
            expired,
            sans,
            suspiciousC2Pattern,
          });
        } catch {
          socket.destroy();
          resolve(null);
        }
      }
    );

    socket.on('error', () => {
      socket.destroy();
      resolve(null);
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve(null);
    });
  });
}

export async function analyzeSslblAndTlsForensics(params: {
  ioc: string;
  iocType: IOCType;
  targetIp: string | null;
  hostname?: string;
  openPorts: number[];
  playbook: PlaybookMode;
  lang: Language;
  pivotedFrom?: string;
}): Promise<{
  result: AnalyzerResult;
  cert: LiveTlsForensics | null;
  sslblMatch: { reason: string; listingDate: string } | null;
  malwareFamily?: string;
}> {
  const t0 = Date.now();
  const { ioc, iocType, targetIp, hostname, openPorts, playbook, lang, pivotedFrom } = params;

  // Bonus: Direct SHA1 hash lookup against abuse.ch SSLBL Certificate SHA1 Blacklist!
  if (iocType === 'sha1') {
    const match = await lookupSslblCertSha1(ioc);
    if (match) {
      const malFam = match.reason.replace(/\s*C&C\s*$/i, '').trim() || 'SSLBL Malicious C2';
      return {
        cert: null,
        sslblMatch: { reason: match.reason, listingDate: match.listingDate },
        malwareFamily: malFam,
        result: {
          providerId: 'sslbl_tls_forensics',
          providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
          category: 'Malware, Phishing & C2',
          status: 'malicious',
          verdictSummary: tr(
            lang,
            `CONFIRMED MALICIOUS TLS CERTIFICATE SHA1 in abuse.ch SSLBL: "${match.reason}" (listed ${match.listingDate})!`,
            `TERKONFIRMASI SERTIFIKAT TLS BERBAHAYA SHA1 di abuse.ch SSLBL: "${match.reason}" (terdaftar ${match.listingDate})!`
          ),
          moduleScore: 100,
          scoreContribution: 76,
          latencyMs: Date.now() - t0,
          cached: true,
          metrics: [
            { label: 'SSLBL Match', value: match.reason, highlight: 'danger' },
            { label: 'Listed UTC', value: match.listingDate, highlight: 'danger' },
          ],
          tags: ['sslbl-cert-sha1', 'malicious-tls-c2', malFam.toLowerCase().replace(/\s+/g, '-')],
          links: [
            {
              label: 'abuse.ch SSLBL Cert',
              url: `https://sslbl.abuse.ch/ssl-certificates/sha1/${ioc.toLowerCase()}/`,
            },
          ],
          highlights: [`Direct SHA1 match in abuse.ch SSLBL: ${match.reason}`],
          raw: { sslblMatch: match, malwareFamilies: [malFam] },
        },
      };
    }
    return {
      cert: null,
      sslblMatch: null,
      result: {
        providerId: 'sslbl_tls_forensics',
        providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
        category: 'Malware, Phishing & C2',
        status: 'clean',
        verdictSummary: tr(
          lang,
          'SHA1 fingerprint is not listed in the abuse.ch SSLBL Malicious TLS Certificate registry.',
          'Fingerprint SHA1 tidak terdaftar pada blacklist sertifikat TLS abuse.ch SSLBL.'
        ),
        moduleScore: 0,
        scoreContribution: 0,
        latencyMs: Date.now() - t0,
        cached: true,
        metrics: [{ label: 'SSLBL SHA1 Blacklist', value: 'Clean', highlight: 'success' }],
        tags: [],
        links: [{ label: 'abuse.ch SSLBL', url: 'https://sslbl.abuse.ch/ssl-certificates/' }],
        highlights: [],
        raw: { matched: false },
      },
    };
  }

  if (!['ipv4', 'domain', 'url'].includes(iocType) || !targetIp || !isSafePublicIp(targetIp)) {
    return {
      cert: null,
      sslblMatch: null,
      result: {
        providerId: 'sslbl_tls_forensics',
        providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
        category: 'Malware, Phishing & C2',
        status: 'not_applicable',
        verdictSummary: tr(
          lang,
          'Applicable to public IPv4, Domain, URL, and SHA1 certificate thumbprints.',
          'Berlaku untuk IPv4 publik, Domain, URL, dan thumbprint sertifikat SHA1.'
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
      },
    };
  }

  if (playbook === 'passive') {
    return {
      cert: null,
      sslblMatch: null,
      result: {
        providerId: 'sslbl_tls_forensics',
        providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
        category: 'Malware, Phishing & C2',
        status: 'info',
        verdictSummary: tr(
          lang,
          'OPSEC Passive Mode active — live X.509 TLS handshake skipped to avoid alerting target infrastructure.',
          'Mode OPSEC Passive aktif — handshake TLS X.509 langsung dilewati agar tidak menyentuh infrastruktur target.'
        ),
        moduleScore: 0,
        scoreContribution: 0,
        latencyMs: 0,
        cached: false,
        metrics: [{ label: 'Live TLS Probe', value: 'Skipped (OPSEC Passive)', highlight: 'info' }],
        tags: [],
        links: [{ label: 'abuse.ch SSLBL', url: 'https://sslbl.abuse.ch/ssl-certificates/' }],
        highlights: [],
        raw: { skipped: 'passive' },
      },
    };
  }

  // Choose candidate TLS ports intelligently from Shodan open ports or default 443
  const tlsCandidatePorts: number[] = [];
  const commonTls = [443, 8443, 4443, 9443, 2083, 2087, 993, 995, 50050];
  for (const p of commonTls) {
    if (openPorts.includes(p)) tlsCandidatePorts.push(p);
  }
  if (tlsCandidatePorts.length === 0) {
    if (iocType === 'domain' || iocType === 'url' || openPorts.length === 0 || playbook === 'deep') {
      tlsCandidatePorts.push(443);
    }
  }

  let cert: LiveTlsForensics | null = null;
  for (const port of tlsCandidatePorts.slice(0, 2)) {
    cert = await probeLiveTlsCertificate(targetIp, port, hostname);
    if (cert) break;
  }

  if (!cert) {
    return {
      cert: null,
      sslblMatch: null,
      result: {
        providerId: 'sslbl_tls_forensics',
        providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
        category: 'Malware, Phishing & C2',
        status: 'info',
        verdictSummary: tr(
          lang,
          `No live TLS/HTTPS certificate presented on port(s) ${tlsCandidatePorts.join(', ') || '443'}.`,
          `Tidak ada layanan sertifikat TLS/HTTPS aktif pada port ${tlsCandidatePorts.join(', ') || '443'}.`
        ),
        moduleScore: 0,
        scoreContribution: 0,
        latencyMs: Date.now() - t0,
        cached: false,
        pivotedFrom,
        metrics: [{ label: 'TLS Service', value: 'No TLS Handshake', highlight: 'neutral' }],
        tags: [],
        links: [{ label: 'abuse.ch SSLBL', url: 'https://sslbl.abuse.ch/ssl-certificates/' }],
        highlights: [],
        raw: { probedPorts: tlsCandidatePorts, certFound: false },
      },
    };
  }

  // Match live X.509 SHA1 against abuse.ch SSLBL RAM Blacklist!
  const sslblEntry = await lookupSslblCertSha1(cert.sha1);
  const sslblMatch = sslblEntry
    ? { reason: sslblEntry.reason, listingDate: sslblEntry.listingDate }
    : null;

  const metrics: AnalyzerResult['metrics'] = [
    {
      label: 'SSLBL SHA1 Check',
      value: sslblMatch ? `MATCH: ${sslblMatch.reason}` : 'Clean (Unlisted)',
      highlight: sslblMatch ? 'danger' : 'success',
    },
    {
      label: 'Cert SHA1',
      value: `${cert.sha1.slice(0, 16)}…`,
      highlight: sslblMatch ? 'danger' : 'info',
    },
    {
      label: 'Issuer / Port',
      value: `${(cert.issuer || 'Unknown').slice(0, 22)} (:${cert.port})`,
      highlight: cert.selfSigned ? 'warning' : 'neutral',
    },
    {
      label: 'Trust Status',
      value: cert.selfSigned ? 'SELF-SIGNED' : cert.expired ? 'EXPIRED' : 'CA-Signed Valid',
      highlight: cert.selfSigned || cert.expired ? 'warning' : 'success',
    },
  ];

  const tags: string[] = [];
  const highlights: string[] = [
    `Live X.509 SHA1: ${cert.sha1}`,
    ...(cert.subject ? [`Subject CN: ${cert.subject}`] : []),
    ...(cert.issuer ? [`Issuer: ${cert.issuer}`] : []),
  ];

  if (sslblMatch) {
    const malFam = sslblMatch.reason.replace(/\s*C&C\s*$/i, '').trim() || 'SSLBL Botnet C2';
    tags.push('sslbl-cert-sha1', 'malicious-tls-c2', malFam.toLowerCase().replace(/\s+/g, '-'));
    highlights.unshift(`ABUSE.CH SSLBL MATCH: ${sslblMatch.reason} (Listed ${sslblMatch.listingDate})`);
    return {
      cert,
      sslblMatch,
      malwareFamily: malFam,
      result: {
        providerId: 'sslbl_tls_forensics',
        providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
        category: 'Malware, Phishing & C2',
        status: 'malicious',
        verdictSummary: tr(
          lang,
          `CRITICAL C2 CERT HIT: Live TLS SHA1 (${cert.sha1.slice(0, 12)}…) matches abuse.ch SSLBL "${sslblMatch.reason}"!`,
          `SERTIFIKAT C2 TERKONFIRMASI: Live TLS SHA1 (${cert.sha1.slice(0, 12)}…) cocok dengan abuse.ch SSLBL "${sslblMatch.reason}"!`
        ),
        moduleScore: 100,
        scoreContribution: 76,
        latencyMs: Date.now() - t0,
        cached: false,
        pivotedFrom,
        metrics,
        tags,
        links: [
          {
            label: 'SSLBL SHA1 Report',
            url: `https://sslbl.abuse.ch/ssl-certificates/sha1/${cert.sha1}/`,
          },
        ],
        highlights,
        raw: { cert, sslblMatch, malwareFamilies: [malFam] },
      },
    };
  }

  if (cert.suspiciousC2Pattern) {
    tags.push('c2-framework-cert', 'self-signed-tls');
    highlights.unshift(`HEURISTIC ALERT: ${cert.suspiciousC2Pattern}`);
    return {
      cert,
      sslblMatch: null,
      result: {
        providerId: 'sslbl_tls_forensics',
        providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
        category: 'Malware, Phishing & C2',
        status: 'malicious',
        verdictSummary: tr(
          lang,
          `HIGH-RISK C2 CERTIFICATE SIGNATURE: ${cert.suspiciousC2Pattern} detected on TCP/${cert.port}!`,
          `INDIKASI SERTIFIKAT C2 TINGGI: ${cert.suspiciousC2Pattern} terdeteksi pada TCP/${cert.port}!`
        ),
        moduleScore: 90,
        scoreContribution: 48,
        latencyMs: Date.now() - t0,
        cached: false,
        pivotedFrom,
        metrics,
        tags,
        links: [{ label: 'abuse.ch SSLBL', url: 'https://sslbl.abuse.ch/ssl-certificates/' }],
        highlights,
        raw: { cert, sslblMatch: null },
      },
    };
  }

  if (cert.selfSigned && cert.expired) {
    tags.push('self-signed-tls', 'expired-tls-cert');
    return {
      cert,
      sslblMatch: null,
      result: {
        providerId: 'sslbl_tls_forensics',
        providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
        category: 'Malware, Phishing & C2',
        status: 'suspicious',
        verdictSummary: tr(
          lang,
          `Live X.509 cert on TCP/${cert.port} is SELF-SIGNED & EXPIRED (SHA1 clean on SSLBL).`,
          `Sertifikat X.509 aktif pada TCP/${cert.port} adalah SELF-SIGNED & KEDALUWARSA (SHA1 bersih di SSLBL).`
        ),
        moduleScore: 44,
        scoreContribution: 12,
        latencyMs: Date.now() - t0,
        cached: false,
        pivotedFrom,
        metrics,
        tags,
        links: [{ label: 'abuse.ch SSLBL', url: 'https://sslbl.abuse.ch/ssl-certificates/' }],
        highlights,
        raw: { cert, sslblMatch: null },
      },
    };
  }

  if (cert.selfSigned) {
    tags.push('self-signed-tls');
    return {
      cert,
      sslblMatch: null,
      result: {
        providerId: 'sslbl_tls_forensics',
        providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
        category: 'Malware, Phishing & C2',
        status: 'suspicious',
        verdictSummary: tr(
          lang,
          `Self-signed X.509 certificate observed on TCP/${cert.port} (SHA1 clean on abuse.ch SSLBL).`,
          `Sertifikat X.509 self-signed terdeteksi pada TCP/${cert.port} (SHA1 bersih di abuse.ch SSLBL).`
        ),
        moduleScore: 28,
        scoreContribution: 6,
        latencyMs: Date.now() - t0,
        cached: false,
        pivotedFrom,
        metrics,
        tags,
        links: [{ label: 'abuse.ch SSLBL', url: 'https://sslbl.abuse.ch/ssl-certificates/' }],
        highlights,
        raw: { cert, sslblMatch: null },
      },
    };
  }

  return {
    cert,
    sslblMatch: null,
    result: {
      providerId: 'sslbl_tls_forensics',
      providerName: 'abuse.ch SSLBL SHA1 & X.509 Forensics',
      category: 'Malware, Phishing & C2',
      status: 'clean',
      verdictSummary: tr(
        lang,
        `Live X.509 cert on TCP/${cert.port} (${cert.issuer || 'CA'}) SHA1 verified clean against abuse.ch SSLBL.`,
        `Sertifikat X.509 pada TCP/${cert.port} (${cert.issuer || 'CA'}) terverifikasi bersih terhadap abuse.ch SSLBL.`
      ),
      moduleScore: 0,
      scoreContribution: 0,
      latencyMs: Date.now() - t0,
      cached: false,
      pivotedFrom,
      metrics,
      tags: [],
      links: [{ label: 'abuse.ch SSLBL', url: 'https://sslbl.abuse.ch/ssl-certificates/' }],
      highlights,
      raw: { cert, sslblMatch: null },
    },
  };
}
