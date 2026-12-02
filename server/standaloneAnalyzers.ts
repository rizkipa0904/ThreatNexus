/**
 * Standalone Per-Platform Threat Intelligence Analyzers (38 Isolated Platforms)
 * Zero merged cards — every single threat intel source renders its own independent
 * telemetry card, score, status, metrics, and external reference link!
 */

import crypto from 'crypto';
import dns from 'dns/promises';
import {
  AnalyzerResult,
  IOCType,
  Language,
  ProviderConfigStatus,
  ProviderId,
} from '../shared/types';
import { executeWithResilience, shieldedFetchJson } from './rateLimitShield';
import {
  lookupAbuseIpDbS100,
  lookupAttackerIpFeeds,
  lookupBotnetC2,
  lookupCybercrimeCidrs,
  lookupPhishingFeeds,
} from './feeds';

const USER_AGENT = 'Mozilla/5.0 (compatible; ThreatNexus-Enterprise/3.4)';
const tr = (lang: Language, en: string, id: string) => (lang === 'id' ? id : en);

export function makeStandaloneNA(
  providerId: ProviderId,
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

// ============================================================================
// Complete 38-Platform Standalone Catalog (1 Platform = 1 Card)
// ============================================================================
export function getStandaloneProviderCatalog(): ProviderConfigStatus[] {
  return [
    // Reputation & Blocklists (14)
    { id: 'abuseipdb_s100', name: 'AbuseIPDB S100', descriptionEn: '115,000+ verified 100%-confidence active AbuseIPDB attackers (1d+7d mirror).', descriptionId: '115.000+ IP penyerang aktif AbuseIPDB confidence 100% (mirror 1d+7d).', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM S100 Index', failoverChain: 'AbuseIPDB S100 1d + 7d RAM Index' },
    { id: 'stopforumspam', name: 'StopForumSpam Live', descriptionEn: 'Live community abuse confidence percentage & historical report counts.', descriptionId: 'Persentase confidence abuse komunitas live & jumlah laporan historis.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'REST JSON', failoverChain: 'api.stopforumspam.org + SWR Shield' },
    { id: 'sans_dshield', name: 'SANS ISC DShield', descriptionEn: 'Global honeypot/firewall sensor attack telemetry & ASN abuse contact.', descriptionId: 'Telemetri serangan sensor firewall/honeypot global & kontak abuse ASN.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'REST JSON', failoverChain: 'isc.sans.edu API + SWR Shield' },
    { id: 'spamhaus_drop', name: 'Spamhaus DROP', descriptionEn: 'Hijacked & cybercrime-leased BGP CIDR netblocks (Don’t Route Or Peer).', descriptionId: 'Blok CIDR BGP bajakan & jaringan kejahatan siber Spamhaus DROP.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM Bitwise CIDR', failoverChain: 'Local In-Memory CIDR Match' },
    { id: 'firehol_l1', name: 'FireHOL Level-1', descriptionEn: 'High-confidence cybercrime IP & CIDR netsets aggregated with low FP.', descriptionId: 'Netset IP & CIDR kejahatan siber berkeyakinan tinggi FireHOL Level-1.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM Bitwise CIDR', failoverChain: 'Local In-Memory Netset Match' },
    { id: 'blocklist_de', name: 'Blocklist.de', descriptionEn: '22,000+ active SSH, Mail, Apache, & DDoS brute-force attacking IPs.', descriptionId: '22.000+ IP penyerang aktif brute-force SSH, Mail, Web, & DDoS.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM Hash Index', failoverChain: 'lists.blocklist.de RAM Index' },
    { id: 'ipsum', name: 'IPsum (30+ Lists)', descriptionEn: 'Multi-blocklist overlap reputation index across 30+ global feeds.', descriptionId: 'Indeks reputasi irisan lintas 30+ daftar blokir ancaman global.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM Hash Index', failoverChain: 'stamparm/ipsum Level 2 & 3 Index' },
    { id: 'greensnow', name: 'GreenSnow', descriptionEn: 'Real-time mass port-scanner & brute-force attacker IP blocklist.', descriptionId: 'Daftar blokir real-time pemindai port massal & brute-force.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM Hash Index', failoverChain: 'blocklist.greensnow.co RAM Index' },
    { id: 'cins_army', name: 'CINS Score CI Army', descriptionEn: 'Sentinel IPS bad-actor intelligence list of confirmed network attackers.', descriptionId: 'Daftar aktor penyerang jaringan terkonfirmasi dari Sentinel IPS.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM Hash Index', failoverChain: 'cinsscore.com CI Army Index' },
    { id: 'proofpoint_et', name: 'Proofpoint EmergingThreats', descriptionEn: 'Proofpoint ET compromised host & botnet attacker IP feed.', descriptionId: 'Feed IP host terkompromi & penyerang botnet Proofpoint ET.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM Hash Index', failoverChain: 'EmergingThreats Compromised Index' },
    { id: 'dronebl', name: 'DroneBL', descriptionEn: 'Real-time DNSBL tracking open proxies, drones, and botnet C2 nodes.', descriptionId: 'DNSBL real-time pelacak proxy terbuka, drone, & node botnet.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'UDP/TCP DNSBL', failoverChain: 'dnsbl.dronebl.org Direct DNS' },
    { id: 'barracuda_brbl', name: 'Barracuda BRBL', descriptionEn: 'Barracuda Reputation Block List for spam/malware-sending IPv4 hosts.', descriptionId: 'Daftar reputasi Barracuda BRBL untuk host pengirim spam/malware.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'UDP/TCP DNSBL', failoverChain: 'b.barracudacentral.org Direct DNS' },
    { id: 'spamcop_bl', name: 'SpamCop Blocklist', descriptionEn: 'Cisco SpamCop real-time active abusive sender DNSBL.', descriptionId: 'DNSBL Cisco SpamCop untuk pengirim serangan/spam aktif real-time.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'UDP/TCP DNSBL', failoverChain: 'bl.spamcop.net Direct DNS' },
    { id: 'surbl_uri', name: 'SURBL Multi-URI', descriptionEn: 'Real-time domain & phishing/malware URI reputation DNSBL.', descriptionId: 'DNSBL reputasi domain & URI phishing/malware real-time.', supportedTypes: ['domain', 'url'], method: 'UDP/TCP DNSBL', failoverChain: 'multi.surbl.org Direct DNS' },

    // Malware, Phishing & C2 (9)
    { id: 'virustotal', name: 'Multi-AV Sandbox (VT Link)', descriptionEn: 'Keyless sandbox AV plugins (ClamAV/MSDefender/YARA), linked samples, & direct VirusTotal link.', descriptionId: 'Plugin AV sandbox keyless (ClamAV/MSDefender/YARA), sampel malware, & link VirusTotal.', supportedTypes: ['ipv4', 'domain', 'url', 'md5', 'sha1', 'sha256'], method: 'Sandbox Plugins', failoverChain: 'OTX Multi-AV Sandbox + VT Direct Portal' },
    { id: 'otx', name: 'AlienVault OTX', descriptionEn: 'Global threat pulses, malware families, APT adversaries, & passive DNS.', descriptionId: 'Threat pulses global, keluarga malware, aktor APT, & passive DNS.', supportedTypes: ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve'], method: 'REST JSON', failoverChain: 'OTX v1 Public + Token Pacer' },
    { id: 'feodo_c2', name: 'abuse.ch Feodo Tracker', descriptionEn: 'Active & historical Botnet C2 servers (QakBot, Emotet, Pikabot, Dridex).', descriptionId: 'Server Botnet C2 aktif/historis (QakBot, Emotet, Pikabot, Dridex).', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM Feed Index', failoverChain: 'feodotracker.abuse.ch JSON Index' },
    { id: 'sslbl_tls_forensics', name: 'abuse.ch SSLBL (SHA1 & X.509)', descriptionEn: 'Live SSRF-safe X.509 inspection matched against 11,400+ SSLBL C2 SHA1 certs & IPs.', descriptionId: 'Inspeksi X.509 live aman-SSRF dicocokkan dengan 11.400+ cert SHA1 & IP C2 SSLBL.', supportedTypes: ['ipv4', 'domain', 'url', 'sha1'], method: 'Live TLS + RAM SHA1', failoverChain: 'Live X.509 Handshake → SSLBL CSV Index' },
    { id: 'openphish', name: 'OpenPhish', descriptionEn: 'Real-time active credential-harvesting phishing URLs & hosts.', descriptionId: 'Feed real-time URL & host phishing pencurian kredensial aktif.', supportedTypes: ['url', 'domain'], method: 'RAM Feed Index', failoverChain: 'openphish.com Live Feed' },
    { id: 'phishing_database', name: 'Phishing.Database', descriptionEn: 'Daily newly confirmed active phishing domains feed.', descriptionId: 'Feed harian domain phishing aktif terbaru terkonfirmasi.', supportedTypes: ['url', 'domain'], method: 'RAM Feed Index', failoverChain: 'Phishing.Database Active Feed' },
    { id: 'urlscan', name: 'URLScan.io', descriptionEn: 'Historical web sandbox executions, HTTP fingerprints, & malicious verdicts.', descriptionId: 'Riwayat eksekusi web sandbox, fingerprint HTTP, & deteksi berbahaya.', supportedTypes: ['domain', 'url', 'ipv4', 'sha256'], method: 'REST JSON', failoverChain: 'urlscan.io Search API + SWR Shield' },
    { id: 'cymru_mhr', name: 'Team Cymru MHR', descriptionEn: 'Multi-Antivirus detection percentage via DNS TXT Malware Hash Registry.', descriptionId: 'Persentase deteksi multi-AV via protokol DNS Malware Hash Registry.', supportedTypes: ['md5', 'sha1', 'sha256'], method: 'DNS TXT MHR', failoverChain: 'malware.hash.cymru.com Direct DNS' },
    { id: 'circl_nsrl', name: 'CIRCL Hashlookup (NIST NSRL)', descriptionEn: 'NIST NSRL known-legitimate software allowlist & CIRCL KnownMalicious hashes.', descriptionId: 'Katalog software sah NIST NSRL & tanda tangan hash berbahaya CIRCL.', supportedTypes: ['md5', 'sha1', 'sha256'], method: 'REST JSON', failoverChain: 'hashlookup.circl.lu API + SWR Shield' },

    // Exposure & Infrastructure (9)
    { id: 'shodan_internetdb', name: 'Shodan InternetDB', descriptionEn: 'Exposed TCP ports, CPE service fingerprints, hostnames, tags, & CVEs.', descriptionId: 'Port TCP terbuka, fingerprint CPE, hostname, tag, & CVE publik.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'REST JSON', failoverChain: 'internetdb.shodan.io + SWR Shield' },
    { id: 'greynoise', name: 'GreyNoise Community', descriptionEn: 'Distinguishes opportunistic mass internet scanners from RIOT benign services.', descriptionId: 'Membedakan pemindai massal internet dari layanan sah RIOT.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'REST JSON', failoverChain: 'GreyNoise v3 Community + SWR Shield' },
    { id: 'tor_project', name: 'Tor Project Exit Directory', descriptionEn: 'Official Tor Project bulk exit node registry.', descriptionId: 'Registri resmi node exit jaringan anonimisasi Tor Project.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'RAM Feed Index', failoverChain: 'check.torproject.org Bulk Exit Index' },
    { id: 'ip_geo', name: 'IP Geolocation & ISP', descriptionEn: 'Multi-provider IP geolocation, ASN org, ISP, proxy, & datacenter hosting flags.', descriptionId: 'Geolokasi IP multi-provider, organisasi ASN, ISP, proxy, & hosting.', supportedTypes: ['ipv4', 'ipv6', 'domain', 'url'], method: '3-Provider Chain', failoverChain: 'ip-api.com → IPinfo.io → RIPE Stat' },
    { id: 'cymru_bgp', name: 'Team Cymru BGP ASN', descriptionEn: 'Authoritative BGP CIDR route prefix & origin ASN via DNS.', descriptionId: 'Prefix rute BGP CIDR & origin ASN otoritatif melalui DNS.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'DNS TXT BGP', failoverChain: 'origin.asn.cymru.com Direct DNS' },
    { id: 'ripe_rpki', name: 'RIPE Stat RPKI ROV', descriptionEn: 'Cryptographic RPKI BGP route validation (hijack detection) & RIR abuse contact.', descriptionId: 'Validasi rute BGP RPKI kriptografis (deteksi hijack) & kontak abuse RIR.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'REST JSON', failoverChain: 'stat.ripe.net RPKI & Abuse API' },
    { id: 'rdap_whois', name: 'RDAP WHOIS Registry', descriptionEn: 'Authoritative domain/IP registrar, netblock, & Newly Registered Domain age.', descriptionId: 'Registrar domain/IP otoritatif, netblock, & deteksi umur domain baru.', supportedTypes: ['ipv4', 'domain', 'url'], method: 'Multi-Registry Chain', failoverChain: 'RDAP.org / ARIN → RIPE Stat Failover' },
    { id: 'ct_dns', name: 'DNS & crt.sh CT Logs', descriptionEn: 'Live A/AAAA/NS/MX/PTR resolution & 3-tier CT subdomain discovery.', descriptionId: 'Resolusi A/AAAA/NS/MX/PTR live & penemuan subdomain CT 3-lapis.', supportedTypes: ['ipv4', 'ipv6', 'domain', 'url'], method: 'DNS + 3-Tier CT', failoverChain: 'crt.sh → CertSpotter → HackerTarget' },
    { id: 'email_dns_posture', name: 'Email & DNS Security Posture', descriptionEn: 'Live SPF, DMARC, Google DoH DNSSEC (AD), CAA, MTA-STS, & BIMI grade.', descriptionId: 'Audit live SPF, DMARC, DNSSEC Google DoH, CAA, MTA-STS, & skor BIMI.', supportedTypes: ['domain', 'url'], method: 'DNS + Google DoH', failoverChain: 'Live DNS TXT/CAA + dns.google DoH' },

    // Vulnerability & ATT&CK (6)
    { id: 'circl_nvd_cve', name: 'CIRCL CVE / NIST NVD', descriptionEn: 'CVSS v3.1/v4.0 vulnerability scoring & advisories with NVD v2.0 failover.', descriptionId: 'Skor kerentanan CVSS v3.1/v4.0 & deskripsi dengan failover NIST NVD.', supportedTypes: ['cve'], method: 'Dual-API Failover', failoverChain: 'cve.circl.lu → NIST NVD v2.0' },
    { id: 'first_epss', name: 'FIRST.org EPSS', descriptionEn: 'Machine-learning 30-day real-world exploitation probability & percentile.', descriptionId: 'Prediksi probabilitas eksploitasi nyata 30 hari ke depan berbasis AI/ML.', supportedTypes: ['cve', 'ipv4', 'domain', 'url'], method: 'Batch REST JSON', failoverChain: 'api.first.org EPSS + SWR Shield' },
    { id: 'cisa_kev', name: 'CISA KEV Catalog', descriptionEn: 'Authoritative CISA catalog of actively exploited & ransomware-linked CVEs.', descriptionId: 'Katalog resmi CISA untuk kerentanan aktif tereksploitasi & ransomware.', supportedTypes: ['cve', 'ipv4', 'domain', 'url'], method: 'RAM Catalog', failoverChain: 'CISA KEV In-Memory Catalog' },
    { id: 'poc_github', name: 'PoC-in-GitHub (nomi-sec)', descriptionEn: 'Public GitHub exploit PoC repository count, top stars, & code references.', descriptionId: 'Jumlah repo PoC eksploit GitHub publik, skor bintang, & tautan kode.', supportedTypes: ['cve', 'ipv4', 'domain', 'url'], method: 'Static Mirror JSON', failoverChain: 'nomi-sec/PoC-in-GitHub Raw Mirror' },
    { id: 'nuclei_templates', name: 'ProjectDiscovery Nuclei', descriptionEn: 'Active Nuclei YAML vulnerability templates & Trickest Exploit-DB/MSF refs.', descriptionId: 'Template scanner YAML Nuclei aktif & referensi Exploit-DB/Metasploit.', supportedTypes: ['cve', 'ipv4', 'domain', 'url'], method: 'Static Mirror YAML', failoverChain: 'projectdiscovery/nuclei-templates + Trickest' },
    { id: 'mitre_attack', name: 'MITRE ATT&CK Enterprise', descriptionEn: 'Deterministic Enterprise ATT&CK technique & kill-chain defense mapper.', descriptionId: 'Pemetaan teknik & mitigasi pertahanan Enterprise MITRE ATT&CK.', supportedTypes: ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'cve'], method: 'Local Rule Engine', failoverChain: 'Deterministic Local Engine' },
  ];
}

// ============================================================================
// 1. Standalone AbuseIPDB S100 + StopForumSpam + SANS ISC DShield (3 Cards)
// ============================================================================
export async function analyzeAbuseSourcesSplit(
  ip: string,
  lang: Language,
  forceRefresh = false,
  pivotedFrom?: string
): Promise<{
  abuseIpDbS100Res: AnalyzerResult;
  stopForumSpamRes: AnalyzerResult;
  sansDshieldRes: AnalyzerResult;
}> {
  const t0 = Date.now();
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

  const dt = Date.now() - t0;

  // Card A: AbuseIPDB S100 (100% standalone!)
  const abuseIpDbS100Res: AnalyzerResult = s100.listed
    ? {
        providerId: 'abuseipdb_s100',
        providerName: 'AbuseIPDB S100',
        category: 'Reputation & Blocklists',
        status: 'malicious',
        verdictSummary: tr(
          lang,
          `LISTED IN ABUSEIPDB S100 (100% Confidence) — ${s100.meta || 'Active Verified Abuse'}.`,
          `TERDAFTAR DI ABUSEIPDB S100 (100% Confidence) — ${s100.meta || 'Penyalahgunaan Aktif Terverifikasi'}.`
        ),
        moduleScore: 100,
        scoreContribution: 42,
        latencyMs: dt,
        cached: true,
        pivotedFrom,
        metrics: [
          { label: 'AbuseIPDB S100', value: '100% LISTED', highlight: 'danger' },
          { label: 'Feed Meta', value: (s100.meta || 'Active 1d/7d').slice(0, 26), highlight: 'danger' },
        ],
        tags: ['abuseipdb-s100', 'high-abuse-confidence'],
        links: [{ label: 'AbuseIPDB Portal', url: `https://www.abuseipdb.com/check/${ip}` }],
        highlights: [`Verified in AbuseIPDB S100 100%-confidence mirror: ${s100.meta || 'Active'}`],
        raw: { listed: true, confidence: 100, meta: s100.meta },
      }
    : {
        providerId: 'abuseipdb_s100',
        providerName: 'AbuseIPDB S100',
        category: 'Reputation & Blocklists',
        status: 'clean',
        verdictSummary: tr(
          lang,
          'Not listed in the AbuseIPDB S100 (100%-confidence 1d/7d) active abuse dataset.',
          'Tidak terdaftar pada dataset aktif AbuseIPDB S100 (confidence 100% 1d/7d).'
        ),
        moduleScore: 0,
        scoreContribution: 0,
        latencyMs: dt,
        cached: true,
        pivotedFrom,
        metrics: [{ label: 'AbuseIPDB S100', value: 'Unlisted (0%)', highlight: 'success' }],
        tags: [],
        links: [{ label: 'AbuseIPDB Portal', url: `https://www.abuseipdb.com/check/${ip}` }],
        highlights: [],
        raw: { listed: false, confidence: 0 },
      };

  // Card B: StopForumSpam Live (100% standalone!)
  const sfs = sfsRes.data;
  const sfsConf = Math.round(Number(sfs.confidence || 0));
  const sfsReports = Number(sfs.frequency || 0);
  const stopForumSpamRes: AnalyzerResult = {
    providerId: 'stopforumspam',
    providerName: 'StopForumSpam Live',
    category: 'Reputation & Blocklists',
    status: sfsConf >= 65 ? 'malicious' : sfsConf >= 20 ? 'suspicious' : 'clean',
    verdictSummary:
      sfsConf >= 20
        ? tr(
            lang,
            `StopForumSpam Live Abuse Confidence: ${sfsConf}% (${sfsReports} community reports).`,
            `Skor StopForumSpam Live: ${sfsConf}% (${sfsReports} laporan komunitas).`
          )
        : tr(
            lang,
            '0% abuse confidence & 0 active reports in StopForumSpam.',
            '0% abuse confidence & 0 laporan aktif di StopForumSpam.'
          ),
    moduleScore: sfsConf,
    scoreContribution: sfsConf >= 65 ? 24 : sfsConf >= 20 ? 10 : 0,
    latencyMs: dt,
    cached: sfsRes.cached,
    pivotedFrom,
    metrics: [
      { label: 'Confidence', value: `${sfsConf}%`, highlight: sfsConf >= 65 ? 'danger' : sfsConf >= 20 ? 'warning' : 'success' },
      { label: 'Reports', value: sfsReports, highlight: sfsReports > 0 ? 'warning' : 'success' },
    ],
    tags: sfsConf >= 65 ? ['stopforumspam-listed'] : [],
    links: [{ label: 'StopForumSpam', url: `https://www.stopforumspam.com/ipcheck/${ip}` }],
    highlights: sfs.lastseen ? [`Last reported: ${sfs.lastseen}`] : [],
    raw: sfs as Record<string, unknown>,
  };

  // Card C: SANS ISC DShield (100% standalone!)
  const dsh = dshieldRes.data;
  const attacks = Number(dsh.attacks || 0);
  const targets = Number(dsh.count || 0);
  const dshieldScore =
    attacks > 0 ? Math.min(95, 42 + Math.round(Math.log10(attacks + 1) * 20)) : Number(dsh.maxrisk || 0);
  const sansDshieldRes: AnalyzerResult = {
    providerId: 'sans_dshield',
    providerName: 'SANS ISC DShield',
    category: 'Reputation & Blocklists',
    status: dshieldScore >= 65 ? 'malicious' : dshieldScore >= 20 ? 'suspicious' : 'clean',
    verdictSummary:
      attacks > 0
        ? tr(
            lang,
            `SANS DShield Sensors logged ${attacks} attack packet(s) against ${targets} target(s).`,
            `Sensor SANS DShield mencatat ${attacks} paket serangan ke ${targets} target.`
          )
        : tr(
            lang,
            '0 active attack reports logged across SANS ISC DShield global sensors.',
            '0 laporan serangan aktif tercatat di sensor global SANS ISC DShield.'
          ),
    moduleScore: dshieldScore,
    scoreContribution: dshieldScore >= 65 ? 22 : dshieldScore >= 20 ? 10 : 0,
    latencyMs: dt,
    cached: dshieldRes.cached,
    pivotedFrom,
    metrics: [
      { label: 'Attack Packets', value: attacks, highlight: attacks > 0 ? 'danger' : 'success' },
      { label: 'Targets Hit', value: targets, highlight: targets > 0 ? 'warning' : 'neutral' },
    ],
    tags: attacks > 0 ? ['dshield-attacker'] : [],
    links: [{ label: 'SANS ISC DShield', url: `https://isc.sans.edu/ipinfo/${ip}` }],
    highlights: dsh.asabusecontact ? [`ASN Abuse Contact: ${dsh.asabusecontact}`] : [],
    raw: dsh as Record<string, unknown>,
  };

  return { abuseIpDbS100Res, stopForumSpamRes, sansDshieldRes };
}

// ============================================================================
// 2. Standalone Spamhaus DROP & FireHOL Level-1 (2 Cards)
// ============================================================================
export async function analyzeCidrsSplit(
  ip: string,
  lang: Language,
  pivotedFrom?: string
): Promise<{ spamhausDropRes: AnalyzerResult; fireholL1Res: AnalyzerResult }> {
  const t0 = Date.now();
  const [cidrs, attackerHit] = await Promise.all([
    lookupCybercrimeCidrs(ip),
    lookupAttackerIpFeeds(ip),
  ]);
  const dt = Date.now() - t0;

  const spamhausHits = cidrs.filter((c) => c.source.includes('Spamhaus'));
  const fireholCidrs = cidrs.filter((c) => c.source.includes('FireHOL'));
  const fireholSingleIp = Boolean(attackerHit?.sources.some((s) => s.includes('FireHOL')));

  const spamhausDropRes: AnalyzerResult =
    spamhausHits.length > 0
      ? {
          providerId: 'spamhaus_drop',
          providerName: 'Spamhaus DROP',
          category: 'Reputation & Blocklists',
          status: 'malicious',
          verdictSummary: tr(
            lang,
            `HIJACKED CYBERCRIME CIDR: Matched Spamhaus DROP ${spamhausHits[0].cidr}${spamhausHits[0].reference ? ` (${spamhausHits[0].reference})` : ''}.`,
            `CIDR KEJAHATAN SIBER: Cocok dengan Spamhaus DROP ${spamhausHits[0].cidr}${spamhausHits[0].reference ? ` (${spamhausHits[0].reference})` : ''}.`
          ),
          moduleScore: 98,
          scoreContribution: 45,
          latencyMs: dt,
          cached: true,
          pivotedFrom,
          metrics: [
            { label: 'DROP Netblock', value: spamhausHits[0].cidr, highlight: 'danger' },
            { label: 'SBL Reference', value: spamhausHits[0].reference || 'DROP', highlight: 'danger' },
          ],
          tags: ['spamhaus-drop', 'hijacked-cidr'],
          links: [{ label: 'Spamhaus Lookup', url: `https://check.spamhaus.org/listed/?searchterm=${ip}` }],
          highlights: spamhausHits.map((m) => `${m.cidr} ${m.reference || ''}`.trim()),
          raw: { matches: spamhausHits },
        }
      : {
          providerId: 'spamhaus_drop',
          providerName: 'Spamhaus DROP',
          category: 'Reputation & Blocklists',
          status: 'clean',
          verdictSummary: tr(lang, 'Not inside any Spamhaus DROP hijacked BGP netblock.', 'Tidak berada pada blok CIDR bajakan Spamhaus DROP.'),
          moduleScore: 0,
          scoreContribution: 0,
          latencyMs: dt,
          cached: true,
          pivotedFrom,
          metrics: [{ label: 'DROP Status', value: 'Clean', highlight: 'success' }],
          tags: [],
          links: [{ label: 'Spamhaus Lookup', url: `https://check.spamhaus.org/listed/?searchterm=${ip}` }],
          highlights: [],
          raw: { matched: false },
        };

  const fireholMatched = fireholCidrs.length > 0 || fireholSingleIp;
  const fireholL1Res: AnalyzerResult = fireholMatched
    ? {
        providerId: 'firehol_l1',
        providerName: 'FireHOL Level-1',
        category: 'Reputation & Blocklists',
        status: 'malicious',
        verdictSummary: tr(
          lang,
          `LISTED IN FIREHOL LEVEL-1: ${fireholCidrs.length ? `CIDR ${fireholCidrs[0].cidr}` : 'Direct high-confidence attacker IP'}.`,
          `TERDAFTAR DI FIREHOL LEVEL-1: ${fireholCidrs.length ? `CIDR ${fireholCidrs[0].cidr}` : 'IP penyerang berkeyakinan tinggi'}.`
        ),
        moduleScore: 94,
        scoreContribution: 32,
        latencyMs: dt,
        cached: true,
        pivotedFrom,
        metrics: [
          { label: 'FireHOL L1', value: fireholCidrs.length ? fireholCidrs[0].cidr : 'LISTED IP', highlight: 'danger' },
        ],
        tags: ['firehol-level1', 'active-attacker'],
        links: [{ label: 'FireHOL IP Lists', url: `https://iplists.firehol.org/?ipset=firehol_level1` }],
        highlights: fireholCidrs.length ? [fireholCidrs[0].cidr] : ['Matched FireHOL Level-1 netset'],
        raw: { cidrs: fireholCidrs, singleIp: fireholSingleIp },
      }
    : {
        providerId: 'firehol_l1',
        providerName: 'FireHOL Level-1',
        category: 'Reputation & Blocklists',
        status: 'clean',
        verdictSummary: tr(lang, 'Clean across FireHOL Level-1 cybercrime netset.', 'Bersih pada netset kejahatan siber FireHOL Level-1.'),
        moduleScore: 0,
        scoreContribution: 0,
        latencyMs: dt,
        cached: true,
        pivotedFrom,
        metrics: [{ label: 'FireHOL L1', value: 'Clean', highlight: 'success' }],
        tags: [],
        links: [{ label: 'FireHOL IP Lists', url: 'https://iplists.firehol.org/?ipset=firehol_level1' }],
        highlights: [],
        raw: { matched: false },
      };

  return { spamhausDropRes, fireholL1Res };
}

// ============================================================================
// 3. Standalone Blocklist.de, IPsum, GreenSnow, CINS Army, Proofpoint ET (5 Cards)
// ============================================================================
export async function analyzeAttackerFeedsSplit(
  ip: string,
  lang: Language,
  pivotedFrom?: string
): Promise<AnalyzerResult[]> {
  const t0 = Date.now();
  const hit = await lookupAttackerIpFeeds(ip);
  const dt = Date.now() - t0;
  const sources = hit?.sources || [];

  const defs: {
    id: ProviderId;
    name: string;
    matchFn: (s: string) => boolean;
    score: number;
    pts: number;
    tag: string;
    url: string;
    hitEn: string;
    hitId: string;
    cleanEn: string;
    cleanId: string;
  }[] = [
    {
      id: 'blocklist_de',
      name: 'Blocklist.de',
      matchFn: (s) => s.includes('Blocklist.de'),
      score: 82,
      pts: 22,
      tag: 'bruteforce',
      url: `https://www.blocklist.de/en/view.html?ip=${ip}`,
      hitEn: 'CONFIRMED BRUTE-FORCE ATTACKER in Blocklist.de (SSH/Web/Mail abuse).',
      hitId: 'TERKONFIRMASI PENYERANG BRUTE-FORCE di Blocklist.de (SSH/Web/Mail).',
      cleanEn: 'Not listed in Blocklist.de active brute-force attacker index.',
      cleanId: 'Tidak terdaftar di indeks brute-force Blocklist.de.',
    },
    {
      id: 'ipsum',
      name: 'IPsum (30+ Lists)',
      matchFn: (s) => s.includes('IPsum'),
      score: sources.some((s) => s.includes('3+')) ? 85 : 70,
      pts: sources.some((s) => s.includes('3+')) ? 24 : 16,
      tag: 'ipsum-listed',
      url: 'https://github.com/stamparm/ipsum',
      hitEn: `LISTED IN IPSUM (${sources.find((s) => s.includes('IPsum')) || '2+ Threat Lists'}).`,
      hitId: `TERDAFTAR DI IPSUM (${sources.find((s) => s.includes('IPsum')) || '2+ Threat Lists'}).`,
      cleanEn: 'Not listed in IPsum multi-blocklist consensus feed.',
      cleanId: 'Tidak terdaftar di feed konsensus multi-blocklist IPsum.',
    },
    {
      id: 'greensnow',
      name: 'GreenSnow',
      matchFn: (s) => s.includes('GreenSnow'),
      score: 76,
      pts: 18,
      tag: 'scanner',
      url: `https://greensnow.co/`,
      hitEn: 'ACTIVE MASS SCANNER flagged by GreenSnow intrusion sensors.',
      hitId: 'PEMINDAI MASSAL AKTIF ditandai oleh sensor intrusi GreenSnow.',
      cleanEn: 'Clean across GreenSnow active scanner blocklist.',
      cleanId: 'Bersih pada daftar blokir scanner GreenSnow.',
    },
    {
      id: 'cins_army',
      name: 'CINS Score CI Army',
      matchFn: (s) => s.includes('CINS'),
      score: 80,
      pts: 20,
      tag: 'cins-badguy',
      url: 'https://cinsscore.com/',
      hitEn: 'CONFIRMED BAD ACTOR in CINS Score CI Army (Sentinel IPS).',
      hitId: 'AKTOR BERBAHAYA TERKONFIRMASI di CINS Score CI Army (Sentinel IPS).',
      cleanEn: 'Not listed in CINS Score CI Army attacker blocklist.',
      cleanId: 'Tidak terdaftar pada daftar penyerang CINS Score CI Army.',
    },
    {
      id: 'proofpoint_et',
      name: 'Proofpoint EmergingThreats',
      matchFn: (s) => s.includes('Proofpoint'),
      score: 88,
      pts: 26,
      tag: 'et-compromised',
      url: 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
      hitEn: 'COMPROMISED HOST flagged by Proofpoint EmergingThreats.',
      hitId: 'HOST TERKOMPROMI ditandai oleh Proofpoint EmergingThreats.',
      cleanEn: 'Not listed in Proofpoint EmergingThreats compromised-IP feed.',
      cleanId: 'Tidak terdaftar pada feed IP terkompromi Proofpoint EmergingThreats.',
    },
  ];

  return defs.map((d) => {
    const matched = sources.some(d.matchFn);
    return {
      providerId: d.id,
      providerName: d.name,
      category: 'Reputation & Blocklists',
      status: matched ? 'malicious' : 'clean',
      verdictSummary: matched ? tr(lang, d.hitEn, d.hitId) : tr(lang, d.cleanEn, d.cleanId),
      moduleScore: matched ? d.score : 0,
      scoreContribution: matched ? d.pts : 0,
      latencyMs: dt,
      cached: true,
      pivotedFrom,
      metrics: [
        { label: 'Feed Status', value: matched ? 'LISTED' : 'Clean', highlight: matched ? 'danger' : 'success' },
      ],
      tags: matched ? [d.tag, 'active-attacker'] : [],
      links: [{ label: d.name, url: d.url }],
      highlights: matched ? [tr(lang, d.hitEn, d.hitId)] : [],
      raw: { matched, matchedSource: sources.find(d.matchFn) || null },
    };
  });
}

// ============================================================================
// 4. Standalone DNSBLs: DroneBL, Barracuda BRBL, SpamCop, SURBL (4 Cards)
// ============================================================================
async function resolveDnsZoneSafe(query: string): Promise<string[] | null> {
  try {
    return await Promise.race([
      dns.resolve4(query),
      new Promise<null>((r) => setTimeout(() => r(null), 2600)),
    ]);
  } catch {
    return null;
  }
}

export async function analyzeDnsblsSplit(
  ip: string | null,
  domain: string | undefined,
  lang: Language,
  pivotedFrom?: string
): Promise<AnalyzerResult[]> {
  const t0 = Date.now();
  const rev = ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip.split('.').reverse().join('.') : null;
  const cleanDom =
    domain && !/^\d+\.\d+\.\d+\.\d+$/.test(domain)
      ? domain.toLowerCase().replace(/^www\./, '')
      : null;

  const [droneHit, barracudaHit, spamcopHit, surblHit] = await Promise.all([
    rev ? resolveDnsZoneSafe(`${rev}.dnsbl.dronebl.org`) : Promise.resolve(null),
    rev ? resolveDnsZoneSafe(`${rev}.b.barracudacentral.org`) : Promise.resolve(null),
    rev ? resolveDnsZoneSafe(`${rev}.bl.spamcop.net`) : Promise.resolve(null),
    cleanDom ? resolveDnsZoneSafe(`${cleanDom}.multi.surbl.org`) : Promise.resolve(null),
  ]);

  const dt = Date.now() - t0;
  const isRealHit = (res: string[] | null) =>
    Boolean(res && res.length > 0 && res.some((a) => a.startsWith('127.0.0.') && a !== '127.0.0.1'));

  const makeIpDnsblCard = (
    id: ProviderId,
    name: string,
    zone: string,
    res: string[] | null,
    url: string,
    pts: number,
    score: number
  ): AnalyzerResult => {
    if (!rev) {
      return makeStandaloneNA(id, name, 'Reputation & Blocklists', tr(lang, 'Applicable to IPv4 infrastructure.', 'Berlaku untuk infrastruktur IPv4.'));
    }
    const hit = isRealHit(res);
    return {
      providerId: id,
      providerName: name,
      category: 'Reputation & Blocklists',
      status: hit ? 'malicious' : 'clean',
      verdictSummary: hit
        ? tr(lang, `LISTED on ${name} (${zone} -> ${res?.[0]}).`, `TERDAFTAR di ${name} (${zone} -> ${res?.[0]}).`)
        : tr(lang, `Not listed on ${name} real-time DNSBL.`, `Tidak terdaftar pada DNSBL real-time ${name}.`),
      moduleScore: hit ? score : 0,
      scoreContribution: hit ? pts : 0,
      latencyMs: dt,
      cached: false,
      pivotedFrom,
      metrics: [
        { label: 'DNSBL Status', value: hit ? `LISTED (${res?.[0]})` : 'Clean', highlight: hit ? 'danger' : 'success' },
      ],
      tags: hit ? ['dnsbl-listed', id] : [],
      links: [{ label: name, url }],
      highlights: hit ? [`${zone}: returned ${res?.join(', ')}`] : [],
      raw: { zone, listed: hit, answers: res || [] },
    };
  };

  const surblCard: AnalyzerResult = !cleanDom
    ? makeStandaloneNA('surbl_uri', 'SURBL Multi-URI', 'Reputation & Blocklists', tr(lang, 'Applicable to Domain & URL artifacts.', 'Berlaku untuk artefak Domain & URL.'))
    : (() => {
        const hit = isRealHit(surblHit);
        return {
          providerId: 'surbl_uri',
          providerName: 'SURBL Multi-URI',
          category: 'Reputation & Blocklists',
          status: hit ? 'malicious' : 'clean',
          verdictSummary: hit
            ? tr(lang, `LISTED on SURBL Multi-URI (${surblHit?.[0]}) — phishing/malware domain.`, `TERDAFTAR di SURBL Multi-URI (${surblHit?.[0]}) — domain phishing/malware.`)
            : tr(lang, 'Clean across SURBL Multi-URI domain reputation zone.', 'Bersih pada zona reputasi domain SURBL Multi-URI.'),
          moduleScore: hit ? 85 : 0,
          scoreContribution: hit ? 28 : 0,
          latencyMs: dt,
          cached: false,
          metrics: [{ label: 'SURBL Status', value: hit ? `LISTED (${surblHit?.[0]})` : 'Clean', highlight: hit ? 'danger' : 'success' }],
          tags: hit ? ['surbl-listed', 'dnsbl-listed'] : [],
          links: [{ label: 'SURBL Lookup', url: `https://www.surbl.org/surbl-analysis` }],
          highlights: hit ? [`multi.surbl.org: ${surblHit?.join(', ')}`] : [],
          raw: { domain: cleanDom, listed: hit, answers: surblHit || [] },
        };
      })();

  return [
    makeIpDnsblCard('dronebl', 'DroneBL', 'dnsbl.dronebl.org', droneHit, `https://dronebl.org/lookup?ip=${ip}`, 26, 84),
    makeIpDnsblCard('barracuda_brbl', 'Barracuda BRBL', 'b.barracudacentral.org', barracudaHit, 'https://www.barracudacentral.org/lookups', 20, 74),
    makeIpDnsblCard('spamcop_bl', 'SpamCop Blocklist', 'bl.spamcop.net', spamcopHit, `https://www.spamcop.net/w3m?action=checkblock&ip=${ip}`, 18, 70),
    surblCard,
  ];
}

// ============================================================================
// 5. Standalone OpenPhish & Phishing.Database (2 Cards)
// ============================================================================
export async function analyzePhishingSplit(
  ioc: string,
  iocType: IOCType,
  lang: Language,
  extractedHost?: string
): Promise<{ openPhishRes: AnalyzerResult; phishingDbRes: AnalyzerResult }> {
  const t0 = Date.now();
  if (iocType !== 'url' && iocType !== 'domain') {
    const reason = tr(lang, 'Applicable to URL & Domain artifacts.', 'Berlaku untuk artefak URL & Domain.');
    return {
      openPhishRes: makeStandaloneNA('openphish', 'OpenPhish', 'Malware, Phishing & C2', reason),
      phishingDbRes: makeStandaloneNA('phishing_database', 'Phishing.Database', 'Malware, Phishing & C2', reason),
    };
  }

  const res = await lookupPhishingFeeds(ioc, extractedHost);
  const dt = Date.now() - t0;
  const openPhishHit = res.exactUrlMatch || res.sources.includes('OpenPhish Community');

  const openPhishRes: AnalyzerResult = openPhishHit
    ? {
        providerId: 'openphish',
        providerName: 'OpenPhish',
        category: 'Malware, Phishing & C2',
        status: 'malicious',
        verdictSummary: tr(
          lang,
          `ACTIVE PHISHING DETECTED by OpenPhish (${res.openPhishUrls.length || 1} live URL(s))!`,
          `TERKONFIRMASI PHISHING AKTIF oleh OpenPhish (${res.openPhishUrls.length || 1} URL aktif)!`
        ),
        moduleScore: 98,
        scoreContribution: res.exactUrlMatch ? 72 : 55,
        latencyMs: dt,
        cached: true,
        metrics: [
          { label: 'OpenPhish Status', value: 'ACTIVE PHISHING', highlight: 'danger' },
          { label: 'Matched URLs', value: res.openPhishUrls.length || 1, highlight: 'danger' },
        ],
        tags: ['phishing', 'openphish', 'credential-theft'],
        links: [{ label: 'OpenPhish', url: 'https://openphish.com/' }],
        highlights: res.openPhishUrls.slice(0, 3),
        raw: { matched: true, exactUrlMatch: res.exactUrlMatch, urls: res.openPhishUrls },
      }
    : {
        providerId: 'openphish',
        providerName: 'OpenPhish',
        category: 'Malware, Phishing & C2',
        status: 'clean',
        verdictSummary: tr(lang, 'Not listed in OpenPhish active credential-harvesting feed.', 'Tidak terdaftar pada feed phishing aktif OpenPhish.'),
        moduleScore: 0,
        scoreContribution: 0,
        latencyMs: dt,
        cached: true,
        metrics: [{ label: 'OpenPhish Status', value: 'Clean', highlight: 'success' }],
        tags: [],
        links: [{ label: 'OpenPhish', url: 'https://openphish.com/' }],
        highlights: [],
        raw: { matched: false },
      };

  const phishingDbRes: AnalyzerResult = res.phishingDbMatched
    ? {
        providerId: 'phishing_database',
        providerName: 'Phishing.Database',
        category: 'Malware, Phishing & C2',
        status: 'malicious',
        verdictSummary: tr(lang, 'ACTIVE PHISHING DOMAIN flagged by Phishing.Database!', 'DOMAIN PHISHING AKTIF ditandai oleh Phishing.Database!'),
        moduleScore: 94,
        scoreContribution: 50,
        latencyMs: dt,
        cached: true,
        metrics: [{ label: 'Phishing.Database', value: 'LISTED ACTIVE', highlight: 'danger' }],
        tags: ['phishing', 'phishing-database'],
        links: [{ label: 'Phishing.Database', url: 'https://github.com/mitchellkrogza/Phishing.Database' }],
        highlights: [`Active domain match: ${extractedHost || ioc}`],
        raw: { matched: true },
      }
    : {
        providerId: 'phishing_database',
        providerName: 'Phishing.Database',
        category: 'Malware, Phishing & C2',
        status: 'clean',
        verdictSummary: tr(lang, 'Not listed in Phishing.Database daily active phishing domains.', 'Tidak terdaftar di feed domain phishing harian Phishing.Database.'),
        moduleScore: 0,
        scoreContribution: 0,
        latencyMs: dt,
        cached: true,
        metrics: [{ label: 'Phishing.Database', value: 'Clean', highlight: 'success' }],
        tags: [],
        links: [{ label: 'Phishing.Database', url: 'https://github.com/mitchellkrogza/Phishing.Database' }],
        highlights: [],
        raw: { matched: false },
      };

  return { openPhishRes, phishingDbRes };
}

// ============================================================================
// 6. Standalone abuse.ch Feodo Tracker (1 Card — SSLBL lives cleanly in sslbl_tls_forensics)
// ============================================================================
export async function analyzeFeodoTrackerOnly(
  ip: string,
  lang: Language,
  pivotedFrom?: string
): Promise<{ feodoRes: AnalyzerResult; inSslblIp: boolean }> {
  const t0 = Date.now();
  const { feodoMatches, inSslbl } = await lookupBotnetC2(ip);
  const dt = Date.now() - t0;

  if (feodoMatches.length === 0) {
    return {
      inSslblIp: inSslbl,
      feodoRes: {
        providerId: 'feodo_c2',
        providerName: 'abuse.ch Feodo Tracker',
        category: 'Malware, Phishing & C2',
        status: 'clean',
        verdictSummary: tr(
          lang,
          'Clean across abuse.ch Feodo Tracker Botnet C2 registry.',
          'Bersih pada registri Botnet C2 abuse.ch Feodo Tracker.'
        ),
        moduleScore: 0,
        scoreContribution: 0,
        latencyMs: dt,
        cached: true,
        pivotedFrom,
        metrics: [{ label: 'Feodo C2 Hits', value: 0, highlight: 'success' }],
        tags: [],
        links: [{ label: 'Feodo Tracker', url: `https://feodotracker.abuse.ch/browse/host/${ip}/` }],
        highlights: [],
        raw: { feodoMatches: [] },
      },
    };
  }

  const onlineCount = feodoMatches.filter((m) => m.status === 'online').length;
  const families = Array.from(new Set(feodoMatches.map((m) => m.malware).filter(Boolean)));
  const ports = Array.from(new Set(feodoMatches.map((m) => m.port)));

  return {
    inSslblIp: inSslbl,
    feodoRes: {
      providerId: 'feodo_c2',
      providerName: 'abuse.ch Feodo Tracker',
      category: 'Malware, Phishing & C2',
      status: 'malicious',
      verdictSummary: tr(
        lang,
        `CONFIRMED BOTNET C2! Malware: ${families.join(', ')} (${onlineCount > 0 ? 'ACTIVE ONLINE' : 'historical'}).`,
        `TERKONFIRMASI BOTNET C2! Malware: ${families.join(', ')} (${onlineCount > 0 ? 'ONLINE AKTIF' : 'historis'}).`
      ),
      moduleScore: onlineCount > 0 ? 100 : 88,
      scoreContribution: onlineCount > 0 ? 72 : 55,
      latencyMs: dt,
      cached: true,
      pivotedFrom,
      metrics: [
        { label: 'Malware Family', value: families.join(', '), highlight: 'danger' },
        { label: 'C2 Status', value: onlineCount > 0 ? 'ONLINE' : 'HISTORICAL', highlight: 'danger' },
        { label: 'C2 Ports', value: ports.join(', ') || '—' },
      ],
      tags: ['botnet-c2', 'c2', ...families.map((f) => f.toLowerCase())],
      links: [{ label: 'Feodo Report', url: `https://feodotracker.abuse.ch/browse/host/${ip}/` }],
      highlights: feodoMatches.slice(0, 3).map((m) => `${m.malware} TCP/${m.port} (${m.status})`),
      raw: { feodoMatches, malwareFamilies: families },
    },
  };
}

// ============================================================================
// 7. Standalone Multi-AV Sandbox & VirusTotal Portal Reference (ZERO cross-feed mixing!)
// ============================================================================
export async function analyzeStandaloneMultiAvSandbox(params: {
  ioc: string;
  iocType: IOCType;
  lang: Language;
  forceRefresh?: boolean;
  isBenignRiot?: boolean;
}): Promise<AnalyzerResult> {
  const t0 = Date.now();
  const { ioc, iocType, lang, forceRefresh = false } = params;

  if (iocType === 'cve' || iocType === 'ipv6') {
    return makeStandaloneNA(
      'virustotal',
      'Multi-AV Sandbox (VT Link)',
      'Malware, Phishing & C2',
      tr(lang, 'Applicable to IPv4, Domain, URL, and File Hashes.', 'Berlaku untuk IPv4, Domain, URL, dan File Hash.')
    );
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

  const sandboxDetections: string[] = [];
  let associatedSamplesCount = 0;

  if (['md5', 'sha1', 'sha256'].includes(iocType)) {
    const { data } = await executeWithResilience<Record<string, unknown>>(`vt_sandbox_hash:${ioc}`, {
      forceRefresh,
      ttlMs: 60 * 60 * 1000,
      providers: [
        {
          name: 'Multi-AV Sandbox Plugins',
          run: () =>
            shieldedFetchJson(
              `https://otx.alienvault.com/api/v1/indicators/file/${encodeURIComponent(ioc)}/analysis`,
              { headers: { 'User-Agent': USER_AGENT }, timeoutMs: 4000, accept404Json: true }
            ),
        },
      ],
      fallbackValue: {},
    });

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
      `vt_sandbox_mal:${otxSection}:${lookupVal}`,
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

  const dt = Date.now() - t0;
  const effectiveSamples = params.isBenignRiot ? 0 : associatedSamplesCount;
  const avHits = params.isBenignRiot ? 0 : sandboxDetections.length;

  if (avHits >= 2 || effectiveSamples >= 5) {
    const score = Math.min(100, 68 + avHits * 10 + Math.min(20, effectiveSamples * 2));
    return {
      providerId: 'virustotal',
      providerName: 'Multi-AV Sandbox (VT Link)',
      category: 'Malware, Phishing & C2',
      status: 'malicious',
      verdictSummary: tr(
        lang,
        `MALWARE SANDBOX HIT: ${avHits} AV engine signature(s) & ${effectiveSamples} associated malware sample(s) detected.`,
        `DETEKSI SANDBOX MALWARE: ${avHits} tanda tangan engine AV & ${effectiveSamples} sampel malware terkait terdeteksi.`
      ),
      moduleScore: score,
      scoreContribution: Math.min(48, 28 + avHits * 8),
      latencyMs: dt,
      cached: false,
      failoverSource: 'Multi-AV Sandbox Plugins',
      metrics: [
        { label: 'Sandbox AV Hits', value: avHits, highlight: avHits > 0 ? 'danger' : 'neutral' },
        { label: 'Malware Samples', value: effectiveSamples, highlight: effectiveSamples > 0 ? 'danger' : 'neutral' },
      ],
      tags: ['sandbox-av-malicious'],
      links: [{ label: 'Inspect on VirusTotal', url: guiLink }],
      highlights: sandboxDetections.slice(0, 3),
      raw: { sandboxDetections, associatedSamplesCount: effectiveSamples },
    };
  }

  if (avHits === 1 || effectiveSamples > 0) {
    return {
      providerId: 'virustotal',
      providerName: 'Multi-AV Sandbox (VT Link)',
      category: 'Malware, Phishing & C2',
      status: 'suspicious',
      verdictSummary: tr(
        lang,
        `${avHits} AV signature(s) & ${effectiveSamples} linked malware sample(s) observed (click Inspect on VirusTotal for 92 commercial AV engines).`,
        `${avHits} tanda tangan AV & ${effectiveSamples} sampel malware terkait ditemukan (klik Inspect on VirusTotal untuk 92 engine AV komersial).`
      ),
      moduleScore: avHits > 0 ? 55 : 35,
      scoreContribution: avHits > 0 ? 18 : 10,
      latencyMs: dt,
      cached: false,
      failoverSource: 'Multi-AV Sandbox Plugins',
      metrics: [
        { label: 'Sandbox AV Hits', value: avHits, highlight: avHits > 0 ? 'warning' : 'neutral' },
        { label: 'Malware Samples', value: effectiveSamples, highlight: effectiveSamples > 0 ? 'warning' : 'neutral' },
      ],
      tags: ['associated-malware-samples'],
      links: [{ label: 'Inspect on VirusTotal', url: guiLink }],
      highlights: sandboxDetections.slice(0, 3),
      raw: { sandboxDetections, associatedSamplesCount: effectiveSamples },
    };
  }

  return {
    providerId: 'virustotal',
    providerName: 'Multi-AV Sandbox (VT Link)',
    category: 'Malware, Phishing & C2',
    status: 'clean',
    verdictSummary: tr(
      lang,
      '0 keyless sandbox AV signatures or linked malware PE samples observed (use link to cross-check 92 VirusTotal engines).',
      '0 tanda tangan AV sandbox keyless maupun sampel PE malware terkait (gunakan tautan untuk cek silang 92 engine VirusTotal).'
    ),
    moduleScore: 0,
    scoreContribution: 0,
    latencyMs: dt,
    cached: false,
    failoverSource: 'Multi-AV Sandbox Plugins',
    metrics: [
      { label: 'Sandbox AV Hits', value: 0, highlight: 'success' },
      { label: 'Malware Samples', value: 0, highlight: 'success' },
    ],
    tags: [],
    links: [{ label: 'Inspect on VirusTotal', url: guiLink }],
    highlights: [],
    raw: { sandboxDetections: [], associatedSamplesCount: 0 },
  };
}
