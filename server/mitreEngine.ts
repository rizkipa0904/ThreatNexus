import {
  CorrelatedVulnerability,
  InfrastructureSummary,
  IOCType,
  Language,
  MitreMapping,
} from '../shared/types';

export interface MitreContext {
  ioc: string;
  iocType: IOCType;
  lang: Language;
  tags: string[];
  malwareFamilies: string[];
  infra: InfrastructureSummary;
  vulnerabilities: CorrelatedVulnerability[];
  isScanner: boolean;
  isBruteforce: boolean;
  isPhishing: boolean;
  isC2: boolean;
  isRansomware: boolean;
  isMalwareDistribution: boolean;
  explicitAttackIds: string[];
}

interface CatalogItem {
  name: string;
  tactic: string;
  tacticId: string;
  tipId: string;
  tipEn: string;
}

const KNOWN_TECHNIQUE_CATALOG: Record<string, CatalogItem> = {
  T1595: {
    name: 'Active Scanning',
    tactic: 'Reconnaissance',
    tacticId: 'TA0043',
    tipId: 'Pantau lonjakan koneksi SYN/UDP ke banyak port dari satu IP eksternal pada perimeter firewall/IDS.',
    tipEn: 'Monitor anomalous SYN/UDP connection bursts across multiple ports from a single external IP on perimeter firewalls/IDS.',
  },
  'T1595.002': {
    name: 'Active Scanning: Vulnerability Scanning',
    tactic: 'Reconnaissance',
    tacticId: 'TA0043',
    tipId: 'Inspeksi User-Agent scanner (Nuclei, Masscan, ZGrab) dan blokir IP sumber yang melakukan enumerasi CVE.',
    tipEn: 'Inspect scanner User-Agents (Nuclei, Masscan, ZGrab) and block source IPs enumerating public CVE endpoints.',
  },
  T1190: {
    name: 'Exploit Public-Facing Application',
    tactic: 'Initial Access',
    tacticId: 'TA0001',
    tipId: 'Segera patch CVE publik terutama yang masuk katalog CISA KEV atau skor EPSS tinggi; aktifkan virtual patching WAF.',
    tipEn: 'Immediately patch public CVEs—especially CISA KEV or high-EPSS vulnerabilities—and enforce WAF virtual patching.',
  },
  'T1566.002': {
    name: 'Phishing: Spearphishing Link',
    tactic: 'Initial Access',
    tacticId: 'TA0001',
    tipId: 'Blokir URL/domain phishing di Secure Email Gateway & DNS Sinkhole; audit log klik user pada proxy/EDR.',
    tipEn: 'Block phishing URLs/domains in Secure Email Gateways & DNS Sinkholes; audit user click logs in proxy/EDR telemetry.',
  },
  T1204: {
    name: 'User Execution: Malicious File / Link',
    tactic: 'Execution',
    tacticId: 'TA0002',
    tipId: 'Periksa EDR process creation dari folder Downloads/Temp yang berkorespondensi dengan hash payload ini.',
    tipEn: 'Hunt EDR process creation events originating from Downloads/Temp matching this payload hash.',
  },
  T1110: {
    name: 'Brute Force',
    tactic: 'Credential Access',
    tacticId: 'TA0006',
    tipId: 'Terapkan MFA, account lockout/Fail2Ban, dan pantau kegagalan login berulang (Event ID 4625 / sshd).',
    tipEn: 'Enforce MFA, account lockout/Fail2Ban, and alert on repeated authentication failures (Event ID 4625 / sshd).',
  },
  T1555: {
    name: 'Credentials from Password Stores (Infostealer)',
    tactic: 'Credential Access',
    tacticId: 'TA0006',
    tipId: 'Jika terindikasi keluarga Stealer (RedLine/Lumma/Raccoon), segera cabut session cookies & rotasi kredensial.',
    tipEn: 'If affiliated with Infostealers (RedLine/Lumma/Raccoon), revoke active session tokens and rotate user credentials immediately.',
  },
  'T1071.001': {
    name: 'Application Layer Protocol: Web Protocols (C2)',
    tactic: 'Command and Control',
    tacticId: 'TA0011',
    tipId: 'Analisis pola beaconing HTTP/HTTPS periodik, JA3/JARM anomali, dan koneksi outbound non-browser.',
    tipEn: 'Analyze periodic HTTP/HTTPS beaconing, anomalous JA3/JARM fingerprints, and non-browser outbound connections.',
  },
  'T1090.003': {
    name: 'Proxy: Multi-hop Proxy / Tor Network',
    tactic: 'Command and Control',
    tacticId: 'TA0011',
    tipId: 'Blokir komunikasi dari/ke Tor exit nodes pada sistem produksi apabila tidak dibutuhkan operasional bisnis.',
    tipEn: 'Block inbound/outbound traffic involving Tor exit nodes on production assets unless explicitly required.',
  },
  T1219: {
    name: 'Remote Access Software / RAT',
    tactic: 'Command and Control',
    tacticId: 'TA0011',
    tipId: 'Audit penggunaan RAT atau remote management tools tidak resmi di seluruh endpoint.',
    tipEn: 'Audit and block unauthorized Remote Access Trojans (RATs) and unapproved RMM tools across endpoints.',
  },
  'T1021.001': {
    name: 'Remote Services: Remote Desktop Protocol (RDP)',
    tactic: 'Lateral Movement',
    tacticId: 'TA0008',
    tipId: 'Jangan mengekspos port 3389 langsung ke internet publik; wajibkan akses melalui VPN/ZTNA.',
    tipEn: 'Never expose TCP/3389 directly to the public internet; restrict RDP strictly behind VPN/ZTNA.',
  },
  'T1021.004': {
    name: 'Remote Services: SSH',
    tactic: 'Lateral Movement',
    tacticId: 'TA0008',
    tipId: 'Nonaktifkan autentikasi password SSH (wajibkan SSH key) dan batasi akses port 22 dengan IP allowlist.',
    tipEn: 'Disable SSH password authentication in favor of SSH keys and restrict TCP/22 via IP allowlists.',
  },
  'T1583.001': {
    name: 'Acquire Infrastructure: Domains',
    tactic: 'Resource Development',
    tacticId: 'TA0042',
    tipId: 'Waspadai Newly Registered Domains (NRD < 30 hari) sebagai infrastruktur staging phishing atau C2.',
    tipEn: 'Monitor and restrict Newly Registered Domains (NRD < 30 days) frequently used for phishing and C2 staging.',
  },
  T1105: {
    name: 'Ingress Tool Transfer',
    tactic: 'Command and Control',
    tacticId: 'TA0011',
    tipId: 'Deteksi eksekusi curl, wget, certutil, atau Invoke-WebRequest yang mengunduh payload dari host eksternal.',
    tipEn: 'Detect curl, wget, certutil, or Invoke-WebRequest downloading binary payloads from external hosts.',
  },
  T1486: {
    name: 'Data Encrypted for Impact (Ransomware)',
    tactic: 'Impact',
    tacticId: 'TA0040',
    tipId: 'Isolasi host segera, verifikasi backup offline immutable, dan blokir seluruh IOC terkait di EDR & Firewall.',
    tipEn: 'Isolate affected hosts immediately, verify immutable offline backups, and block all related IOCs across EDR & Firewall.',
  },
  'T1587.003': {
    name: 'Develop Capabilities: Digital Certificates',
    tactic: 'Resource Development',
    tacticId: 'TA0042',
    tipId: 'Blokir fingerprint SHA1 sertifikat TLS berbahaya pada proxy/NGFW TLS inspection & buru koneksi C2 ber-sertifikat serupa.',
    tipEn: 'Block malicious TLS certificate SHA1 fingerprints in NGFW/proxy TLS inspection and hunt sibling C2 hosts sharing the same cert.',
  },
  'T1573.002': {
    name: 'Encrypted Channel: Asymmetric Cryptography',
    tactic: 'Command and Control',
    tacticId: 'TA0011',
    tipId: 'Audit komunikasi HTTPS/TLS terenkripsi menggunakan sertifikat self-signed atau fingerprint SSLBL C2 pada log Zeek/Suricata.',
    tipEn: 'Audit encrypted HTTPS/TLS sessions presenting self-signed or SSLBL-flagged C2 certificates in Zeek/Suricata telemetry.',
  },
  'T1584.008': {
    name: 'Compromise Infrastructure: Network Devices / BGP',
    tactic: 'Resource Development',
    tacticId: 'TA0042',
    tipId: 'Verifikasi anomali rute BGP RPKI INVALID dengan penyedia upstream dan terapkan filtering RPKI ROV pada edge router.',
    tipEn: 'Investigate RPKI INVALID BGP announcements with upstream transit providers and enforce RPKI ROV drop policies on edge routers.',
  },
};

export function correlateMitreAttack(ctx: MitreContext): MitreMapping[] {
  const isEn = ctx.lang === 'en';
  const results: MitreMapping[] = [];
  const added = new Set<string>();

  const pushMapping = (
    id: string,
    confidence: 'High' | 'Medium' | 'Low',
    reasonId: string,
    reasonEn: string,
    source: string
  ) => {
    if (added.has(id)) return;
    const cat = KNOWN_TECHNIQUE_CATALOG[id] || KNOWN_TECHNIQUE_CATALOG[id.split('.')[0]];
    added.add(id);
    results.push({
      techniqueId: id,
      name: cat?.name || `MITRE Technique ${id}`,
      tactic: cat?.tactic || 'Enterprise ATT&CK',
      tacticId: cat?.tacticId || 'TA0000',
      confidence,
      reason: isEn ? reasonEn : reasonId,
      source,
      url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`,
      detectionTip: isEn
        ? cat?.tipEn || 'Review SIEM/EDR detection rules mapped to this MITRE ATT&CK technique.'
        : cat?.tipId || 'Tinjau aturan deteksi SIEM/EDR yang memetakan teknik MITRE ATT&CK ini.',
    });
  };

  for (const rawId of ctx.explicitAttackIds) {
    const cleanId = rawId.trim().toUpperCase();
    if (!/^T\d{4}(\.\d{3})?$/.test(cleanId)) continue;
    pushMapping(
      cleanId,
      'High',
      'Disebutkan secara eksplisit dalam laporan intelijen ancaman komunitas (OTX Pulse).',
      'Explicitly attributed in community threat intelligence reports (AlienVault OTX Pulse).',
      'AlienVault OTX'
    );
  }

  const kevVulns = ctx.vulnerabilities.filter((v) => v.inCisaKev);
  if (kevVulns.length > 0) {
    const sample = kevVulns.slice(0, 3).map((v) => v.cveId).join(', ');
    pushMapping(
      'T1190',
      'High',
      `Terdapat ${kevVulns.length} kerentanan aktif dalam katalog CISA KEV (${sample}) yang terbukti dieksploitasi di dunia nyata.`,
      `Correlated with ${kevVulns.length} active CISA KEV vulnerability(ies) (${sample}) confirmed exploited in the wild.`,
      'CISA KEV + Shodan/CIRCL'
    );
  } else if (ctx.vulnerabilities.length > 0) {
    const sample = ctx.vulnerabilities.slice(0, 3).map((v) => v.cveId).join(', ');
    pushMapping(
      'T1190',
      'Medium',
      `Host/indikator berasosiasi dengan ${ctx.vulnerabilities.length} CVE publik (${sample}).`,
      `Target exposes or references ${ctx.vulnerabilities.length} public CVE(s) (${sample}).`,
      'Shodan InternetDB / CIRCL'
    );
  }

  if (ctx.isScanner) {
    pushMapping(
      'T1595.002',
      'High',
      'Terdeteksi melakukan pemindaian massal internet / enumerasi kerentanan berdasarkan telemetri reputasi.',
      'Observed performing internet-wide mass scanning / vulnerability enumeration across reputation feeds.',
      'GreyNoise / IPsum / Shodan'
    );
  }

  if (ctx.isBruteforce) {
    pushMapping(
      'T1110',
      'High',
      'Terindikasi melakukan serangan brute-force / credential stuffing pada layanan autentikasi.',
      'Flagged for brute-force / credential stuffing abuse against exposed authentication services.',
      'DNSBL / Blocklists / OTX'
    );
  }

  if (ctx.isC2) {
    const fams = ctx.malwareFamilies.length ? ` (${ctx.malwareFamilies.slice(0, 3).join(', ')})` : '';
    pushMapping(
      'T1071.001',
      'High',
      `Teridentifikasi sebagai infrastruktur Command & Control (C2)${fams}.`,
      `Identified as active or historical Command & Control (C2) infrastructure${fams}.`,
      'Feodo Tracker / DroneBL / OTX'
    );
  }

  if (ctx.isMalwareDistribution) {
    pushMapping(
      'T1105',
      'High',
      'Indikator terdeteksi mendistribusikan atau berasosiasi dengan payload malware berbahaya.',
      'Indicator is associated with malicious payload delivery or known malware artifacts.',
      'Team Cymru MHR / URLScan / OTX'
    );
  }

  if (ctx.isPhishing) {
    pushMapping(
      'T1566.002',
      'High',
      'Terdeteksi aktif dalam kampanye phishing / pencurian kredensial.',
      'Detected in active phishing / credential harvesting campaigns.',
      'OpenPhish / URLScan / OTX'
    );
  }

  const combinedLower = [...ctx.malwareFamilies, ...ctx.tags].join(' ').toLowerCase();
  const stealerHit = [
    'redline',
    'lumma',
    'raccoon',
    'vidar',
    'stealc',
    'agenttesla',
    'formbook',
    'stealer',
  ].find((k) => combinedLower.includes(k));
  if (stealerHit) {
    pushMapping(
      'T1555',
      'High',
      `Berafiliasi dengan keluarga malware Infostealer (${stealerHit}).`,
      `Affiliated with credential-harvesting Infostealer malware (${stealerHit}).`,
      'OTX / Threat Correlation'
    );
  }

  const ratHit = [
    'asyncrat',
    'remcos',
    'njrat',
    'quasar',
    'cobaltstrike',
    'cobalt strike',
    'sliver',
    'metasploit',
  ].find((k) => combinedLower.includes(k));
  if (ratHit) {
    pushMapping(
      'T1219',
      'High',
      `Terkait kerangka kerja Remote Access Trojan / Post-Exploitation (${ratHit}).`,
      `Linked to Remote Access Trojan / Post-Exploitation framework (${ratHit}).`,
      'Threat Intelligence Correlation'
    );
  }

  if (ctx.infra.isTor || ctx.tags.some((t) => t.toLowerCase().includes('tor'))) {
    pushMapping(
      'T1090.003',
      'High',
      'Alamat IP beroperasi sebagai node jaringan anonimisasi Tor (Official Tor Exit List).',
      'IP address operates as an active Tor anonymization exit/relay node.',
      'Tor Project / Shodan'
    );
  }

  if (
    typeof ctx.infra.domainAgeDays === 'number' &&
    ctx.infra.domainAgeDays >= 0 &&
    ctx.infra.domainAgeDays <= 30
  ) {
    pushMapping(
      'T1583.001',
      'Medium',
      `Domain baru didaftarkan ${ctx.infra.domainAgeDays} hari lalu (Newly Registered Domain).`,
      `Domain was registered just ${ctx.infra.domainAgeDays} days ago (Newly Registered Domain).`,
      'RDAP WHOIS Registry'
    );
  }

  if (ctx.infra.openPorts.includes(3389)) {
    pushMapping(
      'T1021.001',
      'Medium',
      'Port 3389 (RDP) terbuka ke publik dan berisiko tinggi menjadi vektor lateral movement.',
      'TCP/3389 (RDP) is publicly exposed, posing high initial access and lateral movement risk.',
      'Shodan InternetDB'
    );
  }

  if (ctx.infra.openPorts.includes(22) && (ctx.isScanner || ctx.isBruteforce || ctx.isC2)) {
    pushMapping(
      'T1021.004',
      'Medium',
      'Port 22 (SSH) terbuka pada host dengan sinyal aktivitas mencurigakan/C2.',
      'TCP/22 (SSH) exposed on host exhibiting suspicious/C2 telemetry.',
      'Shodan InternetDB'
    );
  }

  const kevRansom = ctx.vulnerabilities.some(
    (v) => v.kevRansomwareUse?.toLowerCase() === 'known'
  );
  if (ctx.isRansomware || kevRansom) {
    pushMapping(
      'T1486',
      'High',
      kevRansom
        ? 'Terkait CVE yang dikonfirmasi CISA aktif digunakan dalam operasi Ransomware.'
        : 'Berafiliasi dengan keluarga atau kampanye Ransomware.',
      kevRansom
        ? 'Associated with a CVE confirmed by CISA to be actively used in Ransomware operations.'
        : 'Affiliated with known Ransomware family or campaign telemetry.',
      kevRansom ? 'CISA KEV' : 'Threat Feeds'
    );
  }

  if (
    ['md5', 'sha1', 'sha256'].includes(ctx.iocType) &&
    (ctx.malwareFamilies.length > 0 || ctx.isMalwareDistribution)
  ) {
    pushMapping(
      'T1204',
      'Medium',
      'Artefak file hash berbahaya yang menargetkan eksekusi pada endpoint.',
      'Malicious file hash artifact targeting endpoint user/process execution.',
      'Team Cymru MHR / OTX'
    );
  }

  if (ctx.infra.tlsSslblMatch || ctx.tags.includes('sslbl-cert-sha1') || ctx.tags.includes('c2-framework-cert')) {
    pushMapping(
      'T1587.003',
      'High',
      'Sertifikat X.509 TLS cocok dengan blacklist C2 abuse.ch SSLBL atau pola framework C2.',
      'Live X.509 TLS certificate matches abuse.ch SSLBL C2 blacklist or default C2 framework signature.',
      'abuse.ch SSLBL SHA1 Forensics'
    );
    pushMapping(
      'T1573.002',
      'High',
      'Menggunakan kanal komunikasi C2 terenkripsi TLS dengan sertifikat berbahaya terverifikasi.',
      'Uses encrypted TLS Command & Control channel backed by a flagged malicious digital certificate.',
      'abuse.ch SSLBL SHA1 Forensics'
    );
  }

  if (ctx.infra.rpkiStatus === 'invalid') {
    pushMapping(
      'T1584.008',
      'High',
      'Status RPKI Route Origin Validation adalah INVALID — indikasi pembajakan rute BGP atau pengumuman ASN tidak sah.',
      'RPKI Route Origin Validation returned INVALID — strong indicator of BGP prefix hijacking or unauthorized ASN origin.',
      'RIPE Stat RPKI ROV'
    );
  }

  return results;
}
