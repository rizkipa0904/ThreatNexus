import {
  CorrelatedVulnerability,
  InfrastructureSummary,
  IOCType,
  Language,
  LuceneHuntingQuery,
  MitreMapping,
  ResponsePlaybook,
  VerdictLevel,
} from '../shared/types';

const tr = (lang: Language, en: string, id: string) => (lang === 'id' ? id : en);

function escapeLuceneRegex(str: string): string {
  return str.replace(/[.\\+?^${}()|[\]\\/]/g, '\\$&');
}

export function buildDetectionAndResponsePlaybook(params: {
  id: string;
  ioc: string;
  iocType: IOCType;
  lang: Language;
  verdict: VerdictLevel;
  infra: InfrastructureSummary;
  vulns: CorrelatedVulnerability[];
  mitre: MitreMapping[];
  malwareFamilies: string[];
}): ResponsePlaybook {
  const { id, ioc, iocType, lang, verdict, infra, vulns, mitre, malwareFamilies } = params;

  const actions: string[] = [];
  if (verdict === 'BENIGN') {
    actions.push(
      tr(
        lang,
        'Classify alerts referencing this indicator as Benign / Expected Infrastructure to eliminate false-positive triage.',
        'Klasifikasikan alert terkait indikator ini sebagai Benign / Infrastruktur Resmi untuk mencegah false positive.'
      )
    );
    actions.push(
      tr(
        lang,
        'Exclude core public DNS/CDN resolvers from automated SOAR perimeter blocklists.',
        'Kecualikan resolver DNS/CDN publik resmi dari daftar blokir otomatis SOAR/Firewall.'
      )
    );
  } else if (verdict === 'CRITICAL' || verdict === 'MALICIOUS') {
    actions.push(
      tr(
        lang,
        'Enforce immediate perimeter block across Next-Gen Firewall, DNS Sinkhole, SWG Proxy, and EDR IOC Prevention.',
        'Terapkan pemblokiran segera pada Next-Gen Firewall, DNS Sinkhole, Proxy SWG, dan pencegahan IOC di EDR.'
      )
    );
    actions.push(
      tr(
        lang,
        'Run the Apache Lucene & SIEM hunting queries below across 30–90 days of historical telemetry to identify patient-zero hosts.',
        'Jalankan kueri hunting Apache Lucene & SIEM di bawah pada log historis 30–90 hari untuk mendeteksi host terdampak.'
      )
    );
    if (vulns.some((v) => v.inCisaKev)) {
      actions.push(
        tr(
          lang,
          'Priority P0 Emergency Remediation: Patch active CISA KEV vulnerabilities immediately or deploy WAF virtual patches.',
          'Prioritas Darurat P0: Segera tambal kerentanan aktif CISA KEV atau terapkan virtual patching pada WAF.'
        )
      );
    }
  } else if (verdict === 'SUSPICIOUS') {
    actions.push(
      tr(
        lang,
        'Deploy the generated Sigma & Suricata rules in Alert/Monitor mode and inspect initiating endpoint process trees.',
        'Terapkan aturan Sigma & Suricata dalam mode Alert/Monitor serta periksa pohon proses pada endpoint.'
      )
    );
  } else {
    actions.push(
      tr(
        lang,
        'No immediate containment required; retain telemetry baseline or run proactive Lucene hunts if correlated with an active case.',
        'Tidak diperlukan tindakan blokir saat ini; gunakan kueri Lucene secara proaktif bila terkait tiket insiden aktif.'
      )
    );
  }

  // ==========================================================================
  // 1. APACHE LUCENE THREAT HUNTING QUERIES (OpenSearch / Elasticsearch / Graylog / Kibana / QRadar)
  // ==========================================================================
  const luceneQueries: LuceneHuntingQuery[] = [];
  const ipTarget = iocType === 'ipv4' || iocType === 'ipv6' ? ioc : infra.primaryIp;
  const hostTarget =
    iocType === 'domain'
      ? ioc
      : iocType === 'url'
      ? new URL(ioc).hostname
      : infra.hostnames[0];

  if (ipTarget) {
    const portClause =
      infra.openPorts.length > 0
        ? ` AND destination.port:(${infra.openPorts.slice(0, 6).join(' OR ')})`
        : '';

    luceneQueries.push(
      {
        id: 'lucene-netflow',
        title: tr(lang, 'Perimeter Firewall & NetFlow Hunt', 'Hunting Firewall Perimeter & NetFlow'),
        targetLogSource: 'ECS Network / Firewall / Zeek conn.log / Graylog',
        description: tr(
          lang,
          'Hunts bidirectional inbound/outbound sessions involving the target IP excluding blocked drops.',
          'Mencari sesi jaringan dua arah ke/dari IP target yang berhasil menembus firewall.'
        ),
        query: `(source.ip:"${ipTarget}" OR destination.ip:"${ipTarget}" OR client.ip:"${ipTarget}" OR server.ip:"${ipTarget}" OR src_ip:"${ipTarget}" OR dst_ip:"${ipTarget}") AND NOT event.action:("deny" OR "drop" OR "blocked")`,
      },
      {
        id: 'lucene-beaconing',
        title: tr(
          lang,
          'Outbound C2 Beaconing & Exposed Service Ports',
          'Deteksi Beaconing C2 Outbound & Port Layanan'
        ),
        targetLogSource: 'Sysmon EventID 3 / EDR Network / Proxy',
        description: tr(
          lang,
          'Targets endpoint-initiated outbound connections to discovered open ports on the suspect host.',
          'Menargetkan koneksi keluar dari endpoint ke port terbuka pada host mencurigakan.'
        ),
        query: `destination.ip:"${ipTarget}"${portClause} AND network.direction:("outbound" OR "egress") AND _exists_:process.executable`,
      }
    );
  }

  if (hostTarget) {
    const escapedHost = escapeLuceneRegex(hostTarget);
    luceneQueries.push(
      {
        id: 'lucene-dns-ct',
        title: tr(
          lang,
          'DNS Resolution & Subdomain Wildcard Hunt',
          'Hunting Resolusi DNS & Wildcard Subdomain'
        ),
        targetLogSource: 'Zeek dns.log / BIND / CoreDNS / Sysmon EventID 22',
        description: tr(
          lang,
          'Matches root domain and any wildcard subdomain queries across DNS resolvers.',
          'Mencocokkan kueri domain utama maupun seluruh subdomain wildcard pada log DNS.'
        ),
        query: `(dns.question.name:"${hostTarget}" OR dns.question.name:*.${hostTarget} OR query:"${hostTarget}") AND NOT dns.response_code:"NXDOMAIN"`,
      },
      {
        id: 'lucene-http-tls',
        title: tr(
          lang,
          'HTTP Proxy, User-Agent & TLS SNI Inspection',
          'Inspeksi Proxy HTTP, User-Agent & TLS SNI'
        ),
        targetLogSource: 'Squid / Zscaler / Suricata HTTP & TLS / Nginx',
        description: tr(
          lang,
          'Uses Lucene regex & field matching across URL, HTTP Host header, and TLS SNI.',
          'Menggunakan regex & pencocokan field Lucene pada URL, header Host HTTP, dan TLS SNI.'
        ),
        query: `(url.domain:"${hostTarget}" OR http.request.headers.host:"${hostTarget}" OR tls.client.server_name:"${hostTarget}" OR url.full:/.*${escapedHost}.*/) AND NOT user_agent.original:(*bot* OR *healthcheck*)`,
      }
    );
  }

  if (['md5', 'sha1', 'sha256'].includes(iocType)) {
    luceneQueries.push(
      {
        id: 'lucene-edr-hash',
        title: tr(
          lang,
          'Endpoint Process Execution & File Creation Hunt',
          'Hunting Eksekusi Proses & Pembuatan File Endpoint'
        ),
        targetLogSource: 'Sysmon EventID 1, 7, 11 / Elastic Defend / Wazuh',
        description: tr(
          lang,
          'Searches process hashes, loaded DLL hashes, and disk write events across endpoints.',
          'Mencari kecocokan hash pada eksekusi proses, pemuatan DLL, dan penulisan file.'
        ),
        query: `(file.hash.${iocType}:"${ioc}" OR process.hash.${iocType}:"${ioc}" OR dll.hash.${iocType}:"${ioc}" OR hashes:*${ioc}*)`,
      },
      {
        id: 'lucene-delivery-chain',
        title: tr(
          lang,
          'Dropper Delivery & Suspicious Parent Process',
          'Rantai Pengiriman Dropper & Parent Process Mencurigakan'
        ),
        targetLogSource: 'EDR Process Telemetry',
        description: tr(
          lang,
          'Correlates the artifact hash with common living-off-the-land (LOLBin) execution parents.',
          'Mengkorelasikan hash artefak dengan parent process LOLBin (PowerShell, cmd, curl, wscript).'
        ),
        query: `(process.hash.${iocType}:"${ioc}" OR file.hash.${iocType}:"${ioc}") AND process.parent.name:("powershell.exe" OR "pwsh.exe" OR "cmd.exe" OR "wscript.exe" OR "mshta.exe" OR "rundll32.exe" OR "bash" OR "curl")`,
      }
    );
  }

  if (infra.tlsSha1) {
    luceneQueries.push({
      id: 'lucene-tls-cert-sha1',
      title: tr(
        lang,
        'TLS X.509 Certificate SHA1 Pivot Hunt',
        'Hunting Pivot Sertifikat TLS X.509 SHA1'
      ),
      targetLogSource: 'Zeek ssl.log / Suricata TLS / NGFW TLS Inspection',
      description: tr(
        lang,
        'Hunts sibling C2 or shared infrastructure presenting the exact same X.509 certificate thumbprint.',
        'Memburu server C2 atau infrastruktur lain yang menggunakan thumbprint sertifikat X.509 identik.'
      ),
      query: `(tls.server.hash.sha1:"${infra.tlsSha1}" OR x509.fingerprint.sha1:"${infra.tlsSha1}" OR ssl.cert_sha1:"${infra.tlsSha1}")`,
    });
  }

  if (iocType === 'cve' || vulns.length > 0) {
    const cveTerms = (iocType === 'cve' ? [ioc] : vulns.slice(0, 5).map((v) => v.cveId))
      .map((c) => `"${c}"`)
      .join(' OR ');
    luceneQueries.push({
      id: 'lucene-vuln-exploit',
      title: tr(
        lang,
        'Vulnerability Scanner & WAF Exploit Alert Hunt',
        'Hunting Eksploitasi WAF/IDS & Pemindai Kerentanan'
      ),
      targetLogSource: 'Suricata / ModSecurity WAF / Tenable / Wazuh Vuln',
      description: tr(
        lang,
        'Identifies vulnerability inventory hits or active IPS/WAF exploit signatures referencing the CVE(s).',
        'Mengidentifikasi aset rentan atau pemicu tanda tangan eksploitasi WAF/IPS terkait CVE.'
      ),
      query: `(vulnerability.id:(${cveTerms}) OR rule.cve:(${cveTerms}) OR alert.signature:*${
        iocType === 'cve' ? ioc : vulns[0]?.cveId
      }*)`,
    });
  }

  // Multi-Pivot Infrastructure Correlation Lucene Query
  const pivotClauses: string[] = [];
  if (ipTarget) pivotClauses.push(`destination.ip:"${ipTarget}"`);
  for (const extraIp of infra.ipAddresses.slice(0, 3)) {
    if (extraIp !== ipTarget) pivotClauses.push(`destination.ip:"${extraIp}"`);
  }
  for (const sub of infra.subdomains.slice(0, 3)) {
    pivotClauses.push(`dns.question.name:"${sub}"`);
  }
  if (pivotClauses.length >= 2) {
    luceneQueries.push({
      id: 'lucene-infra-pivot',
      title: tr(
        lang,
        'Multi-Entity Infrastructure Pivot Hunt',
        'Hunting Pivot Infrastruktur Multi-Entitas'
      ),
      targetLogSource: 'Unified SIEM Index (All Telemetry)',
      description: tr(
        lang,
        'Simultaneously hunts the primary IOC plus all auto-pivoted IPs and CT subdomains in one Lucene expression.',
        'Mencari IOC utama beserta seluruh IP hasil resolusi dan subdomain CT secara serentak.'
      ),
      query: `(${pivotClauses.join(' OR ')}) AND @timestamp:[now-30d TO now]`,
    });
  }

  // ==========================================================================
  // 2. PRODUCTION SIGMA DETECTION RULE (.yml)
  // ==========================================================================
  const sigmaLevel =
    verdict === 'CRITICAL'
      ? 'critical'
      : verdict === 'MALICIOUS'
      ? 'high'
      : 'medium';
  const mitreTagsYaml = mitre
    .slice(0, 4)
    .map((m) => `  - attack.${m.tactic.toLowerCase().replace(/\s+/g, '_')}\n  - attack.${m.techniqueId.toLowerCase()}`)
    .join('\n');

  let sigmaLogsource = `category: network_connection\n  product: any`;
  let sigmaSelection = `  selection:\n    DestinationIp: '${ipTarget || ioc}'`;

  if (iocType === 'domain') {
    sigmaLogsource = `category: dns_query\n  product: any`;
    sigmaSelection = `  selection:\n    QueryName|endswith:\n      - '${ioc}'\n      - '.${ioc}'`;
  } else if (iocType === 'url') {
    sigmaLogsource = `category: proxy\n  product: any`;
    sigmaSelection = `  selection:\n    c-uri|contains: '${ioc}'`;
  } else if (['md5', 'sha1', 'sha256'].includes(iocType)) {
    sigmaLogsource = `category: process_creation\n  product: windows`;
    sigmaSelection = `  selection:\n    Hashes|contains: '${ioc}'`;
  } else if (iocType === 'cve') {
    sigmaLogsource = `category: webserver\n  product: any`;
    sigmaSelection = `  selection:\n    cs-uri-query|contains: '${ioc}'`;
  }

  const sigmaRuleYaml = [
    `title: ThreatNexus Intelligence Match - ${iocType.toUpperCase()} ${ioc}`,
    `id: ${id}`,
    `status: experimental`,
    `description: Automated detection rule generated by ThreatNexus for ${ioc} (Verdict: ${verdict}).`,
    `author: ThreatNexus Detection Engineering Engine`,
    `date: ${new Date().toISOString().slice(0, 10).replace(/-/g, '/')}`,
    ...(mitreTagsYaml ? [`tags:\n${mitreTagsYaml}`] : []),
    `logsource:`,
    `  ${sigmaLogsource}`,
    `detection:`,
    sigmaSelection,
    `  condition: selection`,
    `falsepositives:`,
    `  - Legitimate administrative verification or authorized security scanning`,
    `level: ${sigmaLevel}`,
  ].join('\n');

  // ==========================================================================
  // 3. SURICATA / SNORT IDS RULE (.rules) & YARA RULE
  // ==========================================================================
  let suricataRule = '';
  const sid = 9100000 + Math.floor(Math.random() * 899999);
  if (ipTarget && (iocType === 'ipv4' || iocType === 'domain' || iocType === 'url')) {
    suricataRule = `alert ip $HOME_NET any -> ${ipTarget} any (msg:"THREATNEXUS [${verdict}] Outbound Traffic to Suspicious Host ${ioc}"; classtype:trojan-activity; sid:${sid}; rev:1;)`;
    if (hostTarget) {
      suricataRule += `\nalert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"THREATNEXUS [${verdict}] TLS SNI Match ${hostTarget}"; tls.sni; content:"${hostTarget}"; nocase; classtype:trojan-activity; sid:${sid + 1}; rev:1;)`;
    }
  } else if (hostTarget) {
    suricataRule = `alert dns $HOME_NET any -> any any (msg:"THREATNEXUS [${verdict}] DNS Lookup for ${hostTarget}"; dns.query; content:"${hostTarget}"; nocase; classtype:bad-unknown; sid:${sid}; rev:1;)`;
  } else {
    suricataRule = `# Artifact ${ioc} (${iocType.toUpperCase()}) — Deploy via EDR / File Integrity Monitoring or Suricata filestore md5/sha256 list.`;
  }

  let yaraRule: string | undefined;
  if (['md5', 'sha1', 'sha256'].includes(iocType)) {
    const famClean = (malwareFamilies[0] || 'SuspiciousArtifact').replace(/[^a-zA-Z0-9_]/g, '_');
    yaraRule = `import "hash"\n\nrule ThreatNexus_${famClean}_${ioc.slice(0, 8)} {\n  meta:\n    description = "ThreatNexus Hash Match for ${ioc}"\n    verdict = "${verdict}"\n    date = "${new Date().toISOString().slice(0, 10)}"\n  condition:\n    hash.${iocType}(0, filesize) == "${ioc.toLowerCase()}"\n}`;
  }

  // ==========================================================================
  // 4. FIREWALL & MULTI-SIEM QUERIES (KQL, SPL, Elastic KQL, Wazuh)
  // ==========================================================================
  const firewallRules: ResponsePlaybook['firewallRules'] = [];
  const siemQueries: ResponsePlaybook['siemQueries'] = [];

  if (ipTarget) {
    firewallRules.push(
      {
        platform: 'Linux nftables / iptables',
        command: `sudo iptables -I INPUT -s ${ipTarget} -j DROP && sudo iptables -I OUTPUT -d ${ipTarget} -j REJECT`,
      },
      {
        platform: 'MikroTik RouterOS CLI',
        command: `/ip firewall address-list add list=THREATNEXUS_BLOCK address=${ipTarget} comment="ThreatNexus Verdict: ${verdict}"`,
      },
      {
        platform: 'FortiGate FortiOS CLI',
        command: `config firewall address\n  edit "TI_BLOCK_${ipTarget}"\n    set subnet ${ipTarget} 255.255.255.255\n  next\nend`,
      },
      {
        platform: 'Cloudflare WAF Expression',
        command: `(ip.src eq ${ipTarget})`,
      }
    );
  }

  if (hostTarget) {
    firewallRules.push(
      {
        platform: 'Cloudflare Gateway / WAF',
        command: `(http.host eq "${hostTarget}" or ssl.sni eq "${hostTarget}")`,
      },
      {
        platform: 'Unbound / RPZ DNS Sinkhole',
        command: `local-zone: "${hostTarget}" always_nxdomain`,
      }
    );
  }

  if (iocType === 'ipv4' || iocType === 'ipv6') {
    siemQueries.push(
      {
        platform: 'Microsoft Sentinel / Defender (KQL)',
        query: `union CommonSecurityLog, DeviceNetworkEvents\n| where TimeGenerated > ago(30d)\n| where RemoteIP == "${ioc}" or DestinationIP == "${ioc}" or SourceIP == "${ioc}"\n| summarize Hits=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by DeviceName, InitiatingProcessFileName, RemotePort`,
      },
      {
        platform: 'Splunk Enterprise (SPL)',
        query: `index=* ("${ioc}") earliest=-30d@d | stats count min(_time) as first_seen max(_time) as last_seen values(dest_port) as ports by src_ip, dest_ip, sourcetype`,
      },
      {
        platform: 'Wazuh SIEM Rule Hunt',
        query: `data.srcip:"${ioc}" OR data.dstip:"${ioc}"`,
      }
    );
  } else if (hostTarget) {
    siemQueries.push(
      {
        platform: 'Microsoft Sentinel / Defender (KQL)',
        query: `union DnsEvents, DeviceNetworkEvents, CommonSecurityLog\n| where TimeGenerated > ago(30d)\n| where Name has "${hostTarget}" or RemoteUrl has "${hostTarget}"\n| summarize Hits=count() by Computer, ClientIP, RemoteUrl`,
      },
      {
        platform: 'Splunk Enterprise (SPL)',
        query: `index=* ("${hostTarget}") earliest=-30d@d | stats count values(query) values(url) by src_ip, user, sourcetype`,
      }
    );
  } else if (['md5', 'sha1', 'sha256'].includes(iocType)) {
    siemQueries.push({
      platform: 'Microsoft Defender for Endpoint (KQL)',
      query: `union DeviceFileEvents, DeviceProcessEvents\n| where TimeGenerated > ago(30d)\n| where SHA256 =~ "${ioc}" or SHA1 =~ "${ioc}" or MD5 =~ "${ioc}"\n| project TimeGenerated, DeviceName, FileName, FolderPath, InitiatingProcessCommandLine`,
    });
  } else if (iocType === 'cve') {
    siemQueries.push({
      platform: 'Microsoft Defender TVM (KQL)',
      query: `DeviceTvmSoftwareVulnerabilities\n| where CveId == "${ioc}"\n| summarize AffectedDevices=dcount(DeviceId), Devices=make_set(DeviceName, 25) by SoftwareVendor, SoftwareName`,
    });
  }

  return {
    recommendedActions: actions,
    luceneQueries,
    sigmaRuleYaml,
    suricataRule,
    yaraRule,
    firewallRules,
    siemQueries,
  };
}
