import { InvestigationReport } from '../shared/types';

function pseudoUuidFromText(text: string): string {
  let h1 = 0xdeadbeef ^ text.length;
  let h2 = 0x41c6ce57 ^ text.length;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const p1 = (h1 >>> 0).toString(16).padStart(8, '0');
  const p2 = (h2 >>> 0).toString(16).padStart(8, '0');
  return `${p1}-${p2.slice(0, 4)}-4${p2.slice(5, 8)}-8${p1.slice(1, 4)}-${p1}${p2.slice(0, 4)}`;
}

export function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8;') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function downloadStixBundleClient(report: InvestigationReport) {
  const now = report.createdAt || new Date().toISOString();
  const indicatorId = `indicator--${report.id}`;
  const identityId = 'identity--threatnexus-enterprise-ti-v3';

  let pattern = `[ipv4-addr:value = '${report.ioc}']`;
  if (report.iocType === 'ipv6') pattern = `[ipv6-addr:value = '${report.ioc}']`;
  else if (report.iocType === 'domain') pattern = `[domain-name:value = '${report.ioc}']`;
  else if (report.iocType === 'url') pattern = `[url:value = '${report.ioc}']`;
  else if (report.iocType === 'md5') pattern = `[file:hashes.MD5 = '${report.ioc}']`;
  else if (report.iocType === 'sha1') pattern = `[file:hashes.'SHA-1' = '${report.ioc}']`;
  else if (report.iocType === 'sha256') pattern = `[file:hashes.'SHA-256' = '${report.ioc}']`;
  else if (report.iocType === 'cve') pattern = `[vulnerability:name = '${report.ioc}']`;

  const objects: Record<string, unknown>[] = [
    {
      type: 'identity',
      spec_version: '2.1',
      id: identityId,
      created: now,
      modified: now,
      name: 'ThreatNexus Enterprise Threat Intelligence Platform',
      identity_class: 'system',
    },
    {
      type: 'indicator',
      spec_version: '2.1',
      id: indicatorId,
      created_by_ref: identityId,
      created: now,
      modified: now,
      name: `${report.iocType.toUpperCase()}: ${report.ioc} (${report.verdict})`,
      description: report.executiveSummary,
      indicator_types:
        report.verdict === 'CRITICAL' || report.verdict === 'MALICIOUS'
          ? ['malicious-activity']
          : report.verdict === 'SUSPICIOUS'
          ? ['anomalous-activity']
          : ['benign'],
      pattern,
      pattern_type: 'stix',
      valid_from: now,
      labels: report.tags,
      x_threatnexus_risk_score: report.riskScore,
      x_threatnexus_verdict: report.verdict,
      x_threatnexus_tlp: report.tlp,
    },
  ];

  for (const fam of report.malwareFamilies) {
    const malId = `malware--${pseudoUuidFromText(fam)}`;
    objects.push({
      type: 'malware',
      spec_version: '2.1',
      id: malId,
      created: now,
      modified: now,
      name: fam,
      is_family: true,
    });
  }

  for (const vuln of report.vulnerabilities) {
    const vId = `vulnerability--${pseudoUuidFromText(vuln.cveId)}`;
    objects.push({
      type: 'vulnerability',
      spec_version: '2.1',
      id: vId,
      created: now,
      modified: now,
      name: vuln.cveId,
      description: vuln.summary,
      external_references: [
        {
          source_name: 'cve',
          external_id: vuln.cveId,
          url: `https://nvd.nist.gov/vuln/detail/${vuln.cveId}`,
        },
      ],
    });
  }

  downloadTextFile(
    `threatnexus-stix21-${report.iocType}-${report.id.slice(0, 8)}.json`,
    JSON.stringify({ type: 'bundle', id: `bundle--${report.id}`, objects }, null, 2),
    'application/json;charset=utf-8;'
  );
}

export function downloadMarkdownReportClient(report: InvestigationReport) {
  const lines: string[] = [
    `# THREATNEXUS // Threat Intelligence Investigation Report`,
    ``,
    `| Field | Value |`,
    `| :--- | :--- |`,
    `| **Indicator (Defanged)** | \`${report.defangedIoc}\` |`,
    `| **Artifact Type** | \`${report.iocType.toUpperCase()}\` |`,
    `| **Verdict** | **${report.verdict}** |`,
    `| **Risk Score** | **${report.riskScore} / 100** |`,
    `| **TLP Classification** | \`${report.tlp}\` |`,
    `| **Analyzed At** | ${report.createdAt} (${report.durationMs} ms) |`,
    ``,
    `## 1. Executive Assessment`,
    report.executiveSummary,
    ``,
  ];

  if (report.riskFactors.length > 0) {
    lines.push(`## 2. Threat Score Attribution`);
    for (const rf of report.riskFactors) {
      const sign = rf.points > 0 ? `+${rf.points}` : `${rf.points}`;
      lines.push(`- **[${sign} pts] ${rf.source}**: ${rf.detail}`);
    }
    lines.push(``);
  }

  if (report.responsePlaybook.luceneQueries.length > 0) {
    lines.push(`## 3. Apache Lucene Threat Hunting Queries`);
    for (const lq of report.responsePlaybook.luceneQueries) {
      lines.push(`### ${lq.title} (${lq.targetLogSource})`, '```lucene', lq.query, '```', '');
    }
  }

  lines.push(`## 4. Sigma Detection Rule`, '```yaml', report.responsePlaybook.sigmaRuleYaml, '```', '');

  if (report.mitreAttack.length > 0) {
    lines.push(`## 5. MITRE ATT&CK Correlation`);
    for (const m of report.mitreAttack) {
      lines.push(`- **${m.techniqueId} — ${m.name}** (*${m.tactic}*): ${m.reason}`);
    }
    lines.push(``);
  }

  lines.push(`## 6. Module Telemetry`);
  for (const a of report.analyzers) {
    lines.push(`- **${a.providerName}** [\`${a.status.toUpperCase()}\`]: ${a.verdictSummary}`);
  }

  downloadTextFile(
    `threatnexus-report-${report.iocType}-${report.id.slice(0, 8)}.md`,
    lines.join('\n'),
    'text/markdown;charset=utf-8;'
  );
}
