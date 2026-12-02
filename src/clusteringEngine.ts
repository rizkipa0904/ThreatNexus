/**
 * Diamond-Model Campaign & Infrastructure Clustering Engine (Client-Side, Zero DB)
 * Computes weighted forensic infrastructure/capability overlap across 2–6 InvestigationReports
 * from Browser IndexedDB, auto-discovers hidden clusters via connected components,
 * constructs unified multi-IOC bridge graphs, and synthesizes combined Detection Packs.
 */

import { InvestigationReport, Language } from '../shared/types';

export type SignalTier = 'smoking_gun' | 'strong' | 'moderate' | 'behavioral';

export interface SharedSignal {
  dimension: string;
  dimensionId: string;
  label: string;
  values: string[];
  weight: number;
  tier: SignalTier;
}

export interface PairwiseComparison {
  reportAId: string;
  reportBId: string;
  iocA: string;
  iocB: string;
  score: number; // 0 - 100
  strength: 'DEFINITIVE' | 'STRONG' | 'MODERATE' | 'WEAK' | 'NONE';
  signals: SharedSignal[];
}

export interface InfrastructureDiffRow {
  key: string;
  labelEn: string;
  labelId: string;
  category: 'infrastructure' | 'dns_tls' | 'threat';
  overlapStatus: 'ALL_MATCH' | 'PARTIAL_MATCH' | 'UNIQUE' | 'EMPTY';
  sharedTokens: string[];
  cells: {
    reportId: string;
    ioc: string;
    display: string;
    tokens: string[];
    isShared: boolean;
  }[];
}

export interface ClusterGraphNode {
  id: string;
  label: string;
  sublabel?: string;
  kind: 'ioc' | 'pivot_tls' | 'pivot_bgp' | 'pivot_asn' | 'pivot_ns' | 'pivot_registrar' | 'pivot_malware' | 'pivot_cve' | 'pivot_mitre' | 'pivot_port';
  risk: 'critical' | 'high' | 'medium' | 'info' | 'benign';
  reportId?: string;
  degree: number;
}

export interface ClusterGraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  weight: number;
}

export interface CampaignDetectionPack {
  clusterName: string;
  combinedLuceneQuery: string;
  combinedSigmaYaml: string;
  firewallRules: { platform: string; command: string }[];
  stixBundleJson: string;
}

export interface CampaignClusterAnalysis {
  reports: InvestigationReport[];
  cohesionScore: number; // 0-100
  maxPairScore: number;
  avgPairScore: number;
  verdict:
    | 'CONFIRMED_CAMPAIGN_CLUSTER'
    | 'LIKELY_SHARED_INFRASTRUCTURE'
    | 'WEAK_BEHAVIORAL_OVERLAP'
    | 'DISJOINT_INDICATORS';
  matrix: number[][];
  pairs: PairwiseComparison[];
  aggregatedSignals: SharedSignal[];
  diffRows: InfrastructureDiffRow[];
  graph: {
    nodes: ClusterGraphNode[];
    edges: ClusterGraphEdge[];
  };
  detectionPack: CampaignDetectionPack;
}

export interface DiscoveredCluster {
  id: string;
  reportIds: string[];
  iocs: string[];
  cohesionScore: number;
  topPivotLabel: string;
  verdict: CampaignClusterAnalysis['verdict'];
}

function normStr(s?: string | null): string {
  return (s || '').trim().toLowerCase();
}

function intersect(a: string[], b: string[]): string[] {
  const setB = new Set(b.map(normStr).filter(Boolean));
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of a) {
    const n = normStr(item);
    if (n && setB.has(n) && !seen.has(n)) {
      seen.add(n);
      out.push(item);
    }
  }
  return out;
}

function daysBetweenDates(dateA?: string, dateB?: string): number | null {
  if (!dateA || !dateB) return null;
  const tA = Date.parse(dateA);
  const tB = Date.parse(dateB);
  if (Number.isNaN(tA) || Number.isNaN(tB)) return null;
  return Math.abs(Math.round((tA - tB) / (1000 * 60 * 60 * 24)));
}

const RARE_HIGH_SIGNAL_PORTS = new Set([
  21, 22, 23, 25, 135, 139, 445, 1433, 2083, 2087, 2222, 3306, 3389, 4444, 5900, 6379, 8080, 8443, 9001, 9030, 9050, 9200, 10134, 18080, 27017, 50050,
]);

export function compareTwoInvestigations(
  a: InvestigationReport,
  b: InvestigationReport
): PairwiseComparison {
  const signals: SharedSignal[] = [];
  let rawScore = 0;

  const infA = a.infrastructure;
  const infB = b.infrastructure;

  // 1. Shared Live TLS X.509 Certificate SHA1 Fingerprint (+42 — Smoking Gun)
  if (infA.tlsSha1 && infB.tlsSha1 && normStr(infA.tlsSha1) === normStr(infB.tlsSha1)) {
    const w = 42;
    rawScore += w;
    signals.push({
      dimension: 'TLS Cert SHA1',
      dimensionId: 'tls_sha1',
      label: `Identical TLS X.509 SHA1 (${infA.tlsSha1.slice(0, 14)}…)`,
      values: [infA.tlsSha1],
      weight: w,
      tier: 'smoking_gun',
    });
  }

  // 2. Shared Malware Families or Threat Actors (+26)
  const sharedMalware = intersect(a.malwareFamilies || [], b.malwareFamilies || []);
  const sharedActors = intersect(a.threatActors || [], b.threatActors || []);
  if (sharedMalware.length > 0 || sharedActors.length > 0) {
    const combined = [...sharedActors, ...sharedMalware];
    const w = Math.min(30, 20 + combined.length * 5);
    rawScore += w;
    signals.push({
      dimension: 'Malware / Actor',
      dimensionId: 'malware',
      label: `Shared Attribution: ${combined.slice(0, 3).join(', ')}`,
      values: combined,
      weight: w,
      tier: 'smoking_gun',
    });
  }

  // 3. Shared Resolved IPv4 or Exact BGP Prefix CIDR (+24)
  const ipsA = Array.from(new Set([...(infA.ipAddresses || []), ...(infA.primaryIp ? [infA.primaryIp] : [])]));
  const ipsB = Array.from(new Set([...(infB.ipAddresses || []), ...(infB.primaryIp ? [infB.primaryIp] : [])]));
  const sharedIps = intersect(ipsA, ipsB);
  const sameBgp =
    Boolean(infA.bgpPrefix && infB.bgpPrefix && normStr(infA.bgpPrefix) === normStr(infB.bgpPrefix));
  const sameSlash24 =
    !sameBgp &&
    Boolean(
      infA.primaryIp &&
        infB.primaryIp &&
        /^\d+\.\d+\.\d+\.\d+$/.test(infA.primaryIp) &&
        /^\d+\.\d+\.\d+\.\d+$/.test(infB.primaryIp) &&
        infA.primaryIp.split('.').slice(0, 3).join('.') ===
          infB.primaryIp.split('.').slice(0, 3).join('.')
    );

  if (sharedIps.length > 0) {
    const w = 26;
    rawScore += w;
    signals.push({
      dimension: 'Shared IP Host',
      dimensionId: 'ip',
      label: `Co-hosted on IP: ${sharedIps.slice(0, 2).join(', ')}`,
      values: sharedIps,
      weight: w,
      tier: 'strong',
    });
  } else if (sameBgp && infA.bgpPrefix) {
    const w = 22;
    rawScore += w;
    signals.push({
      dimension: 'BGP Prefix',
      dimensionId: 'bgp_prefix',
      label: `Shared BGP Route: ${infA.bgpPrefix}`,
      values: [infA.bgpPrefix],
      weight: w,
      tier: 'strong',
    });
  } else if (sameSlash24 && infA.primaryIp) {
    const net24 = `${infA.primaryIp.split('.').slice(0, 3).join('.')}.0/24`;
    const w = 18;
    rawScore += w;
    signals.push({
      dimension: '/24 Subnet',
      dimensionId: 'bgp_prefix',
      label: `Same /24 Netblock: ${net24}`,
      values: [net24],
      weight: w,
      tier: 'strong',
    });
  }

  // 4. Shared Nameservers / MX Mail Infrastructure (+18)
  const sharedNs = intersect(infA.nameservers || [], infB.nameservers || []);
  const sharedMx = intersect(infA.mxRecords || [], infB.mxRecords || []);
  if (sharedNs.length > 0 || sharedMx.length > 0) {
    const vals = [...sharedNs, ...sharedMx];
    const w = Math.min(20, 12 + vals.length * 3);
    rawScore += w;
    signals.push({
      dimension: 'DNS NS / MX',
      dimensionId: 'nameservers',
      label: `Shared DNS/Mail: ${vals.slice(0, 2).join(', ')}`,
      values: vals,
      weight: w,
      tier: 'strong',
    });
  }

  // 5. Shared Registrar + Close Registration Window (+16)
  if (
    infA.registrar &&
    infB.registrar &&
    normStr(infA.registrar) === normStr(infB.registrar) &&
    !normStr(infA.registrar).includes('unknown')
  ) {
    const diffDays = daysBetweenDates(infA.registeredDate, infB.registeredDate);
    const closeWindow = diffDays !== null && diffDays <= 14;
    const w = closeWindow ? 16 : 8;
    rawScore += w;
    signals.push({
      dimension: 'Registrar & Window',
      dimensionId: 'registrar',
      label: closeWindow
        ? `${infA.registrar} (registered within ${diffDays}d)`
        : `Shared Registrar: ${infA.registrar}`,
      values: [infA.registrar],
      weight: w,
      tier: closeWindow ? 'strong' : 'moderate',
    });
  }

  // 6. Shared ASN (+13)
  if (infA.asn && infB.asn && normStr(infA.asn) === normStr(infB.asn)) {
    const w = 13;
    rawScore += w;
    signals.push({
      dimension: 'ASN Network',
      dimensionId: 'asn',
      label: `Same ASN: ${infA.asn}${infA.org ? ` (${infA.org.slice(0, 24)})` : ''}`,
      values: [infA.asn],
      weight: w,
      tier: 'moderate',
    });
  }

  // 7. Shared Open Ports & CPE Stack (+11)
  const portsA = infA.openPorts || [];
  const portsB = infB.openPorts || [];
  const sharedPorts = portsA.filter((p) => portsB.includes(p));
  const sharedCpes = intersect(infA.cpes || [], infB.cpes || []);
  if (sharedPorts.length > 0 || sharedCpes.length > 0) {
    const rareOverlap = sharedPorts.filter((p) => RARE_HIGH_SIGNAL_PORTS.has(p));
    const w = Math.min(14, (rareOverlap.length > 0 ? 8 : 5) + sharedCpes.length * 3 + Math.min(3, sharedPorts.length));
    rawScore += w;
    signals.push({
      dimension: 'Ports & Services',
      dimensionId: 'ports',
      label: `Shared Exposure: ${sharedPorts.slice(0, 4).map((p) => `TCP/${p}`).join(', ')}${sharedCpes.length ? ` + ${sharedCpes.length} CPE` : ''}`,
      values: sharedPorts.map((p) => `TCP/${p}`),
      weight: w,
      tier: rareOverlap.length > 0 ? 'moderate' : 'behavioral',
    });
  }

  // 8. Shared CVEs / CISA KEV (+12)
  const cvesA = (a.vulnerabilities || []).map((v) => v.cveId);
  const cvesB = (b.vulnerabilities || []).map((v) => v.cveId);
  const sharedCves = intersect(cvesA, cvesB);
  if (sharedCves.length > 0) {
    const w = Math.min(16, 10 + sharedCves.length * 3);
    rawScore += w;
    signals.push({
      dimension: 'Shared CVEs',
      dimensionId: 'cves',
      label: `Shared Vulnerabilities: ${sharedCves.slice(0, 3).join(', ')}`,
      values: sharedCves,
      weight: w,
      tier: 'strong',
    });
  }

  // 9. Shared MITRE ATT&CK Techniques (+10)
  const ttpsA = (a.mitreAttack || []).map((m) => m.techniqueId);
  const ttpsB = (b.mitreAttack || []).map((m) => m.techniqueId);
  const sharedTtps = intersect(ttpsA, ttpsB);
  if (sharedTtps.length > 0) {
    const w = Math.min(12, 4 + sharedTtps.length * 2.5);
    rawScore += w;
    signals.push({
      dimension: 'MITRE ATT&CK',
      dimensionId: 'mitre',
      label: `Shared TTPs: ${sharedTtps.slice(0, 4).join(', ')}`,
      values: sharedTtps,
      weight: Math.round(w),
      tier: 'behavioral',
    });
  }

  // 10. Shared TLS Issuer + Behavioral Flags (Tor, SSLBL, High-Abuse) (+9)
  const sharedBehavior: string[] = [];
  if (infA.isTor && infB.isTor) sharedBehavior.push('Tor Exit Infrastructure');
  if (infA.tlsSelfSigned && infB.tlsSelfSigned) sharedBehavior.push('Self-Signed X.509');
  if (
    infA.tlsIssuer &&
    infB.tlsIssuer &&
    normStr(infA.tlsIssuer) === normStr(infB.tlsIssuer)
  ) {
    sharedBehavior.push(`TLS CA: ${infA.tlsIssuer}`);
  }
  if (infA.countryCode && infB.countryCode && infA.countryCode === infB.countryCode) {
    sharedBehavior.push(`Geo: ${infA.countryCode}`);
  }
  if (sharedBehavior.length > 0) {
    const w = Math.min(10, sharedBehavior.length * 3 + (infA.isTor && infB.isTor ? 4 : 0));
    rawScore += w;
    signals.push({
      dimension: 'TLS & Infra Traits',
      dimensionId: 'traits',
      label: sharedBehavior.slice(0, 3).join(' · '),
      values: sharedBehavior,
      weight: w,
      tier: 'behavioral',
    });
  }

  const score = Math.max(0, Math.min(100, Math.round(rawScore)));
  const strength: PairwiseComparison['strength'] =
    score >= 70
      ? 'DEFINITIVE'
      : score >= 45
      ? 'STRONG'
      : score >= 25
      ? 'MODERATE'
      : score > 0
      ? 'WEAK'
      : 'NONE';

  signals.sort((x, y) => y.weight - x.weight);

  return {
    reportAId: a.id,
    reportBId: b.id,
    iocA: a.ioc,
    iocB: b.ioc,
    score,
    strength,
    signals,
  };
}

function buildDiffRow(
  key: string,
  labelEn: string,
  labelId: string,
  category: InfrastructureDiffRow['category'],
  reports: InvestigationReport[],
  extractor: (r: InvestigationReport) => { display: string; tokens: string[] }
): InfrastructureDiffRow {
  const tokenFreq = new Map<string, { raw: string; count: number }>();
  const rawCells = reports.map((r) => {
    const res = extractor(r);
    const uniqueInReport = new Set<string>();
    for (const t of res.tokens) {
      const n = normStr(t);
      if (!n || uniqueInReport.has(n)) continue;
      uniqueInReport.add(n);
      const cur = tokenFreq.get(n);
      if (cur) cur.count++;
      else tokenFreq.set(n, { raw: t, count: 1 });
    }
    return { reportId: r.id, ioc: r.ioc, ...res };
  });

  const sharedSet = new Set<string>();
  const sharedTokens: string[] = [];
  let hasAllMatch = false;

  for (const [norm, info] of tokenFreq.entries()) {
    if (info.count >= 2) {
      sharedSet.add(norm);
      sharedTokens.push(info.raw);
      if (info.count === reports.length && reports.length >= 2) {
        hasAllMatch = true;
      }
    }
  }

  const nonEmptyCount = rawCells.filter((c) => c.tokens.length > 0).length;
  const overlapStatus: InfrastructureDiffRow['overlapStatus'] =
    nonEmptyCount === 0
      ? 'EMPTY'
      : hasAllMatch
      ? 'ALL_MATCH'
      : sharedTokens.length > 0
      ? 'PARTIAL_MATCH'
      : 'UNIQUE';

  return {
    key,
    labelEn,
    labelId,
    category,
    overlapStatus,
    sharedTokens,
    cells: rawCells.map((c) => ({
      ...c,
      isShared: c.tokens.some((t) => sharedSet.has(normStr(t))),
    })),
  };
}

function buildClusterGraph(
  reports: InvestigationReport[]
): { nodes: ClusterGraphNode[]; edges: ClusterGraphEdge[] } {
  const nodes: ClusterGraphNode[] = [];
  const edges: ClusterGraphEdge[] = [];
  const pivotMap = new Map<
    string,
    {
      label: string;
      sublabel: string;
      kind: ClusterGraphNode['kind'];
      risk: ClusterGraphNode['risk'];
      edgeLabel: string;
      weight: number;
      reportIds: Set<string>;
    }
  >();

  const registerPivot = (
    pivotKey: string,
    reportId: string,
    meta: {
      label: string;
      sublabel: string;
      kind: ClusterGraphNode['kind'];
      risk: ClusterGraphNode['risk'];
      edgeLabel: string;
      weight: number;
    }
  ) => {
    const k = normStr(pivotKey);
    if (!k) return;
    const existing = pivotMap.get(k);
    if (existing) {
      existing.reportIds.add(reportId);
    } else {
      pivotMap.set(k, { ...meta, reportIds: new Set([reportId]) });
    }
  };

  for (const r of reports) {
    const inf = r.infrastructure;
    nodes.push({
      id: `case:${r.id}`,
      label: r.ioc.length > 26 ? `${r.ioc.slice(0, 23)}…` : r.ioc,
      sublabel: `${r.verdict} (${r.riskScore})`,
      kind: 'ioc',
      risk:
        r.verdict === 'CRITICAL'
          ? 'critical'
          : r.verdict === 'MALICIOUS'
          ? 'high'
          : r.verdict === 'SUSPICIOUS'
          ? 'medium'
          : r.verdict === 'BENIGN'
          ? 'benign'
          : 'info',
      reportId: r.id,
      degree: 0,
    });

    if (inf.tlsSha1) {
      registerPivot(`tls:${inf.tlsSha1}`, r.id, {
        label: `SHA1:${inf.tlsSha1.slice(0, 12)}…`,
        sublabel: inf.tlsSslblMatch ? `SSLBL ${inf.tlsSslblMatch.reason}` : 'Shared TLS Cert',
        kind: 'pivot_tls',
        risk: inf.tlsSslblMatch ? 'critical' : 'high',
        edgeLabel: 'CERT_SHA1',
        weight: 42,
      });
    }
    if (inf.bgpPrefix) {
      registerPivot(`bgp:${inf.bgpPrefix}`, r.id, {
        label: inf.bgpPrefix,
        sublabel: 'BGP Prefix',
        kind: 'pivot_bgp',
        risk: inf.rpkiStatus === 'invalid' ? 'critical' : 'medium',
        edgeLabel: 'BGP_ROUTE',
        weight: 22,
      });
    }
    if (inf.asn) {
      registerPivot(`asn:${inf.asn}`, r.id, {
        label: inf.asn,
        sublabel: (inf.org || 'ASN').slice(0, 20),
        kind: 'pivot_asn',
        risk: 'info',
        edgeLabel: 'ASN',
        weight: 13,
      });
    }
    for (const ns of (inf.nameservers || []).slice(0, 4)) {
      registerPivot(`ns:${ns}`, r.id, {
        label: ns.length > 22 ? `${ns.slice(0, 19)}…` : ns,
        sublabel: 'Nameserver',
        kind: 'pivot_ns',
        risk: 'medium',
        edgeLabel: 'NS',
        weight: 18,
      });
    }
    if (inf.registrar && !normStr(inf.registrar).includes('unknown')) {
      registerPivot(`reg:${inf.registrar}`, r.id, {
        label: inf.registrar.slice(0, 22),
        sublabel: 'Registrar',
        kind: 'pivot_registrar',
        risk: 'info',
        edgeLabel: 'REGISTRAR',
        weight: 12,
      });
    }
    for (const mal of (r.malwareFamilies || []).slice(0, 4)) {
      registerPivot(`mal:${mal}`, r.id, {
        label: mal,
        sublabel: 'Malware Family',
        kind: 'pivot_malware',
        risk: 'critical',
        edgeLabel: 'MALWARE',
        weight: 26,
      });
    }
    for (const v of (r.vulnerabilities || []).slice(0, 5)) {
      registerPivot(`cve:${v.cveId}`, r.id, {
        label: v.cveId,
        sublabel: v.inCisaKev ? 'CISA KEV' : 'Shared CVE',
        kind: 'pivot_cve',
        risk: v.inCisaKev ? 'critical' : 'high',
        edgeLabel: 'CVE',
        weight: 14,
      });
    }
    for (const m of (r.mitreAttack || []).slice(0, 5)) {
      registerPivot(`mitre:${m.techniqueId}`, r.id, {
        label: m.techniqueId,
        sublabel: m.name.slice(0, 18),
        kind: 'pivot_mitre',
        risk: 'medium',
        edgeLabel: 'TTP',
        weight: 10,
      });
    }
    for (const p of (inf.openPorts || []).filter((x) => RARE_HIGH_SIGNAL_PORTS.has(x)).slice(0, 4)) {
      registerPivot(`port:${p}`, r.id, {
        label: `TCP/${p}`,
        sublabel: 'Shared Port',
        kind: 'pivot_port',
        risk: 'medium',
        edgeLabel: 'PORT',
        weight: 9,
      });
    }
  }

  // Only include SHARED pivots (degree >= 2) sorted by highest forensic weight, max 14 pivot bridges for clarity
  const sharedPivots = Array.from(pivotMap.entries())
    .filter(([, p]) => p.reportIds.size >= 2)
    .sort(([, a], [, b]) => b.reportIds.size * b.weight - a.reportIds.size * a.weight)
    .slice(0, 14);

  for (const [key, p] of sharedPivots) {
    const pid = `pivot:${key}`;
    nodes.push({
      id: pid,
      label: p.label,
      sublabel: p.sublabel,
      kind: p.kind,
      risk: p.risk,
      degree: p.reportIds.size,
    });
    for (const rid of p.reportIds) {
      edges.push({
        id: `e:${rid}->${pid}`,
        source: `case:${rid}`,
        target: pid,
        label: p.edgeLabel,
        weight: p.weight,
      });
    }
  }

  return { nodes, edges };
}

function buildCampaignDetectionPack(
  reports: InvestigationReport[],
  lang: Language
): CampaignDetectionPack {
  const ips = Array.from(
    new Set(
      reports.flatMap((r) => [
        ...(r.iocType === 'ipv4' || r.iocType === 'ipv6' ? [r.ioc] : []),
        ...(r.infrastructure.ipAddresses || []),
      ])
    )
  );
  const domains = Array.from(
    new Set(
      reports
        .filter((r) => r.iocType === 'domain' || r.iocType === 'url')
        .map((r) => {
          if (r.iocType === 'url') {
            try {
              return new URL(r.ioc).hostname;
            } catch {
              return r.ioc;
            }
          }
          return r.ioc;
        })
    )
  );
  const hashes = Array.from(
    new Set(reports.filter((r) => ['md5', 'sha1', 'sha256'].includes(r.iocType)).map((r) => r.ioc))
  );
  const tlsSha1s = Array.from(
    new Set(reports.map((r) => r.infrastructure.tlsSha1).filter(Boolean) as string[])
  );
  const malwareList = Array.from(new Set(reports.flatMap((r) => r.malwareFamilies || [])));
  const mitreIds = Array.from(
    new Set(reports.flatMap((r) => (r.mitreAttack || []).map((m) => m.techniqueId)))
  );
  const primaryTag = malwareList[0] || reports[0]?.infrastructure.asn || 'CLUSTER';
  const clusterName = `ThreatNexus Campaign Cluster [${primaryTag} — ${reports.length} IOCs]`;

  // 1. Unified Apache Lucene Hunting Query
  const luceneClauses: string[] = [];
  if (ips.length > 0) {
    const ipOr = ips.map((ip) => `"${ip}"`).join(' OR ');
    luceneClauses.push(`(destination.ip:(${ipOr}) OR source.ip:(${ipOr}) OR client.ip:(${ipOr}))`);
  }
  if (domains.length > 0) {
    const domOr = domains.map((d) => `"${d}"`).join(' OR ');
    luceneClauses.push(`(dns.question.name:(${domOr}) OR url.domain:(${domOr}) OR tls.client.server_name:(${domOr}))`);
  }
  if (tlsSha1s.length > 0) {
    const shaOr = tlsSha1s.map((s) => `"${s}"`).join(' OR ');
    luceneClauses.push(`(tls.server.hash.sha1:(${shaOr}) OR x509.fingerprint.sha1:(${shaOr}))`);
  }
  if (hashes.length > 0) {
    const hOr = hashes.map((h) => `"${h}"`).join(' OR ');
    luceneClauses.push(`(file.hash.md5:(${hOr}) OR file.hash.sha1:(${hOr}) OR file.hash.sha256:(${hOr}))`);
  }
  const combinedLuceneQuery =
    luceneClauses.join('\n  OR ') ||
    reports.map((r) => `"${r.ioc}"`).join(' OR ');

  // 2. Unified Multi-IOC Sigma YAML
  const today = new Date().toISOString().slice(0, 10);
  const sigmaTags = mitreIds.slice(0, 8).map((id) => `    - attack.${id.toLowerCase()}`);
  const selectionBlocks: string[] = [];
  const condParts: string[] = [];

  if (ips.length > 0) {
    selectionBlocks.push(
      `    selection_ip:\n        DestinationIp:\n${ips.map((ip) => `            - '${ip}'`).join('\n')}`
    );
    condParts.push('selection_ip');
  }
  if (domains.length > 0) {
    selectionBlocks.push(
      `    selection_dns:\n        QueryName|endswith:\n${domains.map((d) => `            - '${d}'`).join('\n')}`
    );
    condParts.push('selection_dns');
  }
  if (tlsSha1s.length > 0) {
    selectionBlocks.push(
      `    selection_tls_sha1:\n        tls.server.hash.sha1:\n${tlsSha1s.map((s) => `            - '${s}'`).join('\n')}`
    );
    condParts.push('selection_tls_sha1');
  }
  if (hashes.length > 0) {
    selectionBlocks.push(
      `    selection_hashes:\n        Hashes|contains:\n${hashes.map((h) => `            - '${h}'`).join('\n')}`
    );
    condParts.push('selection_hashes');
  }

  const combinedSigmaYaml = `title: ${clusterName}
id: tn-cluster-${Date.now().toString(36)}
status: experimental
description: ${
    lang === 'id'
      ? `Aturan deteksi gabungan untuk klaster kampanye ThreatNexus mencakup ${reports.length} IOC beririsan.`
      : `Unified campaign cluster detection rule generated by ThreatNexus covering ${reports.length} correlated IOCs.`
  }
author: ThreatNexus Enterprise Clustering Engine
date: ${today}
tags:
    - threatnexus.campaign_cluster
${sigmaTags.length ? sigmaTags.join('\n') : '    - attack.command_and_control'}
logsource:
    category: network_connection
detection:
${selectionBlocks.join('\n') || `    selection_ioc:\n        Indicator:\n${reports.map((r) => `            - '${r.ioc}'`).join('\n')}`}
    condition: ${condParts.length ? condParts.join(' or ') : 'selection_ioc'}
falsepositives:
    - Legitimate shared CDN or cloud hosting infrastructure
level: high`;

  // 3. Batch Perimeter Firewall CLI Commands
  const firewallRules: { platform: string; command: string }[] = [];
  if (ips.length > 0) {
    firewallRules.push({
      platform: 'Linux nftables / iptables (Batch Drop)',
      command: ips
        .map((ip) => `iptables -I INPUT -s ${ip} -j DROP && iptables -I OUTPUT -d ${ip} -j DROP`)
        .join('\n'),
    });
    firewallRules.push({
      platform: 'MikroTik RouterOS (Batch Address List)',
      command: ips
        .map((ip) => `/ip firewall address-list add list=ThreatNexus_Campaign address=${ip} comment="${primaryTag}"`)
        .join('\n'),
    });
    firewallRules.push({
      platform: 'FortiGate CLI (Address Group)',
      command: `config firewall address\n${ips
        .map((ip) => `  edit "TN_${ip}"\n    set subnet ${ip} 255.255.255.255\n  next`)
        .join('\n')}\nend`,
    });
  }
  if (ips.length > 0 || domains.length > 0) {
    const cfParts: string[] = [];
    if (ips.length > 0) cfParts.push(`(ip.src in {${ips.join(' ')}})`);
    if (domains.length > 0) cfParts.push(`(http.host in {${domains.map((d) => `"${d}"`).join(' ')}})`);
    firewallRules.push({
      platform: 'Cloudflare WAF Custom Rule Expression',
      command: cfParts.join(' or '),
    });
  }

  // 4. Unified STIX 2.1 Campaign Bundle JSON
  const nowIso = new Date().toISOString();
  const campaignId = `campaign--${crypto.randomUUID()}`;
  const stixObjects: Record<string, unknown>[] = [
    {
      type: 'campaign',
      spec_version: '2.1',
      id: campaignId,
      created: nowIso,
      modified: nowIso,
      name: clusterName,
      description: `Correlated infrastructure cluster of ${reports.length} indicators analyzed in ThreatNexus.`,
      aliases: malwareList.slice(0, 5),
    },
  ];

  for (const r of reports) {
    const indId = `indicator--${crypto.randomUUID()}`;
    let pattern = `[artifact:payload_bin = '${r.ioc}']`;
    if (r.iocType === 'ipv4') pattern = `[ipv4-addr:value = '${r.ioc}']`;
    else if (r.iocType === 'ipv6') pattern = `[ipv6-addr:value = '${r.ioc}']`;
    else if (r.iocType === 'domain') pattern = `[domain-name:value = '${r.ioc}']`;
    else if (r.iocType === 'url') pattern = `[url:value = '${r.ioc}']`;
    else if (r.iocType === 'md5') pattern = `[file:hashes.MD5 = '${r.ioc}']`;
    else if (r.iocType === 'sha1') pattern = `[file:hashes.'SHA-1' = '${r.ioc}']`;
    else if (r.iocType === 'sha256') pattern = `[file:hashes.'SHA-256' = '${r.ioc}']`;

    stixObjects.push({
      type: 'indicator',
      spec_version: '2.1',
      id: indId,
      created: r.createdAt || nowIso,
      modified: nowIso,
      name: `${r.iocType.toUpperCase()}: ${r.ioc}`,
      pattern,
      pattern_type: 'stix',
      valid_from: r.createdAt || nowIso,
      labels: [r.verdict.toLowerCase(), ...(r.tags || []).slice(0, 5)],
      x_threatnexus_risk_score: r.riskScore,
      x_threatnexus_asn: r.infrastructure.asn,
      x_threatnexus_tls_sha1: r.infrastructure.tlsSha1,
    });
    stixObjects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: `relationship--${crypto.randomUUID()}`,
      created: nowIso,
      modified: nowIso,
      relationship_type: 'indicates',
      source_ref: indId,
      target_ref: campaignId,
    });
  }

  const stixBundleJson = JSON.stringify(
    {
      type: 'bundle',
      id: `bundle--${crypto.randomUUID()}`,
      objects: stixObjects,
    },
    null,
    2
  );

  return {
    clusterName,
    combinedLuceneQuery,
    combinedSigmaYaml,
    firewallRules,
    stixBundleJson,
  };
}

export function analyzeCampaignCluster(
  reports: InvestigationReport[],
  lang: Language = 'en'
): CampaignClusterAnalysis {
  const n = reports.length;
  const matrix: number[][] = Array.from({ length: n }, (_, i) =>
    Array.from({ length: n }, (_, j) => (i === j ? 100 : 0))
  );
  const pairs: PairwiseComparison[] = [];

  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      const cmp = compareTwoInvestigations(reports[i], reports[j]);
      matrix[i][j] = cmp.score;
      matrix[j][i] = cmp.score;
      pairs.push(cmp);
    }
  }

  pairs.sort((a, b) => b.score - a.score);
  const maxPairScore = pairs.length ? pairs[0].score : 0;
  const avgPairScore = pairs.length
    ? Math.round(pairs.reduce((s, p) => s + p.score, 0) / pairs.length)
    : 0;
  const cohesionScore = Math.round(maxPairScore * 0.55 + avgPairScore * 0.45);

  const verdict: CampaignClusterAnalysis['verdict'] =
    cohesionScore >= 58 || maxPairScore >= 70
      ? 'CONFIRMED_CAMPAIGN_CLUSTER'
      : cohesionScore >= 32 || maxPairScore >= 42
      ? 'LIKELY_SHARED_INFRASTRUCTURE'
      : cohesionScore >= 14
      ? 'WEAK_BEHAVIORAL_OVERLAP'
      : 'DISJOINT_INDICATORS';

  // Aggregate unique shared signals across all pairs
  const sigMap = new Map<string, SharedSignal>();
  for (const p of pairs) {
    for (const s of p.signals) {
      const k = `${s.dimensionId}:${normStr(s.values[0] || s.label)}`;
      const existing = sigMap.get(k);
      if (!existing || s.weight > existing.weight) {
        sigMap.set(k, s);
      }
    }
  }
  const aggregatedSignals = Array.from(sigMap.values()).sort((a, b) => b.weight - a.weight);

  // Build 15-row forensic Infrastructure & Telemetry Diff Table
  const diffRows: InfrastructureDiffRow[] = [
    buildDiffRow('verdict', 'Verdict & Risk Score', 'Verdict & Skor Risiko', 'threat', reports, (r) => ({
      display: `${r.verdict} (${r.riskScore}/100)`,
      tokens: [r.verdict],
    })),
    buildDiffRow('primary_ip', 'Primary / Resolved IP(s)', 'IP Utama / Resolved', 'infrastructure', reports, (r) => {
      const ips = Array.from(
        new Set([...(r.infrastructure.primaryIp ? [r.infrastructure.primaryIp] : []), ...(r.infrastructure.ipAddresses || [])])
      );
      return { display: ips.length ? ips.slice(0, 3).join(', ') : '—', tokens: ips };
    }),
    buildDiffRow('asn', 'ASN & Network Org', 'ASN & Organisasi Jaringan', 'infrastructure', reports, (r) => ({
      display: r.infrastructure.asn
        ? `${r.infrastructure.asn}${r.infrastructure.org ? ` · ${r.infrastructure.org}` : ''}`
        : r.infrastructure.org || '—',
      tokens: r.infrastructure.asn ? [r.infrastructure.asn] : [],
    })),
    buildDiffRow('bgp', 'BGP Prefix (CIDR)', 'Prefix BGP (CIDR)', 'infrastructure', reports, (r) => ({
      display: r.infrastructure.bgpPrefix || '—',
      tokens: r.infrastructure.bgpPrefix ? [r.infrastructure.bgpPrefix] : [],
    })),
    buildDiffRow('rpki', 'RPKI ROV & Abuse Contact', 'RPKI ROV & Kontak Abuse', 'infrastructure', reports, (r) => ({
      display:
        r.infrastructure.rpkiStatus || r.infrastructure.abuseContactEmail
          ? `${(r.infrastructure.rpkiStatus || '—').toUpperCase()}${r.infrastructure.abuseContactEmail ? ` · ${r.infrastructure.abuseContactEmail}` : ''}`
          : '—',
      tokens: [
        ...(r.infrastructure.rpkiStatus ? [r.infrastructure.rpkiStatus.toUpperCase()] : []),
        ...(r.infrastructure.abuseContactEmail ? [r.infrastructure.abuseContactEmail] : []),
      ],
    })),
    buildDiffRow('geo', 'Country / Geolocation', 'Negara / Geolokasi', 'infrastructure', reports, (r) => ({
      display: r.infrastructure.country
        ? `${r.infrastructure.country}${r.infrastructure.city ? ` (${r.infrastructure.city})` : ''}`
        : '—',
      tokens: r.infrastructure.country ? [r.infrastructure.country] : [],
    })),
    buildDiffRow('registrar', 'Registrar & Registration Date', 'Registrar & Tgl Registrasi', 'dns_tls', reports, (r) => ({
      display: r.infrastructure.registrar
        ? `${r.infrastructure.registrar}${r.infrastructure.registeredDate ? ` (${r.infrastructure.registeredDate})` : ''}`
        : '—',
      tokens: r.infrastructure.registrar && !normStr(r.infrastructure.registrar).includes('unknown')
        ? [r.infrastructure.registrar]
        : [],
    })),
    buildDiffRow('nameservers', 'DNS Nameservers (NS)', 'Nameserver DNS (NS)', 'dns_tls', reports, (r) => ({
      display: r.infrastructure.nameservers?.length ? r.infrastructure.nameservers.slice(0, 3).join(', ') : '—',
      tokens: r.infrastructure.nameservers || [],
    })),
    buildDiffRow('mx', 'Mail Exchangers (MX)', 'Server Email (MX)', 'dns_tls', reports, (r) => ({
      display: r.infrastructure.mxRecords?.length ? r.infrastructure.mxRecords.slice(0, 2).join(', ') : '—',
      tokens: r.infrastructure.mxRecords || [],
    })),
    buildDiffRow('tls_sha1', 'TLS X.509 SHA1 & SSLBL', 'TLS X.509 SHA1 & SSLBL', 'dns_tls', reports, (r) => ({
      display: r.infrastructure.tlsSha1
        ? `${r.infrastructure.tlsSha1.slice(0, 18)}…${r.infrastructure.tlsSslblMatch ? ` [SSLBL: ${r.infrastructure.tlsSslblMatch.reason}]` : ''}`
        : '—',
      tokens: r.infrastructure.tlsSha1 ? [r.infrastructure.tlsSha1] : [],
    })),
    buildDiffRow('tls_issuer', 'TLS Issuer & Trust Mode', 'Penerbit TLS & Mode Trust', 'dns_tls', reports, (r) => ({
      display: r.infrastructure.tlsIssuer
        ? `${r.infrastructure.tlsIssuer}${r.infrastructure.tlsSelfSigned ? ' (SELF-SIGNED)' : ''}`
        : '—',
      tokens: r.infrastructure.tlsIssuer ? [r.infrastructure.tlsIssuer] : [],
    })),
    buildDiffRow('email_posture', 'Email/DNS Security Grade', 'Skor Keamanan Email/DNS', 'dns_tls', reports, (r) => ({
      display: r.infrastructure.emailPosture
        ? `Grade ${r.infrastructure.emailPosture.grade} (DMARC:${r.infrastructure.emailPosture.dmarcPolicy}, DNSSEC:${r.infrastructure.emailPosture.dnssecValid ? 'Yes' : 'No'})`
        : '—',
      tokens: r.infrastructure.emailPosture ? [`Grade ${r.infrastructure.emailPosture.grade}`] : [],
    })),
    buildDiffRow('ports', 'Exposed Open Ports', 'Port Terbuka (Shodan)', 'infrastructure', reports, (r) => ({
      display: r.infrastructure.openPorts?.length
        ? r.infrastructure.openPorts.slice(0, 8).map((p) => `TCP/${p}`).join(', ')
        : '—',
      tokens: (r.infrastructure.openPorts || []).map((p) => `TCP/${p}`),
    })),
    buildDiffRow('malware', 'Malware Families & Actors', 'Keluarga Malware & Aktor', 'threat', reports, (r) => {
      const items = [...(r.malwareFamilies || []), ...(r.threatActors || [])];
      return { display: items.length ? items.slice(0, 4).join(', ') : '—', tokens: items };
    }),
    buildDiffRow('cves', 'CVEs, PoCs & CISA KEV', 'CVE, PoC & CISA KEV', 'threat', reports, (r) => {
      const cves = (r.vulnerabilities || []).map((v) => v.cveId);
      return { display: cves.length ? cves.slice(0, 4).join(', ') : '—', tokens: cves };
    }),
    buildDiffRow('mitre', 'MITRE ATT&CK Techniques', 'Teknik MITRE ATT&CK', 'threat', reports, (r) => {
      const ids = (r.mitreAttack || []).map((m) => m.techniqueId);
      return { display: ids.length ? ids.slice(0, 6).join(', ') : '—', tokens: ids };
    }),
  ];

  return {
    reports,
    cohesionScore,
    maxPairScore,
    avgPairScore,
    verdict,
    matrix,
    pairs,
    aggregatedSignals,
    diffRows,
    graph: buildClusterGraph(reports),
    detectionPack: buildCampaignDetectionPack(reports, lang),
  };
}

/**
 * Automatically discovers hidden infrastructure clusters across ALL stored IndexedDB cases
 * using Union-Find connected components on pairwise similarity >= 25%.
 */
export function autoDiscoverCampaignClusters(
  allReports: InvestigationReport[]
): DiscoveredCluster[] {
  // Deduplicate by normalized IOC keeping most recent investigation per IOC
  const dedupMap = new Map<string, InvestigationReport>();
  for (const r of allReports) {
    const k = normStr(r.ioc);
    if (!dedupMap.has(k)) dedupMap.set(k, r);
  }
  const unique = Array.from(dedupMap.values()).slice(0, 60);
  if (unique.length < 2) return [];

  const parent = unique.map((_, i) => i);
  const find = (x: number): number => (parent[x] === x ? x : (parent[x] = find(parent[x])));
  const union = (a: number, b: number) => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent[ra] = rb;
  };

  for (let i = 0; i < unique.length; i++) {
    for (let j = i + 1; j < unique.length; j++) {
      const cmp = compareTwoInvestigations(unique[i], unique[j]);
      if (cmp.score >= 25) {
        union(i, j);
      }
    }
  }

  const groups = new Map<number, InvestigationReport[]>();
  for (let i = 0; i < unique.length; i++) {
    const root = find(i);
    const arr = groups.get(root) || [];
    arr.push(unique[i]);
    groups.set(root, arr);
  }

  const clusters: DiscoveredCluster[] = [];
  for (const [, members] of groups.entries()) {
    if (members.length < 2) continue;
    const subset = members.slice(0, 6);
    const analysis = analyzeCampaignCluster(subset, 'en');
    clusters.push({
      id: subset.map((m) => m.id).join('-'),
      reportIds: subset.map((m) => m.id),
      iocs: subset.map((m) => m.ioc),
      cohesionScore: analysis.cohesionScore,
      topPivotLabel: analysis.aggregatedSignals[0]?.label || 'Shared Infrastructure Signals',
      verdict: analysis.verdict,
    });
  }

  clusters.sort((a, b) => b.cohesionScore - a.cohesionScore);
  return clusters.slice(0, 6);
}
