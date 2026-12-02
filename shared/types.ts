export type Language = 'en' | 'id';

export type IOCType =
  | 'ipv4'
  | 'ipv6'
  | 'domain'
  | 'url'
  | 'md5'
  | 'sha1'
  | 'sha256'
  | 'cve';

export type PlaybookMode = 'deep' | 'fast' | 'passive';

export type VerdictLevel =
  | 'CRITICAL'
  | 'MALICIOUS'
  | 'SUSPICIOUS'
  | 'CLEAN'
  | 'BENIGN';

export type TLPLevel = 'TLP:CLEAR' | 'TLP:GREEN' | 'TLP:AMBER' | 'TLP:RED';

export type AnalyzerStatus =
  | 'malicious'
  | 'suspicious'
  | 'clean'
  | 'benign'
  | 'info'
  | 'not_found'
  | 'not_applicable'
  | 'error';

export type ProviderId =
  | 'virustotal'
  | 'abuseipdb'
  | 'shodan_internetdb'
  | 'otx'
  | 'greynoise'
  | 'ipinfo_bgp'
  | 'urlscan'
  | 'cybercrime_cidrs'
  | 'attacker_feeds'
  | 'tor_anonymizer'
  | 'dnsbl_matrix'
  | 'phishing_intel'
  | 'botnet_c2'
  | 'sslbl_tls_forensics'
  | 'cymru_mhr'
  | 'circl_nvd'
  | 'first_epss'
  | 'cisa_kev'
  | 'exploit_poc_intel'
  | 'rdap_whois'
  | 'dns_tls_ct'
  | 'rpki_email_posture'
  | 'mitre_attack';

export interface KeyValueMetric {
  label: string;
  value: string | number | boolean;
  highlight?: 'danger' | 'warning' | 'success' | 'info' | 'neutral';
}

export interface AnalyzerResult {
  providerId: ProviderId;
  providerName: string;
  category:
    | 'Reputation & Blocklists'
    | 'Malware, Phishing & C2'
    | 'Exposure & Infrastructure'
    | 'Vulnerability & ATT&CK';
  status: AnalyzerStatus;
  verdictSummary: string;
  moduleScore?: number; // 0 to 100 normalized provider risk score
  scoreContribution: number;
  latencyMs: number;
  cached: boolean;
  failoverSource?: string;
  pivotedFrom?: string;
  metrics: KeyValueMetric[];
  tags: string[];
  links: { label: string; url: string }[];
  highlights: string[];
  raw: Record<string, unknown> | null;
  errorMessage?: string;
}

export interface RiskFactor {
  id: string;
  source: string;
  label: string;
  points: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'benign';
  detail: string;
}

export interface MitreMapping {
  techniqueId: string;
  name: string;
  tactic: string;
  tacticId: string;
  confidence: 'High' | 'Medium' | 'Low';
  reason: string;
  source: string;
  url: string;
  detectionTip: string;
}

export interface ExploitPocRef {
  name: string;
  url: string;
  stars: number;
  description?: string;
  updatedAt?: string;
}

export interface NucleiTemplateRef {
  id: string;
  name: string;
  severity: string;
  url: string;
  tags: string[];
  protocol: 'http' | 'network';
}

export interface CorrelatedVulnerability {
  cveId: string;
  cvssScore?: number | null;
  epssScore?: number | null;
  epssPercentile?: number | null;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  inCisaKev: boolean;
  kevVendor?: string;
  kevProduct?: string;
  kevVulnerabilityName?: string;
  kevDateAdded?: string;
  kevDueDate?: string;
  kevRansomwareUse?: string;
  kevRequiredAction?: string;
  summary: string;
  cwe?: string;
  source: string;
  weaponizationLevel?:
    | 'WEAPONIZED_WILD'
    | 'POC_AND_NUCLEI'
    | 'PUBLIC_POC'
    | 'NUCLEI_ONLY'
    | 'NONE';
  pocCount?: number;
  topPocs?: ExploitPocRef[];
  nucleiTemplate?: NucleiTemplateRef | null;
  hasExploitDbOrMetasploit?: boolean;
  exploitSources?: string[];
}

export type GraphNodeType =
  | 'ioc'
  | 'ip'
  | 'domain'
  | 'asn'
  | 'port'
  | 'cve'
  | 'malware'
  | 'pulse'
  | 'mitre';

export interface GraphNode {
  id: string;
  label: string;
  sublabel?: string;
  type: GraphNodeType;
  risk: 'critical' | 'high' | 'medium' | 'low' | 'benign' | 'info';
  pivotable?: boolean;
  pivotValue?: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
}

export interface EmailSecurityPosture {
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  score: number; // 0-100 defensive posture score
  spfPresent: boolean;
  spfRecord?: string;
  spfPolicy?: 'hardfail (-all)' | 'softfail (~all)' | 'neutral (?all)' | 'pass-all (+all)' | 'missing' | 'other';
  spfLookupCount: number;
  dmarcPresent: boolean;
  dmarcRecord?: string;
  dmarcPolicy?: 'reject' | 'quarantine' | 'none' | 'missing';
  dmarcSubPolicy?: string;
  dmarcHasReporting: boolean;
  dnssecValid: boolean;
  caaRecords: string[];
  hasMtaSts: boolean;
  hasBimi: boolean;
  spoofingRisk: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  findings: string[];
}

export interface InfrastructureSummary {
  ipAddresses: string[];
  primaryIp?: string;
  asn?: string;
  bgpPrefix?: string;
  org?: string;
  isp?: string;
  country?: string;
  countryCode?: string;
  city?: string;
  region?: string;
  coordinates?: { lat: number; lon: number };
  hostnames: string[];
  nameservers: string[];
  mxRecords: string[];
  openPorts: number[];
  cpes: string[];
  registrar?: string;
  registeredDate?: string;
  domainAgeDays?: number | null;
  tlsSubject?: string;
  tlsIssuer?: string;
  tlsValidTo?: string;
  tlsSha1?: string;
  tlsSha256?: string;
  tlsSerial?: string;
  tlsSelfSigned?: boolean;
  tlsExpired?: boolean;
  tlsPort?: number;
  tlsSslblMatch?: { reason: string; listingDate: string } | null;
  rpkiStatus?: 'valid' | 'invalid' | 'unknown';
  rpkiRoas?: string[];
  abuseContactEmail?: string;
  emailPosture?: EmailSecurityPosture;
  subdomains: string[];
  isTor?: boolean;
  isVpnOrProxy?: boolean;
  isHosting?: boolean;
  isBenignRiot?: boolean;
}

export interface LuceneHuntingQuery {
  id: string;
  title: string;
  targetLogSource: string;
  description: string;
  query: string;
}

export interface ResponsePlaybook {
  recommendedActions: string[];
  luceneQueries: LuceneHuntingQuery[];
  sigmaRuleYaml: string;
  suricataRule: string;
  yaraRule?: string;
  firewallRules: {
    platform: string;
    command: string;
  }[];
  siemQueries: {
    platform: string;
    query: string;
  }[];
}

export interface InvestigationReport {
  id: string;
  ioc: string;
  defangedIoc: string;
  rawInput: string;
  iocType: IOCType;
  playbook: PlaybookMode;
  lang: Language;
  createdAt: string;
  durationMs: number;
  riskScore: number;
  verdict: VerdictLevel;
  tlp: TLPLevel;
  executiveSummary: string;
  tags: string[];
  malwareFamilies: string[];
  threatActors: string[];
  riskFactors: RiskFactor[];
  infrastructure: InfrastructureSummary;
  analyzers: AnalyzerResult[];
  vulnerabilities: CorrelatedVulnerability[];
  mitreAttack: MitreMapping[];
  graph: {
    nodes: GraphNode[];
    edges: GraphEdge[];
  };
  responsePlaybook: ResponsePlaybook;
  starred?: boolean;
}

export interface BulkTriageItem {
  ioc: string;
  iocType: IOCType;
  verdict: VerdictLevel;
  riskScore: number;
  summary: string;
  topTags: string[];
  country?: string;
  asn?: string;
  kevCount: number;
  malwareFamilies: string[];
  reportId: string;
}

export interface ProviderConfigStatus {
  id: ProviderId;
  name: string;
  descriptionEn: string;
  descriptionId: string;
  supportedTypes: IOCType[];
  method: string;
  failoverChain: string;
}

export interface DashboardStats {
  totalInvestigations: number;
  criticalOrMaliciousCount: number;
  suspiciousCount: number;
  cleanOrBenignCount: number;
  activeAnalyzersCount: number;
  totalAnalyzersCount: number;
  cisaKevCount: number;
  cisaKevLastUpdated: string | null;
  feodoC2Count: number;
  feodoLastUpdated: string | null;
  openPhishCount: number;
  maliciousIpFeedCount: number;
  cidrRangesCount: number;
  cacheEntriesCount: number;
  shieldCachedCount: number;
  verdictBreakdown: Record<VerdictLevel, number>;
  iocTypeBreakdown: Record<string, number>;
  recentInvestigations: Omit<
    InvestigationReport,
    'analyzers' | 'graph' | 'responsePlaybook'
  >[];
}
