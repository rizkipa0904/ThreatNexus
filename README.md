# THREATNEXUS // Enterprise Threat Intelligence & Detection Engineering Platform

An enterprise-grade, **100% keyless & stateless** Threat Intelligence Aggregator, IOC Link-Analysis Workbench, and **Apache Lucene / Sigma / Suricata Detection Engineering** platform engineered for **Vercel Serverless Free Tier**.

## Key Capabilities Beyond IntelOwl

- **30+ Global Threat Intelligence Sources Across 20 Parallel Modules (Zero API Keys Required)**:
  - **Multi-AV & SOC Abuse Reputation**: **VirusTotal Multi-AV & Sandbox Consensus** and **AbuseIPDB S100 Verified Reputation (`92,800+` active ~100% confidence reported IPs)** alongside Team Cymru MHR.
  - **Exposure & BGP**: Shodan InternetDB, Multi-Provider Geolocation (`ip-api` → `IPinfo` → `RIPE Stat`), Team Cymru BGP Route Prefix DNS, IANA/ARIN/RIPE RDAP WHOIS & Newly Registered Domain (`<30d`) detector, 3-Tier Certificate Transparency Subdomains (`crt.sh` → `CertSpotter` → `HackerTarget`), SSRF-Safe X.509 TLS Inspector.
  - **Cybercrime Subnets & Blocklists**: Bitwise CIDR subnet matching against **Spamhaus DROP**, **FireHOL Level-1**, & **StopForumSpam Toxic CIDRs**, plus O(1) hash indexing of `60,000+` active attacker/scanner IPs across **Blocklist.de**, **IPsum (30+ Lists)**, **GreenSnow**, **CINS Army**, **Proofpoint EmergingThreats**, and **Official Tor Bulk Exit Nodes**.
  - **Real-Time DNSBL, Malware, Phishing & C2**: Parallel DNSBL lookups (**DroneBL**, **Barracuda BRBL**, **SpamCop**, **SORBS**, **SURBL**), **AlienVault OTX**, **abuse.ch Feodo C2**, **abuse.ch SSLBL**, **URLScan.io**, **OpenPhish**, **Phishing.Database**, **Team Cymru Malware Hash Registry (MHR)**, and **GreyNoise RIOT / NIST NSRL** false-positive dampening.
  - **Vulnerability & TTP Intelligence**: **CISA KEV**, **FIRST.org EPSS 30-Day AI Exploit Probability**, **CIRCL CVE v5.1** + **NIST NVD v2.0** failover, and **MITRE ATT&CK Enterprise** mapping.
- **Zero-Rate-Limit Resilience Shield**:
  - Combines *Singleflight Request Coalescing*, *Stale-While-Revalidate (SWR)* memory backup, *Per-Host Token Pacing*, and *Multi-Provider Failover Chains*.
- **Apache Lucene Query Hunting & Detection Engineering**:
  - Auto-generates tailored **Apache Lucene** hunting queries (Network, C2 Beaconing, DNS Wildcard, HTTP/TLS Proxy, Endpoint Hash, WAF CVE, & Multi-Entity Pivot), **Sigma Rules (`.yml`)**, **Suricata IDS (`.rules`)**, **YARA (`.yar`)**, Firewall CLI (`nftables/iptables`, `MikroTik RouterOS`, `FortiGate`, `Cloudflare WAF`), and KQL/SPL queries.
  - Built-in interactive **Client-Side Lucene Hunting Console** over your Browser `IndexedDB` case archive and batch triage results.
- **100% Client Browser Storage & Hardened AppSec**:
  - Zero server databases — cases and cache live exclusively in your **Browser `IndexedDB`**.
  - Hardened with SSRF & DNS-Rebinding blocks, strict CSP, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and sliding-window API rate limiting.
  - Bilingual UI & intelligence synthesis: **English (Default)** & **Bahasa Indonesia (`EN | ID`)**.

## Local Development

```bash
npm install
npm run build
npm start
```
