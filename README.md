# Nexus feeds

Public threat data for HiddenLogic's Nexus Attack Intelligence platform, refreshed every 6 hours by a GitHub Action.

| File | What it is | Source |
|---|---|---|
| `feeds/kev.json` | CISA Known Exploited Vulnerabilities (the fields the tool uses) | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| `feeds/epss.json` | EPSS scores for CVEs scoring 1% or more | [FIRST EPSS](https://www.first.org/epss/) |
| `feeds/exploits.json` | CVEs with public exploit code: referenced by a Metasploit module or a Nuclei template | [Metasploit Framework](https://github.com/rapid7/metasploit-framework) (BSD-3-Clause, © Rapid7), [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates) (MIT, © ProjectDiscovery) |
| `feeds/kmap.json` | MITRE CTID's KEV-to-ATT&CK mapping, newest release, remapped to the current ATT&CK release | [CTID Mappings Explorer](https://github.com/center-for-threat-informed-defense/mappings-explorer) (Apache-2.0) |
| `feeds/sigma.json` | SigmaHQ detection rules per ATT&CK technique: counts, the 25 most severe (titles and paths only) and which log each rule needs | [SigmaHQ](https://github.com/SigmaHQ/sigma) (Detection Rule License 1.1; rules aren't copied) |
| `feeds/advisories.json` | CISA joint cybersecurity advisories (AA-numbers) and joint fact sheets without an AA number (kind `joint`, kept by their page name): ID, title, dates and link, plus the ATT&CK technique IDs, ATT&CK groups and campaigns, and CVEs each one names. No advisory text is copied | [CISA cybersecurity advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) (US government work); group names matched using `scripts/actor-names.json` (ATT&CK, MISP galaxy CC0, APT Groups and Operations CC BY 4.0, Microsoft actor naming) |
| `feeds/ransomvulns.json` | CVEs exploited by ransomware gangs, affiliates and initial access brokers: the gangs and the public sources for each. Only CVE IDs, product names, gang names and source links are kept | [Ransomware Vulnerability Matrix](https://github.com/BushidoUK/Ransomware-Vulnerability-Matrix) by BushidoUK (CC BY 4.0) |
| `feeds/attack-ids.json` | Current ATT&CK technique IDs and replacements for retired ones, cached so it's rebuilt only when ATT&CK changes | [MITRE ATT&CK](https://attack.mitre.org) |
| `feeds/manifest.json` | When each feed was built and a SHA-256 of each file | |

This repository holds public data and the script that fetches it, nothing else. A feed that fails its checks keeps the last good copy.
EPSS is published by FIRST and computed by Empirical Security. KEV is published by CISA. The CTID mapping is only rebuilt when CTID publishes a new release or ATT&CK changes.

**Advisory discovery (December 2026).** New advisories come from CISA's RSS feed and the cisa.gov site map, both read on every run; the manifest's `sources` notes say what each gave (`rss: …`, `sitemap: …`), so a source that stops working shows without the run log. The listing pages are no longer read: fetched by the job they never contained advisory links.
