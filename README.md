# Nexus feeds

Public threat data for HiddenLogic's Nexus Attack Intelligence platform, refreshed every 6 hours by a GitHub Action.

| File | What it is | Source |
|---|---|---|
| `feeds/kev.json` | CISA Known Exploited Vulnerabilities (the fields the tool uses) | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| `feeds/epss.json` | EPSS scores for CVEs scoring 1% or more | [FIRST EPSS](https://www.first.org/epss/) |
| `feeds/manifest.json` | When each feed was built and a SHA-256 of each file | |

This repository holds public data and the script that fetches it, nothing else. A feed that fails its checks keeps the last good copy.
EPSS is published by FIRST and computed by Empirical Security. KEV is published by CISA.
