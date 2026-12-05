#!/usr/bin/env python3
"""Nexus Attack Intelligence feeds (HiddenLogic). Fetches public threat data and writes small, checked JSON files
for the tool's Live switch. Standard library only. A feed that fails its checks keeps the last good copy.

  feeds/kev.json       CISA Known Exploited Vulnerabilities (the fields the tool uses, CISA's own layout)
  feeds/epss.json      FIRST EPSS scores, CVEs at 1% or more, packed by year as "num:epss_permille:percentile_permille"
  feeds/manifest.json  what each feed holds, when it was built, and a SHA-256 of each file
"""
import csv, gzip, hashlib, io, json, os, sys, time, urllib.request
from datetime import datetime, timezone

OUT = os.path.join(os.path.dirname(__file__), '..', 'feeds')
UA = {'User-Agent': 'HiddenLogic-Nexus-feeds/1.0 (+https://hiddenlogic.co.uk)'}
KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
EPSS_MIN = 0.01

def get(url, tries=3):
    for k in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
                return r.read()
        except Exception as e:
            if k == tries - 1: raise
            time.sleep(10 * (k + 1))

def write(name, obj):
    raw = json.dumps(obj, separators=(',', ':'), ensure_ascii=False).encode()
    with open(os.path.join(OUT, name), 'wb') as f: f.write(raw)
    return {'file': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def kev():
    j = json.loads(get(KEV_URL))
    L = j.get('vulnerabilities') or []
    keep = ('cveID', 'vendorProject', 'product', 'vulnerabilityName', 'dateAdded', 'dueDate', 'knownRansomwareCampaignUse')
    out = [{k: str(v.get(k, ''))[:300] for k in keep} for v in L if isinstance(v, dict) and str(v.get('cveID', '')).startswith('CVE-')]
    if len(out) < 1000: raise ValueError('KEV looks too small: %d entries' % len(out))
    rel = str(j.get('dateReleased', ''))[:10]
    if not rel: raise ValueError('KEV has no release date')
    m = write('kev.json', {'catalogVersion': str(j.get('catalogVersion', ''))[:40], 'dateReleased': rel, 'count': len(out), 'vulnerabilities': out})
    m.update({'date': rel, 'n': len(out), 'source': KEV_URL}); return m

def epss():
    text = gzip.decompress(get(EPSS_URL)).decode('utf-8')
    lines = text.splitlines(); meta = {}
    if lines and lines[0].startswith('#'):
        for kv in lines[0][1:].split(','):
            if ':' in kv: k, v = kv.split(':', 1); meta[k.strip()] = v.strip()
        lines = lines[1:]
    r = csv.DictReader(lines); y = {}; n = tot = 0
    for row in r:
        tot += 1
        try: e = float(row['epss']); p = float(row['percentile'])
        except (KeyError, ValueError): continue
        if not (0 <= e <= 1 and 0 <= p <= 1) or e < EPSS_MIN: continue
        parts = row['cve'].split('-')
        if len(parts) != 3 or parts[0] != 'CVE': continue
        y.setdefault(parts[1], []).append('%s:%d:%d' % (parts[2], round(e * 1000), round(p * 1000))); n += 1
    date = meta.get('score_date', '')[:10]
    if tot < 200000: raise ValueError('EPSS looks too small: %d rows' % tot)
    if not date: raise ValueError('EPSS has no score date')
    m = write('epss.json', {'format': 'hiddenlogic-epss', 'model': meta.get('model_version', '')[:40], 'date': date, 'min': EPSS_MIN, 'n': n, 'total': tot, 'y': {k: ','.join(v) for k, v in sorted(y.items())}})
    m.update({'date': date, 'n': n, 'total': tot, 'source': EPSS_URL}); return m

def main():
    os.makedirs(OUT, exist_ok=True)
    mpath = os.path.join(OUT, 'manifest.json')
    man = json.load(open(mpath)) if os.path.exists(mpath) else {'format': 'hiddenlogic-nexus-feeds', 'feeds': {}}
    errors = []
    for name, fn in (('kev', kev), ('epss', epss)):
        try:
            man['feeds'][name] = dict(fn(), checked=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%MZ'))
            print(name, 'ok', man['feeds'][name]['n'])
        except Exception as e:
            errors.append('%s: %s' % (name, e)); print(name, 'FAILED, keeping the last good copy:', e, file=sys.stderr)
            if name in man['feeds']: man['feeds'][name]['lastError'] = str(e)[:200]
    man['built'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%MZ')
    with open(mpath, 'w') as f: json.dump(man, f, indent=1)
    if len(errors) == 2: sys.exit(1)

if __name__ == '__main__':
    main()
