#!/usr/bin/env python3
"""Nexus Attack Intelligence feeds (HiddenLogic). Fetches public threat data and writes small, checked JSON files
for the tool's Live switch. Standard library only. A feed that fails its checks keeps the last good copy.

  feeds/kev.json       CISA Known Exploited Vulnerabilities (the fields the tool uses, CISA's own layout)
  feeds/epss.json      FIRST EPSS scores, CVEs at 1% or more, packed by year as "num:epss_permille:percentile_permille"
  feeds/exploits.json  CVEs with public exploit code: Metasploit exploit/auxiliary modules (BSD-3) and Nuclei templates (MIT),
                       packed by year as "num:flags" (1 Metasploit exploit, 2 Metasploit auxiliary, 4 Nuclei template)
  feeds/kmap.json      MITRE CTID KEV-to-ATT&CK mappings (Apache 2.0), newest release, remapped to the current ATT&CK release
  feeds/manifest.json  what each feed holds, when it was built, and a SHA-256 of each file
"""
import csv, gzip, hashlib, io, json, os, sys, time, urllib.request
from datetime import datetime, timezone

OUT = os.path.join(os.path.dirname(__file__), '..', 'feeds')
UA = {'User-Agent': 'HiddenLogic-Nexus-feeds/1.0 (+https://hiddenlogic.co.uk)'}
KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz'
EPSS_MIN = 0.01
GH = 'https://raw.githubusercontent.com/'
MSF_URL = GH + 'rapid7/metasploit-framework/master/db/modules_metadata_base.json'
NUC_URL = GH + 'projectdiscovery/nuclei-templates/main/cves.json'
CTID_API = 'https://api.github.com/repos/center-for-threat-informed-defense/mappings-explorer/contents/mappings/kev'
STIX_API = 'https://api.github.com/repos/mitre-attack/attack-stix-data/contents/'
STIX = {'enterprise': GH + 'mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json',
        'mobile': GH + 'mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json'}
import re
CVE_RE = re.compile(r'^CVE-(\d{4})-(\d{4,7})$')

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

def exploits():
    msf = json.loads(get(MSF_URL)); nuc = [json.loads(l) for l in get(NUC_URL).decode('utf-8').splitlines() if l.strip()]
    if len(msf) < 3000: raise ValueError('Metasploit metadata looks too small: %d modules' % len(msf))
    if len(nuc) < 2000: raise ValueError('Nuclei CVE list looks too small: %d templates' % len(nuc))
    flags = {}
    for v in msf.values():
        bit = {'exploit': 1, 'auxiliary': 2}.get(v.get('type'))
        if not bit: continue
        for r in v.get('references') or []:
            m = CVE_RE.match(str(r).upper())
            if m: flags[m.group(0)] = flags.get(m.group(0), 0) | bit
    for x in nuc:
        m = CVE_RE.match(str(x.get('ID', '')).upper())
        if m: flags[m.group(0)] = flags.get(m.group(0), 0) | 4
    y = {}
    for c, f in sorted(flags.items()):
        _, yr, num = c.split('-'); y.setdefault(yr, []).append('%s:%d' % (num, f))
    date = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    m = write('exploits.json', {'format': 'hiddenlogic-exploits', 'date': date, 'n': len(flags), 'msf': sum(1 for f in flags.values() if f & 1), 'nuclei': sum(1 for f in flags.values() if f & 4), 'y': {k: ','.join(v) for k, v in y.items()}})
    m.update({'date': date, 'n': len(flags), 'source': 'Metasploit Framework (BSD-3-Clause), Nuclei templates (MIT)'}); return m

def gh_json(url):
    h = dict(UA, Accept='application/vnd.github+json')
    tok = os.environ.get('GITHUB_TOKEN')
    if tok: h['Authorization'] = 'Bearer ' + tok
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=60) as r: return json.loads(r.read())

def kmap(prev):
    vkey = lambda n: tuple(int(x) for x in re.findall(r'\d+', n))
    att = sorted([d['name'] for d in gh_json(CTID_API) if d['type'] == 'dir' and d['name'].startswith('attack-')], key=vkey)[-1]
    kevs = [d['name'] for d in gh_json(CTID_API + '/' + att) if d['type'] == 'dir' and d['name'].startswith('kev-')]
    kv = sorted(kevs, key=lambda n: (n[-4:], n))[-1]                     # kev-MM.DD.YYYY: newest by year, then date
    # the current ATT&CK release, from the versioned file names: no big download unless something changed
    names = [d['name'] for d in gh_json(STIX_API + 'enterprise-attack') if d['type'] == 'file']
    ver = '.'.join(map(str, max(vkey(n) for n in names if re.fullmatch(r'enterprise-attack-\d+\.\d+\.json', n))))
    if prev and prev.get('kev') == kv[4:] and prev.get('attack') == att[7:] and prev.get('remappedTo') == ver:
        return None                                                     # nothing new: keep the current file
    stix_v = {}
    for dom in STIX:
        objs = json.loads(get(GH + 'mitre-attack/attack-stix-data/master/%s-attack/%s-attack-%s.json' % (dom, dom, ver)))['objects']
        stix_v[dom] = ver, objs
    T = {'exploitation_technique': 'e', 'primary_impact': 'p', 'secondary_impact': 's'}; out = {}
    for dom in ('enterprise', 'mobile'):
        files = [d for d in gh_json(CTID_API + '/' + att + '/' + kv + '/' + dom) if d['type'] == 'file' and d['name'].endswith('.json')]
        if not files: continue
        mj = json.loads(get(files[0]['download_url']))
        objs = stix_v[dom][1]; by = {o['id']: o for o in objs}
        ext = lambda o: next((r['external_id'] for r in o.get('external_references', []) if r.get('source_name') == 'mitre-attack'), None)
        cur = {ext(o) for o in objs if o.get('type') == 'attack-pattern' and not o.get('revoked') and not o.get('x_mitre_deprecated') and ext(o)}
        remap = {}
        for r in objs:
            if r.get('type') == 'relationship' and r.get('relationship_type') == 'revoked-by':
                a, b = by.get(r['source_ref']), by.get(r['target_ref'])
                if a and b and a.get('type') == 'attack-pattern' and ext(a) and ext(b): remap[ext(a)] = ext(b)
        def fix(t):
            for _ in range(5):
                if t in cur or t not in remap: break
                t = remap[t]
            return t if t in cur else None
        d = {}
        for x in mj.get('mapping_objects', []):
            t = T.get(x.get('mapping_type')); tid = fix(x.get('attack_object_id') or ''); cve = str(x.get('capability_id', ''))
            if t and tid and CVE_RE.match(cve) and [t, tid] not in d.setdefault(cve, []): d[cve].append([t, tid])
        out[dom] = d
    if len(out.get('enterprise', {})) < 100: raise ValueError('CTID KEV mapping looks too small')
    m = write('kmap.json', {'format': 'hiddenlogic-kmap', 'kev': kv[4:], 'attack': att[7:], 'remappedTo': ver, 'm': out})
    m.update({'date': datetime.now(timezone.utc).strftime('%Y-%m-%d'), 'kev': kv[4:], 'attack': att[7:], 'remappedTo': ver, 'n': len(out.get('enterprise', {})), 'source': 'MITRE CTID Mappings Explorer (Apache-2.0)'}); return m

def main():
    os.makedirs(OUT, exist_ok=True)
    mpath = os.path.join(OUT, 'manifest.json')
    man = json.load(open(mpath)) if os.path.exists(mpath) else {'format': 'hiddenlogic-nexus-feeds', 'feeds': {}}
    errors = []
    jobs = (('kev', kev), ('epss', epss), ('exploits', exploits), ('kmap', lambda: kmap(man['feeds'].get('kmap'))))
    for name, fn in jobs:
        try:
            r = fn(); now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%MZ')
            if r is None: man['feeds'][name]['checked'] = now; man['feeds'][name].pop('lastError', None); print(name, 'unchanged'); continue
            man['feeds'][name] = dict(r, checked=now)
            print(name, 'ok', man['feeds'][name]['n'])
        except Exception as e:
            errors.append('%s: %s' % (name, e)); print(name, 'FAILED, keeping the last good copy:', e, file=sys.stderr)
            if name in man['feeds']: man['feeds'][name]['lastError'] = str(e)[:200]
    man['built'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%MZ')
    with open(mpath, 'w') as f: json.dump(man, f, indent=1)
    if len(errors) == len(jobs): sys.exit(1)

if __name__ == '__main__':
    main()
