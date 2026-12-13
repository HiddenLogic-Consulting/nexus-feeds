#!/usr/bin/env python3
"""Nexus Attack Intelligence feeds (HiddenLogic). Fetches public threat data and writes small, checked JSON files
for the tool's Live switch. Standard library only. A feed that fails its checks keeps the last good copy.

  feeds/kev.json       CISA Known Exploited Vulnerabilities (the fields the tool uses, CISA's own layout)
  feeds/epss.json      FIRST EPSS scores, CVEs at 1% or more, packed by year as "num:epss_permille:percentile_permille"
  feeds/exploits.json  CVEs with public exploit code: Metasploit exploit/auxiliary modules (BSD-3) and Nuclei templates (MIT),
                       packed by year as "num:flags" (1 Metasploit exploit, 2 Metasploit auxiliary, 4 Nuclei template)
  feeds/kmap.json      MITRE CTID KEV-to-ATT&CK mappings (Apache 2.0), newest release, remapped to the current ATT&CK release
  feeds/sigma.json     SigmaHQ rules per ATT&CK technique (counts, the 25 most severe, and what log each rule needs), remapped to the
                       current ATT&CK release. Rules themselves aren't copied: titles and paths only, linked to SigmaHQ (DRL 1.1)
  feeds/advisories.json  CISA joint cybersecurity advisories (AA-numbers): ID, title, dates, link, and the facts named in each:
                       ATT&CK technique IDs, ATT&CK groups and campaigns (matched by name against scripts/actor-names.json) and CVEs.
                       No advisory text is copied. Built up over runs: earlier entries are kept, recent ones re-checked for revisions
  feeds/ransomvulns.json  CVEs exploited by ransomware gangs, affiliates and initial access brokers, with the gangs and the public
                       sources for each, from BushidoUK's Ransomware Vulnerability Matrix (CC BY 4.0, attribution required)
  feeds/attack-ids.json  the current ATT&CK technique IDs and revoked-to-replacement map, cached so it is rebuilt only when ATT&CK changes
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

# ---- SigmaHQ. A small reader for the fields we need (title, status, level, tags, logsource), so the job stays standard-library only.
SIGMA_ZIP = 'https://codeload.github.com/SigmaHQ/sigma/zip/refs/heads/master'
SIGMA_DIRS = ('rules/', 'rules-emerging-threats/', 'rules-threat-hunting/')
SIGMA_TECH = re.compile(r'^attack\.(t\d{4}(?:\.\d{3})?)$')
def _yval(v):
    v = v.split(' #', 1)[0].strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in '"\'': v = v[1:-1]
    return v.strip()
def sigma_meta(text):
    """title, status, level, tags and logsource from a Sigma rule; None if it isn't one"""
    out, block, tags, ls = {}, None, [], {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith('#'): continue
        if line[0] not in ' \t-':
            k, _, v = line.partition(':'); k = k.strip(); block = k
            if k in ('title', 'status', 'level'): out[k] = _yval(v)
            elif k == 'tags' and v.strip().startswith('['): tags += [_yval(x) for x in v.strip()[1:-1].split(',')]
            continue
        st = line.strip()
        if block == 'tags' and st.startswith('- '): tags.append(_yval(st[2:]))
        elif block == 'logsource' and ':' in st and not st.startswith('- ') and len(line) - len(line.lstrip()) <= 4:
            k, _, v = st.partition(':'); k = k.strip()
            if k in ('product', 'category', 'service'): ls[k] = _yval(v).lower()
    if not out.get('title') or not ls: return None
    out['tags'] = tags; out['ls'] = '|'.join(ls.get(k, '') for k in ('product', 'category', 'service')); return out
def sigma_index(files, fix):
    """files: iterable of (path inside the repository, text). fix(T-id) -> current ID or None. Returns the feed body."""
    LV = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'informational': 4}
    per, par, lsi, n = {}, {}, {}, 0
    for path, text in files:
        m = sigma_meta(text)
        if not m or m.get('status', '').lower() in ('deprecated', 'unsupported'): continue
        ts = set()
        for tg in m['tags']:
            mm = SIGMA_TECH.match(str(tg).lower())
            if mm:
                t = fix(mm.group(1).upper())
                if t: ts.add(t)
        if not ts: continue
        n += 1; li = lsi.setdefault(m['ls'], len(lsi)); lv = m.get('level', '').lower()
        for t in ts:
            e = per.setdefault(t, [[], {}]); e[0].append([m['title'][:140], path, lv if lv in LV else '', li]); e[1][li] = e[1].get(li, 0) + 1
        for t in {x.split('.')[0] for x in ts}:          # each rule once per top-level technique, however many sub-techniques it tags
            e = par.setdefault(t, [0, {}]); e[0] += 1; e[1][li] = e[1].get(li, 0) + 1
    t_out = {}
    for t, (rules, cnt) in per.items():
        rules.sort(key=lambda r: (LV.get(r[2], 5), r[0]))
        t_out[t] = [len(rules), rules[:25], {str(k): v for k, v in cnt.items()}]
    p_out = {t: [c, {str(k): v for k, v in cnt.items()}] for t, (c, cnt) in par.items()}
    return {'n': n, 'ls': [k for k, _ in sorted(lsi.items(), key=lambda x: x[1])], 't': t_out, 'p': p_out}

def attack_ids():
    """current enterprise technique IDs and the revoked-by map, from the cached file or rebuilt when ATT&CK has a new release"""
    vkey = lambda n: tuple(int(x) for x in re.findall(r'\d+', n))
    names = [d['name'] for d in gh_json(STIX_API + 'enterprise-attack') if d['type'] == 'file']
    ver = '.'.join(map(str, max(vkey(n) for n in names if re.fullmatch(r'enterprise-attack-\d+\.\d+\.json', n))))
    p = os.path.join(OUT, 'attack-ids.json')
    if os.path.exists(p):
        c = json.load(open(p))
        if c.get('ver') == ver and 'adv' in c: return c
    objs = json.loads(get(GH + 'mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-%s.json' % ver))['objects']
    by = {o['id']: o for o in objs}
    ext = lambda o: next((r['external_id'] for r in o.get('external_references', []) if r.get('source_name') == 'mitre-attack'), None)
    cur = sorted({ext(o) for o in objs if o.get('type') == 'attack-pattern' and not o.get('revoked') and not o.get('x_mitre_deprecated') and ext(o)})
    remap = {}
    for r in objs:
        if r.get('type') == 'relationship' and r.get('relationship_type') == 'revoked-by':
            a, b = by.get(r['source_ref']), by.get(r['target_ref'])
            if a and b and a.get('type') == 'attack-pattern' and ext(a) and ext(b): remap[ext(a)] = ext(b)
    adv = sorted({m.lower() for o in objs for r in o.get('external_references', []) for m in ADV_SEED.findall(r.get('url') or '')})
    c = {'ver': ver, 'cur': cur, 'remap': remap, 'adv': adv}
    with open(p, 'w') as f: json.dump(c, f, separators=(',', ':'))
    return c
def fixer(c):
    cur, remap = set(c['cur']), c['remap']
    def fix(t):
        for _ in range(5):
            if t in cur or t not in remap: break
            t = remap[t]
        return t if t in cur else None
    return fix
def sigma():
    import zipfile
    ids = attack_ids(); fix = fixer(ids)
    z = zipfile.ZipFile(io.BytesIO(get(SIGMA_ZIP)))
    def files():
        for nm in z.namelist():
            rel = nm.split('/', 1)[1] if '/' in nm else nm
            if rel.startswith(SIGMA_DIRS) and rel.endswith('.yml'): yield rel, z.read(nm).decode('utf-8', 'replace')
    body = sigma_index(files(), fix)
    if body['n'] < 2000 or len(body['t']) < 250: raise ValueError('SigmaHQ index looks too small: %d rules, %d techniques' % (body['n'], len(body['t'])))
    date = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    m = write('sigma.json', dict({'format': 'hiddenlogic-sigma', 'date': date, 'attack': ids['ver']}, **body))
    m.update({'date': date, 'n': body['n'], 'attack': ids['ver'], 'source': 'SigmaHQ (Detection Rule License 1.1): titles and paths only'}); return m

CISA = 'https://www.cisa.gov'
ADV_RSS = CISA + '/cybersecurity-advisories/cybersecurity-advisories.xml'
# Where advisory IDs come from: the RSS feed (new ones, every run) and the site map (every page on cisa.gov, so the whole
# history, also every run: it is a handful of files). The listing pages were dropped in December 2026: they never contained
# advisory links when fetched (the list is drawn by the page's script).
ADV_SEED = re.compile(r'cisa\.gov/\S*?\b(aa\d{2}-\d{3}[a-z])\b', re.I)
ADV_RE = re.compile(r'/news-events/cybersecurity-advisories/(aa\d{2}-\d{3}[a-z])\b', re.I)
# Joint products without an AA number (fact sheets such as "US Government Partners Urge Hardening Industrial Refrigeration
# and Cold Chain Monitoring Systems", 5 Nov 2026) live under the same path with a readable slug. Kept by slug, lower case.
ADV_ANY = re.compile(r'/news-events/cybersecurity-advisories/([a-z0-9][a-z0-9-]{5,118}[a-z0-9])(?=["\'<\s?#/]|$)', re.I)
ADV_ID = re.compile(r'aa\d{2}-(?!000)\d{3}[a-z]?', re.I)   # a few real advisories have no letter (AA23-108)
ADV_SLUG = re.compile(r'[a-z0-9][a-z0-9-]{5,118}[a-z0-9]')
TECH_RE = re.compile(r'(?<![\w.])T(1\d{3})(?:\.(\d{3}))?(?!\w|\.\d)')
CVE_ANY = re.compile(r'\bCVE-(\d{4})-(\d{4,7})\b')
MONTHS = {m: i + 1 for i, m in enumerate(('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'))}
ADV_NEW, ADV_RECHECK = 150, 120
ADV_MV = 2   # matcher version: an advisory read with an older matcher is read again

def page_text(html):
    """the advisory's main content as plain text: scripts, styles, menus and footers dropped"""
    import html as H
    m = re.search(r'<main\b.*?</main>', html, re.S | re.I) or re.search(r'<article\b.*?</article>', html, re.S | re.I)
    h = m.group(0) if m else html
    h = re.sub(r'<(script|style|nav|footer|header)\b.*?</\1>', ' ', h, flags=re.S | re.I)
    return re.sub(r'\s+', ' ', H.unescape(re.sub(r'<[^>]+>', ' ', h))).strip()

def adv_date(aid):
    """AA-numbers carry the year and day of the year: AA23-320A was released on day 320 of 2023"""
    from datetime import date, timedelta
    m = re.match(r'aa(\d{2})-(\d{3})', aid, re.I)
    if not m: return ''
    y, d = 2000 + int(m.group(1)), int(m.group(2))
    if not 1 <= d <= 366: return ''
    return (date(y, 1, 1) + timedelta(days=d - 1)).isoformat()

def named_date(text, label):
    m = re.search(label + r'\W{0,20}(' + '|'.join(MONTHS) + r') (\d{1,2}), (\d{4})', text)
    return '%s-%02d-%02d' % (m.group(3), MONTHS[m.group(1)], int(m.group(2))) if m else ''

RVM = GH + 'BushidoUK/Ransomware-Vulnerability-Matrix/main/'
RVM_FILES = ('Applications', 'Drivers', 'FileTransferServers', 'Linux', 'Microsoft', 'NetworkEdge', 'RMM_Tools', 'Virtualization')
def ransomvulns():
    """Parse the matrix's Markdown tables (Product | CVE(s) | Ransomware Group(s) | Source(s)). Gang marks: trailing * = affiliate,
    leading * = initial access broker, trailing + = suspected state-sponsored. Only CVE IDs, product names, gang names and source links are kept."""
    gangs, cves, files, alias = {}, {}, 0, {}
    readme = get(RVM + 'README.md').decode('utf-8', 'replace')
    names = sorted(set(re.findall(r'Vulnerabilities/([A-Za-z0-9_]+)\.md', readme)) | set(RVM_FILES))
    for f in names:
        try: text = get(RVM + 'Vulnerabilities/' + f + '.md').decode('utf-8', 'replace')
        except Exception: continue
        files += 1
        for line in text.splitlines():
            if not line.startswith('|') or line.startswith('|-') or 'CVE(s)' in line: continue
            c = [x.strip() for x in line.strip().strip('|').split('|')]
            if len(c) < 4: continue
            ids = sorted(set(re.findall(r'CVE-\d{4}-\d{4,7}', c[1].replace('\u2013', '-').replace('\u2014', '-'))))
            if not ids: continue
            gl = []
            for g in re.split(r',|;', c[2]):
                g = re.sub(r'\s+', ' ', g).strip()
                if not g or len(g) > 60: continue
                t = 'i' if g.startswith('*') else 'a' if g.endswith('*') else 'g'; st = 1 if g.rstrip('*').endswith('+') else 0
                n = g.strip('*+ ').strip()
                if not n: continue
                key = re.sub(r'[^a-z0-9]', '', n.lower())  # BlackBasta and Black Basta are one gang: the first spelling seen is kept
                n = alias.setdefault(key, n)
                if n not in gangs: gangs[n] = {'t': t, 's': st}
                if n not in gl: gl.append(n)
            src = re.findall(r'\((https://[^)\s]+)\)', c[3])[:4]
            prod = re.sub(r'[`*\[\]]', '', c[0])[:100]
            for cid in ids:
                x = cves.setdefault(cid, {'p': prod, 'g': [], 'u': []})
                for n in gl:
                    if n not in x['g']: x['g'].append(n)
                for u in src:
                    if u not in x['u'] and len(x['u']) < 4: x['u'].append(u[:300])
    if files < 5 or len(cves) < 80: raise ValueError('ransomware matrix looks too small: %d files, %d CVEs' % (files, len(cves)))
    G = sorted(gangs); gi = {n: k for k, n in enumerate(G)}
    out = {'format': 'hiddenlogic-ransomvulns', 'date': datetime.now(timezone.utc).strftime('%Y-%m-%d'), 'source': 'https://github.com/BushidoUK/Ransomware-Vulnerability-Matrix', 'licence': 'CC BY 4.0',
           'credit': 'Ransomware Vulnerability Matrix by BushidoUK (CC BY 4.0), reduced to CVE, product, group and source links',
           'g': [[n, gangs[n]['t'], gangs[n]['s']] for n in G], 'c': {cid: [x['p'], [gi[n] for n in x['g']], x['u']] for cid, x in sorted(cves.items())}, 'n': len(cves)}
    m = write('ransomvulns.json', out); m.update({'date': out['date'], 'n': len(cves), 'source': out['source']}); return m

def actor_matcher():
    names = json.load(open(os.path.join(os.path.dirname(__file__), 'actor-names.json')))['g']
    owners = {}
    for gid, v in names.items():
        for n in v['n']: owners.setdefault(n, set()).add(gid)
    # a name more than one group claims (APT41 is also listed against Winnti Group) counts only for the group whose ATT&CK name it is
    keep = lambda gid, n: len(owners[n]) == 1 or names[gid]['n'][0] == n
    pats = [(gid, n, re.compile(r'(?<![\w-])' + re.escape(n) + r'(?![\w-])')) for gid, v in names.items() for n in v['n'] if keep(gid, n)]
    def match(text):
        hits = []
        for gid, n, rx in pats:
            if n in text: hits += [(m.start(), m.end(), gid, n) for m in rx.finditer(text)]
        # a name inside a longer name found at the same place doesn't count: "Pioneer" in "Pioneer Kitten"
        hits.sort(key=lambda h: (h[0], -(h[1] - h[0])))
        found, end = {}, -1
        for a, b, gid, n in hits:
            if b <= end: continue
            if a >= end or b > end: end = max(end, b)
            found.setdefault(gid, n)
        return found
    return match

def advisory(aid, fix, match, first=''):
    url = CISA + '/news-events/cybersecurity-advisories/' + aid.lower()
    html = get(url).decode('utf-8', 'replace')
    t = re.search(r'<h1\b[^>]*>(.*?)</h1>', html, re.S | re.I) or re.search(r'<title>(.*?)</title>', html, re.S | re.I)
    import html as H
    title = re.sub(r'\s+', ' ', H.unescape(re.sub(r'<[^>]+>', '', t.group(1)))).strip() if t else ''
    title = re.sub(r'\s*\|\s*CISA\s*$', '', title)[:200]
    text = page_text(html)
    tech = set()
    for a, b in TECH_RE.findall(text):
        f = fix('T' + a + ('.' + b if b else ''))
        if f: tech.add(f)
    cves = sorted({'CVE-%s-%s' % m for m in CVE_ANY.findall(text)})
    grp = match(text)
    aa = bool(ADV_ID.fullmatch(aid))
    date = named_date(text, 'Release Date') or (adv_date(aid) if aa else '') or named_date(text, 'Publication') or first
    return {'id': aid.upper() if aa else aid.lower(), 'kind': 'aa' if aa else 'joint', 'title': title, 'date': date, 'revised': named_date(text, 'Last Revised'),
            'url': url, 'tech': sorted(tech), 'groups': sorted(grp), 'named': [grp[g] for g in sorted(grp)], 'cves': cves[:200], 'mv': ADV_MV}

def adv_ids(text):
    """advisory IDs and joint-product slugs linked in a page, RSS feed or site map"""
    out = {m.lower() for m in ADV_RE.findall(text)}
    for m in ADV_ANY.findall(text):
        m = m.lower()
        if ADV_ID.match(m): m = ADV_ID.match(m).group(0)
        if re.match(r'aa\d{2}-\d', m) and not ADV_ID.fullmatch(m): continue   # AA-like but not an advisory (aa21-0000a is an ATT&CK table page)
        if ADV_ID.fullmatch(m) or (ADV_SLUG.fullmatch(m) and '--' not in m and not m.startswith(('page', 'feed'))): out.add(m)
    return out

def advisories():
    ids = attack_ids(); fix = fixer(ids); match = actor_matcher()
    p = os.path.join(OUT, 'advisories.json')
    old = json.load(open(p)) if os.path.exists(p) else {}
    prev = {(a['id'].upper() if ADV_ID.fullmatch(a['id']) else a['id'].lower()): a for a in old.get('items', [])}
    for k in [k for k in prev if re.match(r'aa\d{2}-\d', k, re.I) and not ADV_ID.fullmatch(k)]: del prev[k]   # AA-like pages that aren't advisories
    for a in prev.values():   # items read before kinds existed, or before AA IDs without a letter were recognised
        if ADV_ID.fullmatch(a['id']): a['id'], a['kind'] = a['id'].upper(), 'aa'
        else: a.setdefault('kind', 'joint')
    seen, notes = set(), []   # notes: what each source gave, kept in the manifest so a failed source shows without the run log
    try:
        rss = get(ADV_RSS, tries=2).decode('utf-8', 'replace'); got = adv_ids(rss)
        notes.append('rss: %d linked, %d new (%d bytes)' % (len(got), len(got - {k.lower() for k in prev}), len(rss))); seen |= got
        from collections import Counter   # where the feed's items point, so joint products published elsewhere on cisa.gov can be found
        where = Counter('/'.join(u.split('/')[3:5]) for u in re.findall(r'<link>\s*(https://www\.cisa\.gov/[^<\s]+)\s*</link>', rss))
        notes.append('rss links: ' + ', '.join('%s %d' % kv for kv in where.most_common(6)))
        titles = []
        for it in re.findall(r'<item\b.*?</item>', rss, re.S):
            t = re.search(r'<title>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</title>', it, re.S); u = re.search(r'<link>\s*https://www\.cisa\.gov/([^<\s]+)', it)
            if t and u and not re.match(r'news-events/(?:cybersecurity-advisories|ics-advisories|ics-medical-advisories|alerts)/', u.group(1)): titles.append(re.sub(r'\s+', ' ', t.group(1)).strip()[:70])
        if titles: notes.append('rss elsewhere: ' + ' | '.join(titles[:4]))
    except Exception as e: notes.append('rss: not read: %s' % str(e)[:80]); print('advisories: RSS not read:', e, file=sys.stderr)
    seen |= set(ids.get('adv', []))   # advisories ATT&CK itself cites, a seed for the history
    seen |= {i.lower() for i in old.get('queue', []) if ADV_ID.fullmatch(i) or ADV_SLUG.fullmatch(i.lower())}   # found before, not yet read
    full = bool(old.get('history'))
    try:   # the site map lists every page on cisa.gov, advisories included
        idx = get(CISA + '/sitemap.xml', tries=2).decode('utf-8', 'replace')
        subs = re.findall(r'<loc>\s*([^<\s]+)\s*</loc>', idx) if '<sitemapindex' in idx else []
        found = adv_ids(idx); bad = 0
        for u in subs[:40]:
            if not u.startswith(CISA): continue
            try: found |= adv_ids(get(u, tries=2).decode('utf-8', 'replace'))
            except Exception as e: bad += 1; print('advisories: site map part not read: %s' % e, file=sys.stderr)
            time.sleep(1)
        notes.append('sitemap: %d linked (%d AA, %d joint), %d new, %d of %d parts unread' % (len(found), sum(1 for x in found if ADV_ID.fullmatch(x)), sum(1 for x in found if not ADV_ID.fullmatch(x)), len(found - {k.lower() for k in prev} - seen), bad, len(subs)))
        seen |= found
        if sum(1 for x in found if ADV_ID.fullmatch(x)) >= 50: full = True
    except Exception as e: notes.append('sitemap: not read: %s' % str(e)[:80])
    today = datetime.now(timezone.utc).date().isoformat()
    from datetime import date
    recent = lambda a: a.get('date') and (date.fromisoformat(today) - date.fromisoformat(a['date'])).days <= ADV_RECHECK
    K = (lambda i: i.upper() if ADV_ID.fullmatch(i) else i.lower())
    todo = [i for i in sorted(seen, key=lambda i: (bool(ADV_ID.fullmatch(i)), i), reverse=True) if K(i) not in prev][:ADV_NEW] + [a['id'].lower() for a in prev.values() if recent(a)]
    todo += [a['id'].lower() for a in prev.values() if a.get('mv') != ADV_MV and a['id'].lower() not in todo][:ADV_NEW]
    fails = 0
    for aid in todo:
        try: prev[K(aid)] = advisory(aid, fix, match, (prev.get(K(aid)) or {}).get('date') or today); time.sleep(1.5)
        except Exception as e: fails += 1; print('advisories: %s not read: %s' % (aid, e), file=sys.stderr)
    items = sorted(prev.values(), key=lambda a: (a.get('date', ''), a['id']), reverse=True)
    queue = sorted((K(i) for i in seen if K(i) not in prev), reverse=True)[:2000]; left = len(queue)
    if len(items) < 10: raise ValueError('only %d advisories found' % len(items))
    if sum(1 for a in items if a['tech']) < 5: raise ValueError('too few advisories with ATT&CK technique IDs')
    m = write('advisories.json', {'format': 'hiddenlogic-advisories', 'date': today, 'attack': ids['ver'], 'source': 'CISA cybersecurity advisories', 'history': full, 'queue': queue, 'count': len(items), 'items': items})
    m.update({'date': today, 'n': len(items), 'withTech': sum(1 for a in items if a['tech']), 'joint': sum(1 for a in items if a.get('kind') == 'joint'), 'unread': fails, 'queued': left, 'sources': notes[:10], 'source': 'CISA cybersecurity advisories and joint fact sheets (facts only: IDs, titles, dates, links, techniques, groups named, CVEs)'}); return m

def main():
    os.makedirs(OUT, exist_ok=True)
    mpath = os.path.join(OUT, 'manifest.json')
    man = json.load(open(mpath)) if os.path.exists(mpath) else {'format': 'hiddenlogic-nexus-feeds', 'feeds': {}}
    errors = []
    jobs = (('kev', kev), ('epss', epss), ('exploits', exploits), ('kmap', lambda: kmap(man['feeds'].get('kmap'))), ('sigma', sigma), ('advisories', advisories), ('ransomvulns', ransomvulns))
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
