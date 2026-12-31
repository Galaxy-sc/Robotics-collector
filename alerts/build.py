"""Builds data/alerts.json from GitHub advisories, NVD and the collected database (data/items.jsonl).
No AI: versions and severity come from the sources."""
import datetime as dt, json, os, re, time, urllib.parse, urllib.request
import robot_risks

NOW = dt.datetime.now(dt.timezone.utc)
OUT = 'data/alerts.json'
DB = 'data/items.jsonl'
URGENT_DAYS = 90  # older than this goes to the backlog tab, unless actively exploited
OTHER = 'Other robotics'

def get(url, headers={}):
    time.sleep(7 if 'nvd.nist' in url else 1)  # NVD allows 5 requests per 30 s without a key
    req = urllib.request.Request(url, headers={'User-Agent': 'robotics-alerts', **headers})
    with urllib.request.urlopen(req, timeout=60) as res:
        return json.load(res)

KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
POC = re.compile(r'proof[- ]of[- ]concept|\bPoC\b|exploit (is|has been)( made)? (public|disclosed|released)', re.I)

CONDITIONAL = r'when .+ enabled|DDS[- ]Security|Discovery Server|wildcard'

def classify(r):
    if not r['evidence']:
        return 'info'
    if r['exploited'] or r['confirmed']:
        return 'alert'
    m = dict(p.split(':', 1) for p in (r['vector'] or '').split('/') if ':' in p)
    if m.get('AV') not in ('N', 'A'):
        return 'info' if m else 'warn'
    title = r['title']
    easy = m.get('PR') == 'N' and m.get('AC') == 'L' and 'H' in (m.get('C'), m.get('I'), m.get('VC'), m.get('VI'))
    dos_only = re.search(r'denial[- ]of[- ]service|\bDoS\b', title, re.I) and not re.search(r'RCE|code execution', title, re.I)
    return 'alert' if easy and not dos_only and not re.search(CONDITIONAL, title, re.I) else 'warn'

def from_github(repo):
    auth = {'Authorization': 'Bearer ' + os.environ['GITHUB_TOKEN']} if os.environ.get('GITHUB_TOKEN') else {}
    for a in get(f'https://api.github.com/repos/{repo}/security-advisories?per_page=100&state=published', auth):
        if a.get('withdrawn_at'):
            continue
        cvss = a.get('cvss') or {}
        yield {'id': a.get('cve_id') or a['ghsa_id'], 'title': a['summary'], 'url': a['html_url'],
               'published': a['published_at'][:10], 'vector': cvss.get('vector_string'), 'score': cvss.get('score'),
               'severity': a.get('severity'), 'exploited': False,
               'evidence': ['advisory has a PoC'] if POC.search(a.get('description') or '') else [],
               'versions': [{'affected': v.get('vulnerable_version_range') or '?', 'fixed': v.get('patched_versions') or ''}
                            for v in a.get('vulnerabilities') or []]}

def from_nvd(keyword=None, cve=None):
    # NVD limits a publication window to 120 days.
    q = urllib.parse.urlencode({'keywordSearch': keyword, 'keywordExactMatch': '', 'resultsPerPage': 2000,
        'pubStartDate': (NOW - dt.timedelta(days=119)).strftime('%Y-%m-%dT00:00:00.000Z'),
        'pubEndDate': NOW.strftime('%Y-%m-%dT%H:%M:%S.000Z')}).replace('keywordExactMatch=&', 'keywordExactMatch&')
    if cve:
        q = 'cveId=' + cve
    for w in get('https://services.nvd.nist.gov/rest/json/cves/2.0?' + q)['vulnerabilities']:
        c = w['cve']
        if c.get('vulnStatus') == 'Rejected':
            continue
        metric = {}
        for key in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30'):
            if c['metrics'].get(key):
                metric = c['metrics'][key][0]['cvssData']
                break
        versions = []
        for conf in c.get('configurations', []):
            for node in conf['nodes']:
                for p in node['cpeMatch']:
                    if not p.get('vulnerable'):
                        continue
                    bits = p['criteria'].split(':')
                    rng = ' '.join(f'{sign} {p[k]}' for k, sign in (('versionStartIncluding', '>='), ('versionStartExcluding', '>'),
                                   ('versionEndIncluding', '<='), ('versionEndExcluding', '<')) if k in p)
                    versions.append({'affected': f'{bits[4]} {rng or bits[5]}', 'fixed': ''})
        text = next(d['value'] for d in c['descriptions'] if d['lang'] == 'en')
        evidence = ['exploit reference in NVD'] if any('Exploit' in x.get('tags', []) for x in c.get('references', [])) else []
        if POC.search(text):
            evidence.append('public exploit or PoC reported')
        yield {'evidence': evidence, 'id': c['id'], 'title': text[:200], 'url': 'https://nvd.nist.gov/vuln/detail/' + c['id'],
               'published': c['published'][:10], 'vector': metric.get('vectorString'), 'score': metric.get('baseScore'),
               'severity': (metric.get('baseSeverity') or '').lower(), 'exploited': 'cisaExploitAdd' in c,
               'versions': versions}

def from_db(watch, catalog=(), compiled=None):
    """Vulnerability records the daily collector already stored, with the watched products they name."""
    with open(DB) as f:
        for line in f:
            if not line.strip():
                continue
            x = json.loads(line)
            if x['item_type'] not in ('vuln', 'cve'):
                continue
            title = re.sub(r'^CVE-\d{4}-\d+:\s*', '', x['title'])
            names = [p['name'] for p in watch
                     if (p.get('repo') and f"/{p['repo']}/".lower() in x['url'].lower())
                     or (p.get('keyword') and re.search(rf"\b{re.escape(p['keyword'])}", title, re.I))]
            # Records about no watched product and with no exploit evidence only bloat the file,
            # unless they name a robot from the catalog.
            if not names and not x.get('has_poc') and not x.get('known_exploited'):
                probe = {'title': title, 'summary': x.get('summary') or '', 'url': x['url'], 'products': []}
                named = compiled and any((robot_risks.match_robot(r, compiled[r['id']], probe) or ('',))[0] == 'named'
                                         for r in catalog)
                if not named:
                    continue
            evidence = ['public PoC linked (unverified)'] if x.get('has_poc') else []
            if POC.search(x.get('summary') or ''):
                evidence.append('PoC mentioned in description')
            yield {'id': x.get('cve_id') or x['id'].split(':', 1)[1], 'title': title, 'url': x['url'],
                   'published': x.get('published', '')[:10], 'vector': x.get('cvss_vector'),
                   'score': x.get('cvss_score') or None, 'severity': '', 'exploited': bool(x.get('known_exploited')),
                   'evidence': evidence, 'versions': []}, names

def triage(r, previous, today):
    """Sets level, banner (act now) and backlog (still exploitable, but not new)."""
    r['level'] = classify(r)
    # An old flaw that has only now become exploitable is urgent again.
    escalated = (previous or {}).get('escalated', '')
    if previous and previous.get('level') != 'alert' and r['level'] == 'alert':
        escalated = today.isoformat()
    r['escalated'] = escalated
    since = max(r['published'], escalated)
    recent = not since or (today - dt.date.fromisoformat(since)).days <= URGENT_DAYS
    known = r['products'] != [OTHER]  # unmatched records may be collector noise
    r['banner'] = r['level'] == 'alert' and (r['exploited'] or (recent and known))
    r['backlog'] = r['level'] != 'info' and not r['banner'] and not recent

def main():
    try:
        with open(OUT) as f:
            old = json.load(f)['records']
    except (OSError, ValueError, KeyError):
        old = []
    with open('alerts/watch.json') as f:
        watch = json.load(f)
    with open('alerts/robots.json') as f:
        robots = json.load(f)
    with open('alerts/catalog.json') as f:
        catalog = json.load(f)
    compiled = robot_risks.compile_catalog(catalog)
    records, errors = {}, []

    def add(r, name):
        cur = records.setdefault(r['id'], {**r, 'products': []})
        if cur is not r:
            cur['exploited'] = cur['exploited'] or r['exploited']
            cur['versions'] = cur['versions'] or r['versions']
            cur['evidence'] = sorted(set(cur['evidence'] + r['evidence']))
            if cur['score'] is None:
                cur['score'], cur['vector'] = r['score'], r['vector']
        if name not in cur['products']:
            cur['products'].append(name)

    for p in watch:
        for source, key in ((from_github, p.get('repo')), (from_nvd, p.get('keyword'))):
            if not key:
                continue
            try:
                for r in list(source(key)):
                    add(r, p['name'])
            except Exception as e:  # keep the last known records; never drop an alert on a failed fetch
                errors.append(f"{p['name']} ({source.__name__[5:]}): {e}")
                for r in old:
                    if p['name'] in r['products']:
                        add(r, p['name'])
    for c in robots['confirmed']:  # fetched by ID, so old but exploitable CVEs stay visible
        try:
            for r in list(from_nvd(cve=c['cve'])):
                add(r, c['product'])
        except Exception as e:
            errors.append(f"{c['cve']}: {e}")
            for r in old:
                if r['id'] == c['cve']:
                    add(r, c['product'])
    urls = {r['url']: key for key, r in records.items()}
    for r, names in from_db(watch, catalog, compiled):
        key = urls.get(r['url'], r['id'])
        if key in records:
            r['id'] = key
            names = names or records[key]['products']
        for name in names or [OTHER]:
            add(r, name)
    try:
        kev = {v['cveID'] for v in get(KEV)['vulnerabilities']}
    except Exception as e:
        errors.append(f'CISA KEV: {e}')
        kev = {r['id'] for r in old if r.get('exploited')}
    pinned = {c['cve']: c for c in robots['confirmed']}
    previous = {r['id']: r for r in old}
    for r in records.values():
        pin = pinned.get(r['id'])
        r['confirmed'] = pin['models'] if pin else []
        r['condition'] = pin['condition'] if pin else ''
        r['exploit'] = pin['exploit'] if pin else ''
        if pin:
            r['evidence'] = sorted(set(r['evidence'] + ['public exploit']))
        if r['id'] in kev:
            r['exploited'] = True
        if r['exploited']:
            r['evidence'] = sorted(set(r['evidence'] + ['actively exploited (CISA KEV)']))
        r['possible'] = [x for x in robots['possible'] if x['component'] in r['products']]
        triage(r, previous.get(r['id']), NOW.date())
    result = {'checked': NOW.isoformat(timespec='minutes'), 'errors': errors,
              'products': {**{p['name']: p['exposed'] for p in watch}, OTHER: 'Collected records that name no watched product'},
              'records': sorted(records.values(), key=lambda r: r['published'], reverse=True)}
    with open(OUT, 'w') as f:
        json.dump(result, f, indent=1)
    print(len(records), 'records;', errors)

if __name__ == '__main__':
    main()
