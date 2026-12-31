"""Keeps papers, news and repositories that are about robot security; no keyword lists.

A small text classifier (TF-IDF + logistic regression, standard library only) learns from
examples. Examples come from ai/labels.jsonl and from human decisions in the data: a record
whose triage_status is verified or rejected becomes a labeled example.

The decision threshold is chosen by cross-validation, not written by hand. The trained model
and its held-out score are saved in data/model.json; a new model replaces the old one only
when its score is not lower, so a bad batch of examples cannot make the filter worse.
CVEs, advisories and exploits are never touched. RVD issues without a CVE are screened too:
that tracker holds many machine-written code-scanning warnings. Nothing is deleted: rejected
records are moved to data/rejected.jsonl and come back if a later model accepts them.

  python3 ai/relevance.py eval                  accuracy on examples the model did not train on
  python3 ai/relevance.py train data            trains, picks the threshold, saves data/model.json
  python3 ai/relevance.py review data [N]       writes data/review.csv: N unsure records to label
  python3 ai/relevance.py learn data/review.csv adds the 0/1 labels in review.csv to ai/labels.jsonl
  python3 ai/relevance.py report FILE OUTDIR    writes relevant.csv and irrelevant.csv for FILE
  python3 ai/relevance.py apply data            filters items.jsonl and new.jsonl
"""
import csv, datetime as dt, json, math, os, random, re, sys
from collections import Counter

LABELS = os.path.join(os.path.dirname(__file__), 'labels.jsonl')
MODEL = 'model.json'
TYPES = {'paper', 'news', 'repo'}
RVD_SOURCE = {'rvd'}  # issue tracker records without a CVE: filtered like papers
RVD_TYPE = re.compile(r'(?i)["\']?type["\']?\s*:\s*["\']?([a-z]+)')
RVD_SECURITY = re.compile(
    r'(?i)\b(vulnerab\w*|injection|bypass|overflow|use[- ]after[- ]free|xss|cross[- ]site|csrf|'
    r'denial[- ]of[- ]service|\bdos\b|privilege escalation|path traversal|arbitrary (?:code|command|file)|'
    r'remote code execution|\brce\b|backdoor|hard[- ]?coded|default (?:password|credential)|unauthenticated|'
    r'insecure|cleartext|unencrypted|spoof\w*|hijack\w*|tamper\w*|exposed|open port|shell console|'
    r'weak authentication|unrestricted|security|authentication|authorization|cryptograph\w*|encryption|'
    r'credential|password|access control)\b')

def features(x):
    def grams(text):
        words = re.findall(r'[^\W\d_]{2,}', text.lower())
        return words + [f'{a} {b}' for a, b in zip(words, words[1:])]
    title = grams(x.get('title') or '')
    return Counter(title + title + grams((x.get('summary') or '')[:700]))  # the title counts twice

def vector(x, idf):
    v = {g: (1 + math.log(n)) * idf[g] for g, n in features(x).items() if g in idf}
    norm = math.sqrt(sum(w * w for w in v.values())) or 1
    return {g: w / norm for g, w in v.items()}

def train(examples, epochs=60, rate=2.0, decay=1e-4):
    seen = Counter(g for x in examples for g in features(x))
    idf = {g: math.log(len(examples) / n) + 1 for g, n in seen.items() if n >= 2}
    data = [(vector(x, idf), x['relevant']) for x in examples]
    positive = sum(y for _, y in data)
    balance = {1: len(data) / (2 * positive), 0: len(data) / (2 * (len(data) - positive))}
    weights, bias, order = Counter(), 0.0, random.Random(1)
    for epoch in range(epochs):
        order.shuffle(data)
        step = rate / (1 + epoch / 10)
        for v, y in data:
            error = (predict_vector(v, weights, bias) - y) * balance[y]
            bias -= step * error
            for g, w in v.items():
                weights[g] -= step * (error * w + decay * weights[g])
    return {'idf': idf, 'weights': dict(weights), 'bias': bias}

def predict_vector(v, weights, bias):
    z = bias + sum(weights.get(g, 0.0) * w for g, w in v.items())
    return 1 / (1 + math.exp(-max(-30, min(30, z))))

def score(model, x):
    return predict_vector(vector(x, model['idf']), model['weights'], model['bias'])

def lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding='utf-8') as f:
        return [(line.rstrip('\n'), json.loads(line)) for line in f if line.strip()]

def read_model(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None

def human_feedback(folder):
    """A record marked verified or rejected by a person is an example for the next training."""
    out = {}
    for name in ('items.jsonl', 'rejected.jsonl'):
        for _, x in lines(os.path.join(folder, name)):
            status = x.get('triage_status', 'pending')
            if status in ('verified', 'rejected') and filtered(x) and x.get('id'):
                out[x['id']] = {'id': x['id'], 'title': x.get('title') or '', 'summary': x.get('summary') or '',
                                'relevant': 1 if status == 'verified' else 0}
    return list(out.values())

def examples(folder='data', labels=LABELS):
    merged = {x['id']: x for _, x in lines(labels) if x.get('id')}
    for x in human_feedback(folder):
        merged[x['id']] = x  # a human decision beats the seed label
    return list(merged.values())

def filtered(x):
    """True for records the learned filter checks. CVEs, advisories and locks are never touched."""
    return x.get('item_type') in TYPES or (x.get('source') in RVD_SOURCE and x.get('item_type') == 'vuln' and not x.get('cve_id'))


def rvd_vulnerability(x):
    """True for reported RVD vulnerabilities; tracker bugs, static warnings, tests and demos are noise."""
    title, body = x.get('title') or '', x.get('summary') or ''
    if x.get('cve_id') or re.search(r'(?i)CVE-\d{4}-\d{4,}', title + ' ' + body):
        return True
    m = RVD_TYPE.search(body)
    if m:
        t = m.group(1).lower()
        if t in ('vulnerability', 'vulnerabilities', 'vulnerabitity', 'exposure'):
            return True
        if t == 'weakness':
            return bool(RVD_SECURITY.search(title))
        return False  # bug: code-scanning and static-analysis noise
    if title.strip().lower() in ('', 'test', 'demo', 'demo issue', 'readme'):
        return False
    return bool(RVD_SECURITY.search(title))


def keep(model, x):
    if x.get('source') in RVD_SOURCE and not x.get('cve_id') and not rvd_vulnerability(x):
        return False  # RVD tracker noise stays out even if the text model likes its words
    if not filtered(x) or x.get('source') == 'seed' or x.get('triage_status', 'pending') != 'pending':
        return True  # vulnerabilities, hand-added and hand-reviewed records stay
    return score(model, x) >= model.get('threshold', 0.5)

def cv_scores(data, folds=5):
    """Scores each example with a model that did not train on it."""
    data = list(data)
    random.Random(2).shuffle(data)
    folds = max(2, min(folds, len(data)))
    scored = []
    for i in range(folds):
        model = train([x for j, x in enumerate(data) if j % folds != i])
        scored += [(score(model, x), x['relevant']) for x in data[i::folds]]
    return scored

MIN_PRECISION = 0.70  # what the filter keeps should be mostly on-topic; rejected records can come back

def best_threshold(scored, min_precision=MIN_PRECISION):
    """Picks the threshold on held-out examples: best F1, but only when it keeps mostly relevant records.
    Returns threshold, F1, precision, recall."""
    best, fallback = None, (0.5, 0.0, 0.0, 0.0)
    total = max(1, sum(y for _, y in scored))
    for i in range(1, 20):
        t = i / 20
        kept = [y for p, y in scored if p >= t]
        tp = sum(kept)
        precision = tp / len(kept) if kept else 0
        recall = tp / total
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
        if f1 > fallback[1]:
            fallback = (t, f1, precision, recall)
        if precision >= min_precision and (best is None or f1 > best[1]):
            best = (t, f1, precision, recall)
    return best or fallback

def save_text(path, text):
    with open(path + '.tmp', 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(path + '.tmp', path)

def save(path, rows):
    save_text(path, ''.join(line + '\n' for line in rows))

def fit(folder='data', save_model=True, labels=LABELS):
    """Trains on all examples, chooses the threshold on held-out folds and saves the model."""
    data = examples(folder, labels)
    model = train(data)
    threshold, f1, precision, recall = best_threshold(cv_scores(data))
    model.update({'threshold': threshold, 'f1': round(f1, 3), 'precision': round(precision, 3),
                  'recall': round(recall, 3), 'examples': len(data), 'trained': dt.date.today().isoformat()})
    print(f"relevance: {len(data)} examples, threshold {model['threshold']:.2f}, held-out F1 {model['f1']:.2f}, "
          f"precision {model['precision']:.2f}, recall {model['recall']:.2f}")
    path = os.path.join(folder, MODEL)
    old = read_model(path)
    # A small drop is allowed when the example set grows with harder cases.
    if old and old.get('f1', 0) > model['f1'] + 0.05:
        print(f"relevance: keeping the saved model (F1 {old['f1']:.2f}); the new one is not better")
        return old
    if save_model:
        os.makedirs(folder, exist_ok=True)
        save_text(path, json.dumps(model))
    return model

def evaluate(folds=5):
    data = examples()
    scored = cv_scores(data, folds)
    total = sum(y for _, y in scored)
    print(f'{len(data)} examples, {total} relevant, {folds}-fold cross-validation')
    for t in (0.3, 0.4, 0.5, 0.6):
        kept = [y for p, y in scored if p >= t]
        print(f'threshold {t}: keeps {sum(kept) / max(1, total):.0%} of the relevant, '
              f'{sum(kept) / max(1, len(kept)):.0%} of what it keeps is relevant')
    t, f1, precision, recall = best_threshold(scored)
    print(f'chosen threshold {t:.2f}: F1 {f1:.2f}, precision {precision:.0%}, recall {recall:.0%} '
          f'(precision target {MIN_PRECISION:.0%})')

def report(path, out):
    model = read_model(os.path.join('data', MODEL)) or fit('data', save_model=False)
    rows = [x for _, x in lines(path)]
    os.makedirs(out, exist_ok=True)
    groups = {'relevant': [], 'irrelevant': []}
    for x in rows:
        p = score(model, x) if filtered(x) else 1.0
        groups['relevant' if keep(model, x) else 'irrelevant'].append((p, x))
    for name, group in groups.items():
        with open(os.path.join(out, name + '.csv'), 'w', newline='', encoding='utf-8-sig') as f:
            w = csv.writer(f)
            w.writerow(['score', 'type', 'title', 'summary', 'url', 'id'])
            for p, x in sorted(group, key=lambda g: -g[0]):
                cells = [x.get('title') or '', ' '.join((x.get('summary') or '').split())[:300], x.get('url') or '', x['id']]
                # A cell that starts like this would run as a formula in a spreadsheet.
                cells = ["'" + c if c.startswith(('=', '+', '-', '@')) else c for c in cells]
                w.writerow([f'{p:.2f}', x.get('item_type'), *cells])
        print(f'{name}: {len(group)}')

def review(folder='data', count=40):
    """Writes the records closest to the threshold, where a human label helps the model most."""
    model = read_model(os.path.join(folder, MODEL)) or fit(folder)
    rows = []
    for name in ('items.jsonl', 'rejected.jsonl'):
        for _, x in lines(os.path.join(folder, name)):
            if filtered(x) and x.get('source') != 'seed' and x.get('triage_status', 'pending') == 'pending':
                p = score(model, x)
                rows.append((abs(p - model['threshold']), p, keep(model, x), x))
    rows.sort(key=lambda r: r[0])
    path = os.path.join(folder, 'review.csv')
    with open(path, 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f)
        w.writerow(['id', 'score', 'kept', 'item_type', 'title', 'summary', 'url', 'relevant'])
        for _, p, kept, x in rows[:count]:
            cells = [x.get('title') or '', ' '.join((x.get('summary') or '').split())[:400], x.get('url') or '']
            cells = ["'" + c if c.startswith(('=', '+', '-', '@')) else c for c in cells]
            w.writerow([x['id'], f'{p:.2f}', int(kept), x.get('item_type'), *cells, ''])
    print(f'review: {min(count, len(rows))} unsure records in {path}; set relevant to 1 or 0, then run learn')

def learn(path):
    """Adds the labels a person wrote in review.csv to ai/labels.jsonl."""
    with open(path, newline='', encoding='utf-8-sig') as f:
        rows = list(csv.DictReader(f))
    labels = {x['id']: (line, x) for line, x in lines(LABELS)}
    learned = 0
    for r in rows:
        if r.get('relevant') not in ('0', '1') or not r.get('id'):
            continue
        x = {'id': r['id'], 'relevant': int(r['relevant']), 'title': r.get('title') or '', 'summary': r.get('summary') or ''}
        labels[r['id']] = (json.dumps(x, ensure_ascii=False), x)
        learned += 1
    save(LABELS, [line for line, _ in labels.values()])
    print(f'learn: {learned} labeled examples added to {LABELS}')

def apply(folder, model=None):
    model = model or fit(folder)
    items, rejected, new = (os.path.join(folder, n) for n in ('items.jsonl', 'rejected.jsonl', 'new.jsonl'))
    # A record collected again replaces its older rejected copy.
    everything = {x['id']: (line, x) for line, x in lines(rejected) + lines(items)}
    kept, dropped = [], []
    for k in sorted(everything):
        line, x = everything[k]
        (kept if keep(model, x) else dropped).append(line)
    save(items, kept)
    save(rejected, dropped)
    if os.path.exists(new):
        save(new, [line for line, x in lines(new) if keep(model, x)])
    print(f'relevance: {len(kept)} kept, {len(dropped)} in rejected.jsonl')

if __name__ == '__main__':
    step = sys.argv[1] if len(sys.argv) > 1 else 'eval'
    if step == 'eval':
        evaluate()
    elif step == 'train':
        fit(sys.argv[2] if len(sys.argv) > 2 else 'data')
    elif step == 'report':
        report(sys.argv[2], sys.argv[3])
    elif step == 'review':
        review(sys.argv[2] if len(sys.argv) > 2 else 'data', int(sys.argv[3]) if len(sys.argv) > 3 else 40)
    elif step == 'learn':
        learn(sys.argv[2])
    else:
        apply(sys.argv[2])
