"""Keeps papers, news and repositories that are about robot security; no keyword lists.

A small text classifier (TF-IDF + logistic regression, standard library only) learns from the
examples in ai/labels.jsonl. To correct it, add or change a line there: the next run follows.
CVEs, advisories and exploits are never touched. Nothing is deleted: rejected records are
moved to data/rejected.jsonl and come back if a later model accepts them.

  python3 ai/relevance.py eval                 accuracy on examples the model did not train on
  python3 ai/relevance.py report FILE OUTDIR   writes relevant.csv and irrelevant.csv for FILE
  python3 ai/relevance.py apply data           filters items.jsonl and new.jsonl
"""
import csv, json, math, os, random, re, sys
from collections import Counter

LABELS = os.path.join(os.path.dirname(__file__), 'labels.jsonl')
TYPES = {'paper', 'news', 'repo'}
# A record is kept at this probability or above. Lower = less is lost, more noise gets in.
THRESHOLD = 0.40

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
    return idf, weights, bias

def predict_vector(v, weights, bias):
    z = bias + sum(weights[g] * w for g, w in v.items())
    return 1 / (1 + math.exp(-max(-30, min(30, z))))

def score(model, x):
    idf, weights, bias = model
    return predict_vector(vector(x, idf), weights, bias)

def lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding='utf-8') as f:
        return [(line.rstrip('\n'), json.loads(line)) for line in f if line.strip()]

def examples():
    return [x for _, x in lines(LABELS)]

def keep(model, x):
    if x.get('item_type') not in TYPES or x.get('source') == 'seed' or x.get('triage_status', 'pending') != 'pending':
        return True  # vulnerabilities, hand-added and hand-reviewed records stay
    return score(model, x) >= THRESHOLD

def evaluate(folds=5):
    data = examples()
    random.Random(2).shuffle(data)
    scored = []
    for i in range(folds):
        model = train([x for j, x in enumerate(data) if j % folds != i])
        scored += [(score(model, x), x['relevant']) for x in data[i::folds]]
    total = sum(y for _, y in scored)
    print(f'{len(data)} examples, {total} relevant')
    for t in (0.3, 0.4, 0.5, 0.6):
        kept = [y for p, y in scored if p >= t]
        print(f'threshold {t}: keeps {sum(kept) / total:.0%} of the relevant, '
              f'{sum(kept) / max(1, len(kept)):.0%} of what it keeps is relevant')

def report(path, out):
    model, rows = train(examples()), [x for _, x in lines(path)]
    os.makedirs(out, exist_ok=True)
    groups = {'relevant': [], 'irrelevant': []}
    for x in rows:
        p = score(model, x) if x.get('item_type') in TYPES else 1.0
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

def save(path, rows):
    with open(path + '.tmp', 'w', encoding='utf-8') as f:
        f.writelines(line + '\n' for line in rows)
    os.replace(path + '.tmp', path)

def apply(folder, model=None):
    model = model or train(examples())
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
    step = sys.argv[1]
    if step == 'eval':
        evaluate()
    elif step == 'report':
        report(sys.argv[2], sys.argv[3])
    else:
        apply(sys.argv[2])
