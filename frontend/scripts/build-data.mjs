// Runs before `npm run build` and `npm run dev`. Makes the small files the page loads first
// from ../data/items.jsonl, which is not changed.
//   recent.jsonl  records published in the last RECENT_DAYS days (the "New" tab)
//   index.jsonl   every record with a shortened summary (shown while the full file downloads)
//   meta.json     the numbers on the tabs
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const RECENT_DAYS = 30;
const EXCERPT = 240;
const source = new URL('../../data/items.jsonl', import.meta.url);
const out = new URL('../src/generated/', import.meta.url);

const day = (time) => new Date(time).toISOString().slice(0, 10);
const today = day(Date.now());
const since = day(Date.now() - RECENT_DAYS * 86400000);

const recent = [];
const index = [];
const types = {};
let skipped = 0;
for (const line of readFileSync(source, 'utf8').split('\n')) {
  if (!line.trim()) continue;
  let r;
  try { r = JSON.parse(line); } catch { skipped++; continue; }
  if (r === null || typeof r !== 'object' || Array.isArray(r)) { skipped++; continue; }
  types[r.item_type] = (types[r.item_type] ?? 0) + 1;
  // Some journals date papers in the future; those are not "new" yet.
  const published = String(r.published ?? '').slice(0, 10);
  if (published >= since && published <= today) recent.push(line);
  const long = typeof r.summary === 'string' && r.summary.length > EXCERPT;
  index.push(JSON.stringify(long ? { ...r, summary: `${r.summary.slice(0, EXCERPT).trimEnd()}…` } : r));
}

mkdirSync(out, { recursive: true });
writeFileSync(new URL('recent.jsonl', out), recent.join('\n'));
writeFileSync(new URL('index.jsonl', out), index.join('\n'));
writeFileSync(new URL('meta.json', out), JSON.stringify({ days: RECENT_DAYS, total: index.length, recent: recent.length, types, skipped }));
console.log(`data: ${recent.length} recent of ${index.length} records`);
