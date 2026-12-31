// The only file that knows the backend's field names and values.
// Renamed a field in the backend? Change it in normalize() and nowhere else.
import fullUrl from '../../data/items.jsonl?url';
import indexUrl from './generated/index.jsonl?url';
import recentUrl from './generated/recent.jsonl?url';
import meta from './generated/meta.json';

export const SOURCES = { recent: recentUrl, index: indexUrl, full: fullUrl };
export const RECENT_DAYS = meta.days;

const TYPES = { cve: 'Vulnerabilities', vuln: 'Vulnerabilities', advisory: 'Vulnerabilities',
  exploit: 'Exploits', paper: 'Research', repo: 'Code', news: 'News and issues' };

// Display names only. A value missing here still shows up, under its raw name.
const LABELS = {
  R01: 'Middleware (ROS/DDS)', R02: 'Authentication and credentials', R03: 'Safety limit bypass',
  R04: 'Fleet, cloud and apps', R05: 'Firmware and updates', R06: 'AI and VLA manipulation',
  R07: 'Sensor spoofing', R08: 'Wireless and control links', R09: 'SDK and supply chain',
  R10: 'Privacy and surveillance', UNMAPPED: 'Not classified',
  general: 'Not specified', 'uav-drone': 'Drones', 'amr-ugv': 'Mobile robots',
  'autonomous-vehicle': 'Autonomous vehicles', 'physical-ai': 'Physical AI',
  industrial: 'Industrial', humanoid: 'Humanoid and legged', medical: 'Medical',
  consumer: 'Consumer', middleware: 'Middleware', agriculture: 'Agriculture',
  construction: 'Construction', logistics: 'Logistics and warehouses',
  underwater: 'Underwater and marine', inspection: 'Inspection and service',
  defense: 'Defense', swarm: 'Swarms and fleets', teleoperation: 'Teleoperation',
  simulation: 'Simulation', exoskeleton: 'Exoskeletons',
};
export const label = (v) => LABELS[v] ?? v;

const text = (v) => (typeof v === 'string' ? v : '');
const list = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);

export function parseCvss(value) {
  if (value == null || value === '' || typeof value === 'boolean' || (typeof value === 'string' && !value.trim())) return null;
  const score = Number(value);
  return Number.isFinite(score) && score >= 0 && score <= 10 ? score : null;
}

export function severityFor(cvss) {
  if (cvss == null) return 'Unscored';
  if (cvss >= 9) return 'Critical';
  if (cvss >= 7) return 'High';
  if (cvss >= 4) return 'Medium';
  if (cvss > 0) return 'Low';
  return 'None';
}

export function normalize(r, i) {
  if (r === null || typeof r !== 'object' || Array.isArray(r)) throw new TypeError('Invalid record');
  const url = text(r.url).trim();
  const id = text(r.id) || `row-${i}`;
  const cve = text(r.cve_id).toUpperCase() || (/^cve-\d{4}-\d+$/i.test(id) ? id.toUpperCase() : '');
  const title = text(r.title) || 'Untitled record';
  const summary = text(r.summary);
  const source = text(r.source) || 'unknown';
  const risks = [...new Set(list(r.categories))];
  const platforms = [...new Set(list(r.segments))];
  const rawCvss = parseCvss(r.cvss_score);
  // The index uses zero as a missing-value sentinel; only show a zero when the source explicitly rates it.
  const explicitZero = /^CVSS:/i.test(text(r.cvss_vector || r.vector)) || /^none$/i.test(text(r.cvss_severity));
  const cvss = rawCvss === 0 && !explicitZero ? null : rawCvss;
  return {
    id,
    key: `${id}:${i}`,
    cve,
    title,
    summary,
    url: /^https?:\/\//i.test(url) ? url : undefined,
    date: text(r.published).slice(0, 10),
    source,
    type: TYPES[r.item_type] ?? (text(r.item_type) || 'Other'),
    risks,
    platforms,
    cvss,
    severity: severityFor(cvss),
    score: num(r.evidence_score),
    poc: r.has_poc === true,
    kinetic: r.kinetic_impact === true,
    exploited: r.known_exploited === true,
    search: [title, summary, url, id, cve, source, text(r.vendor), ...risks.map(label), ...platforms.map(label)]
      .join(' ').toLowerCase(),
  };
}

// Tab numbers known before any records are downloaded.
export const totals = { all: meta.total, recent: meta.recent, types: new Map() };
for (const [type, n] of Object.entries(meta.types)) {
  const name = TYPES[type] ?? (type || 'Other');
  totals.types.set(name, (totals.types.get(name) ?? 0) + n);
}

export async function loadItems(url, signal) {
  const res = await fetch(url, { signal });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const items = [];
  let skipped = 0;
  for (const line of (await res.text()).split('\n')) {
    if (!line.trim()) continue;
    try { items.push(normalize(JSON.parse(line), items.length)); } catch { skipped++; }
  }
  return { items, skipped };
}

