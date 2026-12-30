import { useEffect, useId, useState } from 'react';
import { ArrowUpRight, Check, ChevronDown, ShieldAlert, ShieldCheck } from 'lucide-react';
import { parseCvss, severityFor } from './data';
import CopyCve from './CopyCve';

const files = import.meta.glob(['../../data/alerts.json', '../../data/ai_alerts.json'], { eager: true, query: '?url', import: 'default' });
const fetchJson = async (name, signal) => {
  const url = files[`../../data/${name}`];
  if (!url) throw new Error(`${name} is unavailable`);
  const response = await fetch(url, { signal });
  if (!response.ok) throw new Error(`${name}: HTTP ${response.status}`);
  return response.json();
};

const array = (value) => Array.isArray(value) ? value : [];
const object = (value) => value && typeof value === 'object' && !Array.isArray(value);
const safeUrl = (value) => typeof value === 'string' && /^https?:\/\//i.test(value.trim()) ? value.trim() : undefined;
const normalizeAlert = (r) => ({ ...r, evidence: array(r.evidence), confirmed: array(r.confirmed),
  possible: array(r.possible).filter(object), products: array(r.products), versions: array(r.versions).filter(object) });

function merge(data, ai, errors) {
  const rulesAvailable = object(data) && Array.isArray(data.records) && object(data.products);
  const aiAvailable = object(ai) && (object(ai.alerts) || object(ai.resolved));
  const records = new Map((rulesAvailable ? data.records : []).filter((r) => object(r) && r.id).map((r) => [r.id, { ...normalizeAlert(r), banner: false }]));
  const put = (r, flags) => {
    if (!object(r) || !r.id) return;
    const old = records.get(r.id);
    records.set(r.id, normalizeAlert({ ...old, ...r, ...flags,
      products: old?.products ?? r.products, possible: old?.possible ?? r.possible,
      versions: array(r.versions).length ? r.versions : old?.versions }));
  };
  if (aiAvailable) {
    Object.values(ai.alerts ?? {}).forEach((r) => put(r, { banner: true, backlog: false }));
    Object.values(ai.resolved ?? {}).forEach((r) => put(r, { banner: false, backlog: true }));
  }
  return { checked: rulesAvailable ? data.checked : null, products: rulesAvailable ? data.products : {},
    records: [...records.values()], rulesAvailable, aiAvailable, errors: [
      ...errors, ...array(data?.errors),
      ...(!rulesAvailable ? ['Robot risk data unavailable'] : []),
      ...(!aiAvailable ? ['AI exploitation alerts unavailable'] : []),
    ] };
}

export function useAlerts() {
  const [data, setData] = useState(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    Promise.allSettled([fetchJson('alerts.json', controller.signal), fetchJson('ai_alerts.json', controller.signal)])
      .then(([rules, ai]) => {
        if (controller.signal.aborted) return;
        const errors = [rules, ai].filter((r) => r.status === 'rejected').map((r) => r.reason?.message || 'Data fetch failed');
        setData(merge(rules.value, ai.value, errors));
      });
    return () => controller.abort();
  }, [attempt]);
  return { data, retry: () => { setData(null); setAttempt((n) => n + 1); } };
}

const days = (date) => (Date.now() - Date.parse(date)) / 86400000;
const order = { alert: 0, warn: 1, info: 2 };
export const urgent = (data) => data?.records.filter((r) => r.banner)
  .sort((a, b) => b.exploited - a.exploited || b.confirmed.length - a.confirmed.length) ?? [];

export const backlog = (data) => data?.records.filter((r) => r.backlog)
  .sort((a, b) => order[a.level] - order[b.level] || b.confirmed.length - a.confirmed.length
    || (b.score ?? 0) - (a.score ?? 0)) ?? [];

function load() {
  try { return array(JSON.parse(localStorage.getItem('stack'))).filter((value) => typeof value === 'string'); } catch { return []; }
}

function Entry({ r }) {
  const title = r.title || r.id;
  const score = parseCvss(r.score);
  const severity = severityFor(score).toLowerCase();
  return (
    <li className="intel-entry">
      <div className="intel-entry-main">
        <div className="intel-entry-copy">
          <span className="intel-id cve-label">{r.id}<CopyCve value={r.id} /></span>
          {safeUrl(r.url) ? <a className="intel-link" href={safeUrl(r.url)} target="_blank" rel="noreferrer">{title}<ArrowUpRight size={13} aria-hidden="true" /></a> : <span className="intel-link">{title}</span>}
          <div className="intel-meta intel-evidence">
            {r.exploited && <span className="evidence-tag evidence-confirmed">Known exploited</span>}
            {r.evidence.map((e, i) => <span className={`evidence-tag ${/unverified|mentioned/i.test(e) ? 'evidence-possible' : ''}`} key={i}>{e}</span>)}
            {!r.exploited && !r.evidence.length && <span>No exploit evidence found</span>}
            <span>Published {r.published || 'unknown'}</span>
          </div>
        </div>
        <span className={score == null ? 'intel-score' : `intel-score severity-${severity}`} title={score == null ? 'CVSS not rated' : `CVSS ${score}`}>
          <small>CVSS</small>{score == null ? '—' : score.toFixed(1)}<small>{severityFor(score)}</small>
        </span>
      </div>
      {!r.versions.some((v) => v.fixed) && <p className="intel-patch"><strong>No fixed version listed here.</strong> Check with the vendor.</p>}
      <details className="intel-details">
        <summary>Assessment &amp; evidence <ChevronDown size={14} aria-hidden="true" /></summary>
        <div className="intel-detail-body">
          {r.why && <p><strong>AI assessment:</strong> {r.why}</p>}
          {r.confirmed?.length > 0 && <p><strong>Confirmed robots:</strong> {r.confirmed.join(', ')}</p>}
          {r.possible?.map((x) => <p key={x.robot}><strong>Possibly:</strong> {x.robot}, {x.when} (<a href={safeUrl(x.source)} target="_blank" rel="noreferrer">source</a>)</p>)}
          {r.condition && <p><strong>Condition:</strong> {r.condition}</p>}
          {r.versions.map((v, i) => <p key={i}><strong>Affected:</strong> {v.affected}{v.fixed && <> · <strong>Fixed:</strong> {v.fixed}</>}</p>)}
          {r.exploit && <p><a href={safeUrl(r.exploit)} target="_blank" rel="noreferrer">Exploit evidence <ArrowUpRight size={12} aria-hidden="true" /></a></p>}
          {!r.why && !r.confirmed?.length && !r.possible?.length && !r.condition && !r.versions.length && !r.exploit && <p>No additional assessment or evidence links listed.</p>}
        </div>
      </details>
    </li>
  );
}

const INTEL_PAGE_SIZE = 12;

function EntryList({ records, preview = 3, paginated = false }) {
  const [expanded, setExpanded] = useState(paginated);
  const [page, setPage] = useState(1);
  const id = useId();
  const total = Math.max(1, Math.ceil(records.length / INTEL_PAGE_SIZE));
  const current = Math.min(page, total);
  const start = expanded ? (current - 1) * INTEL_PAGE_SIZE : 0;
  const end = Math.min(records.length, start + (expanded ? INTEL_PAGE_SIZE : preview));
  const changePage = (next) => {
    setPage(next);
    document.getElementById(id)?.scrollIntoView({ block: 'nearest' });
  };
  return (
    <>
      <ul className="intel-list" id={id}>{records.slice(start, end).map((r) => <Entry key={r.id} r={r} />)}</ul>
      {expanded && records.length > 0 && (
        <div className="intel-pages">
          <span role="status">{start + 1}–{end} of {records.length.toLocaleString('en-US')}</span>
          {total > 1 && <div className="intel-pages-controls" aria-label="Security record pages">
            <button type="button" onClick={() => changePage(current - 1)} disabled={current === 1}>Previous</button>
            <span>{current} / {total}</span>
            <button type="button" onClick={() => changePage(current + 1)} disabled={current === total}>Next</button>
          </div>}
        </div>
      )}
      {!paginated && records.length > preview && (
        <button className="intel-more" type="button" aria-expanded={expanded} aria-controls={id} onClick={() => { setExpanded(!expanded); setPage(1); }}>
          {expanded ? 'Show fewer' : `View all ${records.length.toLocaleString('en-US')} records`} <ChevronDown size={15} aria-hidden="true" />
        </button>
      )}
    </>
  );
}

export function Backlog({ data }) {
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('');
  const [sort, setSort] = useState('priority');
  const older = backlog(data);
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = older.filter((r) => {
    const haystack = [r.id, r.title, r.why, ...r.products, ...r.confirmed].join(' ').toLowerCase();
    const level = severityFor(parseCvss(r.score)).toLowerCase();
    return terms.every((term) => haystack.includes(term)) && (!severity || level === severity);
  });
  if (sort === 'cvss') matches.sort((a, b) => (b.score ?? -1) - (a.score ?? -1));
  if (sort === 'date') matches.sort((a, b) => (b.published || '').localeCompare(a.published || ''));
  return (
    <section className="intel-panel intel-backlog" aria-labelledby="backlog-heading">
      <header className="intel-heading">
        <div><h2 id="backlog-heading">Older, still exploitable <span className="intel-count">{older.length}</span></h2>
          <p>Not new, but a robot that was never updated is still exposed. Age does not mean a patch exists: check each entry.</p></div>
      </header>
      <div className="intel-backlog-controls">
        <input id="backlog-search" type="search" aria-label="Search older exploitable records" aria-keyshortcuts="/" placeholder="Search CVE, robot or keyword" value={query} onChange={(e) => setQuery(e.target.value)} />
        <select aria-label="Older exploitable severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="none">None</option><option value="unscored">Unscored</option>
        </select>
        <select aria-label="Sort older exploitable records" value={sort} onChange={(e) => setSort(e.target.value)}>
          <option value="priority">Priority</option><option value="cvss">Highest CVSS</option><option value="date">Newest first</option>
        </select>
        {(query || severity || sort !== 'priority') && <button type="button" onClick={() => { setQuery(''); setSeverity(''); setSort('priority'); }}>Reset</button>}
      </div>
      {matches.length ? <EntryList key={`${query}:${severity}:${sort}`} records={matches} paginated /> : <p className="intel-note" role="status">{older.length ? 'No matching records.' : 'No records here.'}</p>}
    </section>
  );
}

export default function Alerts({ data, onRetry }) {
  const [stack, setStack] = useState(load);
  const [urgentOpen, setUrgentOpen] = useState(false);
  const [stackOpen, setStackOpen] = useState(() => load().length > 0);
  const urgentId = useId();
  const stackId = useId();
  if (!data) return <section className="intel-panel" role="status"><p className="intel-note">Loading security intelligence…</p></section>;
  const toggle = (name) => {
    const next = stack.includes(name) ? stack.filter((n) => n !== name) : [...stack, name];
    setStack(next);
    try { localStorage.setItem('stack', JSON.stringify(next)); } catch { /* private mode */ }
  };
  const critical = urgent(data);
  const mine = data.records.filter((r) => r.products.some((p) => stack.includes(p)))
    .sort((a, b) => order[a.level] - order[b.level]);
  const stale = Boolean(data.checked) && days(data.checked) > 0.5;
  return (
    <>
      {data.errors.length > 0 && (
        <section className="intel-panel" role="alert">
          <h2 className="intel-warning">Security intelligence may be incomplete</h2>
          <p className="intel-note">{data.errors.join(' · ')}. Missing alerts do not mean there are no vulnerabilities.</p>
          <button type="button" className="intel-more" onClick={onRetry}>Retry security data</button>
        </section>
      )}
      {critical.length > 0 && (
        <section className="intel-panel intel-alert" aria-labelledby="urgent-heading">
          <header className="intel-heading">
            <ShieldAlert className="intel-heading-icon" size={20} aria-hidden="true" />
            <div><h2 id="urgent-heading">Exploitable robotics vulnerabilities <span className="intel-count">{critical.length}</span></h2>
              <p>Read the conditions, update if a fix exists, and otherwise take the robot off untrusted networks.</p></div>
            <button type="button" className="intel-section-toggle" aria-expanded={urgentOpen} aria-controls={urgentId} onClick={() => setUrgentOpen(!urgentOpen)}>
              {urgentOpen ? 'Hide alerts' : 'View alerts'} <ChevronDown size={16} aria-hidden="true" />
            </button>
          </header>
          <div id={urgentId} hidden={!urgentOpen}><EntryList records={critical} preview={2} /></div>
        </section>
      )}
      <section className="intel-panel intel-stack" aria-labelledby="stack-heading">
        <header className="intel-heading">
          <ShieldCheck className="intel-heading-icon" size={20} aria-hidden="true" />
          <div><h2 id="stack-heading">Is my robot at risk? {stack.length > 0 && <span className="intel-count">{stack.length}</span>}</h2><p>{!data.rulesAvailable ? 'Platform matching unavailable' : stack.length ? `${mine.length.toLocaleString('en-US')} matching records` : 'Select the platforms in your stack.'}</p></div>
          <button type="button" className="intel-section-toggle" aria-expanded={stackOpen} aria-controls={stackId} onClick={() => setStackOpen(!stackOpen)}>
            {stackOpen ? 'Hide' : 'Check'} <ChevronDown size={16} aria-hidden="true" />
          </button>
        </header>
        <div id={stackId} hidden={!stackOpen}>
        <div className="intel-platforms">
          {!data.rulesAvailable && <p className="intel-warning">Platform matching is unavailable until risk data loads.</p>}
          {Object.keys(data.products).map((name) => (
            <button type="button" key={name} aria-pressed={stack.includes(name)} onClick={() => toggle(name)}>
              {stack.includes(name) && <Check size={12} aria-hidden="true" />}{name}
            </button>
          ))}
        </div>
        {data.rulesAvailable && stack.length > 0 && <div className="intel-matches">
          <p className="intel-match-count" role="status">{mine.length ? `${mine.length} matching record${mine.length === 1 ? '' : 's'}` : 'No matching record found. This does not mean you are safe.'}</p>
          {mine.length > 0 && <EntryList key={stack.slice().sort().join("|")} records={mine} />}
        </div>}
        </div>
        <details className="intel-freshness">
          <summary>Data coverage · Checked {data.checked && Number.isFinite(Date.parse(data.checked)) ? new Date(data.checked).toLocaleString() : 'unavailable'} <ChevronDown size={13} aria-hidden="true" /></summary>
          <p>Compare your version yourself; NVD keyword searches cover the last 120 days, plus our collected database.</p>
        </details>
        {stale && <p className="intel-warning"><strong>Data may be incomplete:</strong> not updated for 12 hours</p>}
      </section>
    </>
  );
}
