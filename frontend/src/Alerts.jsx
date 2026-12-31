import { useEffect, useId, useState } from 'react';
import { ArrowUpRight, ChevronDown, ShieldAlert } from 'lucide-react';
import { parseCvss, severityFor } from './data';
import CopyCve from './CopyCve';

const files = import.meta.glob(['../../data/alerts.json', '../../data/ai_alerts.json', '../../data/robot_risks.json'], { eager: true, query: '?url', import: 'default' });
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

function merge(data, ai, robots, errors) {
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
    records: [...records.values()], rulesAvailable, aiAvailable,
    robots: array(robots?.robots).filter(object),
    robotMatches: object(robots?.records) ? robots.records : {},
    errors: [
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
    Promise.allSettled([fetchJson('alerts.json', controller.signal), fetchJson('ai_alerts.json', controller.signal),
      fetchJson('robot_risks.json', controller.signal)])
      .then(([rules, ai, robots]) => {
        if (controller.signal.aborted) return;
        const errors = [rules, ai].filter((r) => r.status === 'rejected').map((r) => r.reason?.message || 'Data fetch failed');
        setData(merge(rules.value, ai.value, robots.status === 'fulfilled' ? robots.value : null, errors));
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
            {r.robotMatch && <span className="evidence-tag" title={r.robotMatch.match === 'uses' ? `Uses ${r.robotMatch.why}` : r.robotMatch.match === 'ai' ? r.robotMatch.why : 'The advisory names this robot'}>
              {r.robotMatch.match === 'named' ? 'Names this robot' : r.robotMatch.match === 'uses' ? `Uses ${r.robotMatch.why}` : 'AI guess'}
            </span>}
            {r.exploited && <span className="evidence-tag evidence-confirmed">Known exploited</span>}
            {r.evidence.map((e, i) => <span className={`evidence-tag ${/unverified|mentioned/i.test(e) ? 'evidence-possible' : ''}`} key={i}>{e}</span>)}
            {!r.exploited && !r.evidence.length && <span>No exploit evidence found</span>}
            <span>Published {r.published || 'unknown'}</span>
          </div>
          {r.robotHits?.length > 0 && <div className="intel-meta intel-robot-hits"><strong>Robots at risk:</strong> {r.robotHits.map((h) => h.match === 'ai' ? `${h.name} (AI guess)` : h.name).join(', ')}</div>}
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
          {r.robotMatch?.match === 'uses' && <p><strong>Robot match:</strong> This record affects {r.robotMatch.why}, a component this robot uses. Your setup may differ.</p>}
          {r.robotMatch?.match === 'ai' && <p><strong>AI guess:</strong> {r.robotMatch.why || 'The model guessed this robot from the record text.'}{r.robotMatch.quote && <> Quote from source: “{r.robotMatch.quote}”</>}</p>}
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

export function EntryList({ records, preview = 3, paginated = false }) {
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
  const [urgentOpen, setUrgentOpen] = useState(false);
  const urgentId = useId();
  if (!data) return <section className="intel-panel" role="status"><p className="intel-note">Loading security intelligence…</p></section>;
  const stale = Boolean(data.checked) && days(data.checked) > 0.5;
  const robotsById = new Map(data.robots.map((robot) => [robot.id, robot]));
  const robotHits = (id) => (data.robotMatches[id] ?? []).map((hit) => ({
    ...hit, name: robotsById.get(hit.robot)?.name || hit.robot,
  }));
  const critical = urgent(data).map((r) => ({ ...r, robotHits: robotHits(r.id) }));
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
      <details className="intel-freshness">
        <summary>Data coverage · Checked {data.checked && Number.isFinite(Date.parse(data.checked)) ? new Date(data.checked).toLocaleString() : 'unavailable'} <ChevronDown size={13} aria-hidden="true" /></summary>
        <p>Compare your version yourself; NVD keyword searches cover the last 120 days, plus our collected database.</p>
      </details>
      {stale && <p className="intel-warning"><strong>Data may be incomplete:</strong> not updated for 12 hours</p>}
    </>
  );
}
