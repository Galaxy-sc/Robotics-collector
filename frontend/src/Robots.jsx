import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Bot, ChevronDown } from 'lucide-react';
import { EntryList } from './Alerts';

const MATCH_ORDER = { named: 0, uses: 1, ai: 2 };
const safeUrl = (value) => typeof value === 'string' && /^https?:\/\//i.test(value.trim()) ? value.trim() : undefined;

export default function Robots({ data }) {
  const [query, setQuery] = useState('');
  const [vendor, setVendor] = useState('');
  const [selected, setSelected] = useState('');
  const [showAll, setShowAll] = useState(false);
  const [overflow, setOverflow] = useState(false);
  const listRef = useRef(null);
  const robots = data?.robots ?? [];
  const matchesByRobot = useMemo(() => {
    const out = new Map();
    for (const [rid, hits] of Object.entries(data?.robotMatches ?? {})) {
      for (const hit of Array.isArray(hits) ? hits : []) {
        if (!hit || typeof hit.robot !== 'string') continue;
        if (!out.has(hit.robot)) out.set(hit.robot, []);
        out.get(hit.robot).push({ rid, match: hit.match, why: hit.why || '', quote: hit.quote || '' });
      }
    }
    return out;
  }, [data]);
  const recordsById = useMemo(() => new Map((data?.records ?? []).map((r) => [r.id, r])), [data]);
  const vendors = useMemo(() => {
    const map = new Map();
    for (const robot of robots) {
      const name = robot.vendor || 'Other';
      if (!map.has(name)) map.set(name, []);
      map.get(name).push(robot);
    }
    return [...map];
  }, [robots]);
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const filtered = useMemo(() => {
    if (!terms.length) return [];
    return robots.filter((robot) => {
      const haystack = [robot.name, robot.vendor, robot.kind, ...(robot.components ?? []), ...(robot.uses ?? [])]
        .join(' ').toLowerCase();
      return terms.every((term) => haystack.includes(term));
    });
  }, [robots, query]); // eslint-disable-line react-hooks/exhaustive-deps
  const robot = robots.find((r) => r.id === selected);
  const hits = robot ? matchesByRobot.get(robot.id) ?? [] : [];
  const records = hits.map((hit) => {
    const record = recordsById.get(hit.rid);
    return record ? { ...record, robotMatch: { match: hit.match, why: hit.why, quote: hit.quote } } : null;
  }).filter(Boolean).sort((a, b) => (MATCH_ORDER[a.robotMatch.match] ?? 3) - (MATCH_ORDER[b.robotMatch.match] ?? 3)
    || (b.score ?? 0) - (a.score ?? 0) || String(b.published || '').localeCompare(String(a.published || '')));
  const shownVendor = vendors.find(([name]) => name === vendor);
  const mapped = robots.filter((r) => (matchesByRobot.get(r.id)?.length ?? 0) > 0).length;
  const source = safeUrl(robot?.source);
  const searching = terms.length > 0;
  const clamped = !showAll && (searching || !shownVendor);
  useLayoutEffect(() => {
    const element = listRef.current;
    if (!element) return;
    const check = () => setOverflow(element.scrollHeight > element.clientHeight + 2);
    check();
    if (!window.ResizeObserver) return;
    const observer = new ResizeObserver(check);
    observer.observe(element);
    return () => observer.disconnect();
  }, [clamped, query, vendor, selected, robots]);
  if (!robots.length) return null;
  const robotChip = (r) => {
    const count = matchesByRobot.get(r.id)?.length ?? 0;
    const active = selected === r.id;
    return (
      <button type="button" key={r.id} className={active ? 'robot-chip is-active' : 'robot-chip'}
        title={r.vendor} aria-pressed={active} onClick={() => setSelected(active ? '' : r.id)}>
        {r.name}{count > 0 && <span className="robot-count">{count}</span>}
      </button>
    );
  };
  return (
    <section className="intel-panel robot-panel" aria-labelledby="robot-heading">
      <header className="intel-heading">
        <Bot className="intel-heading-icon" size={20} aria-hidden="true" />
        <div>
          <h2 id="robot-heading">Robots in the market <span className="intel-count">{robots.length}</span></h2>
          <p>Pick a robot model to see advisories that name it or affect a component it uses. AI guesses are marked.
            {' '}{mapped} of {robots.length} have at least one match.</p>
        </div>
      </header>
      <label className="robot-search">
        <span className="sr-only">Search robots</span>
        <input type="search" placeholder="Search robot, vendor or component" value={query}
          onChange={(event) => setQuery(event.target.value)} />
      </label>
      <div ref={listRef} id="robot-list" className={clamped ? 'robot-list is-clamped' : 'robot-list'}>
        {searching ? (
          filtered.length ? vendors.map(([name, list]) => {
            const matches = list.filter((r) => filtered.includes(r));
            if (!matches.length) return null;
            return (
              <div className="robot-group" key={name}>
                <h3>{name}</h3>
                <div className="robot-chips">{matches.map(robotChip)}</div>
              </div>
            );
          }) : <p className="intel-note" role="status">No robot matches &quot;{query.trim()}&quot;.</p>
        ) : (
          <>
            <div className="robot-chips robot-vendors">
              {vendors.map(([name, list]) => (
                <button type="button" key={name} className={vendor === name ? 'robot-chip is-active' : 'robot-chip'}
                  aria-pressed={vendor === name} onClick={() => {
                    const next = vendor === name ? '' : name;
                    setVendor(next);
                    setShowAll(false);
                    if (robot && next && robot.vendor !== next) setSelected('');
                  }}>
                  {name}<span className="robot-count">{list.length}</span>
                </button>
              ))}
            </div>
            {shownVendor && (
              <div className="robot-group robot-products">
                <h3>{shownVendor[0]} models</h3>
                <div className="robot-chips">{shownVendor[1].map(robotChip)}</div>
              </div>
            )}
          </>
        )}
      </div>
      {(overflow || showAll) && (
        <button type="button" className="intel-more robot-more" aria-expanded={showAll} aria-controls="robot-list"
          onClick={() => setShowAll((open) => !open)}>
          {showAll ? 'Show less' : 'Show all'} <ChevronDown size={15} aria-hidden="true" />
        </button>
      )}
      {robot && (
        <div className="robot-detail">
          <div className="robot-detail-head">
            <div>
              <h3>{robot.name}</h3>
              <p>{robot.vendor} · {robot.kind}{source && <> · <a href={source} target="_blank" rel="noreferrer">Manufacturer info</a></>}</p>
            </div>
            <button type="button" className="quiet-button" onClick={() => setSelected('')}>Close</button>
          </div>
          {robot.components?.length > 0 && (
            <p className="robot-components"><strong>Known components:</strong>
              {robot.components.map((c) => <span className="evidence-tag" key={c}>{c}</span>)}
            </p>
          )}
          {robot.uses?.length > 0 && <p className="intel-note">Watched components: {robot.uses.join(', ')}</p>}
          {records.length > 0 ? (
            <>
              <p className="intel-note">{records.length} matching record{records.length === 1 ? '' : 's'}.
                {' '}&quot;Names this robot&quot; is direct. &quot;Uses ...&quot; is possible because the robot uses
                that component. &quot;AI guess&quot; is a model guess with a quote from the source.</p>
              <EntryList key={robot.id} records={records} preview={5} />
            </>
          ) : (
            <p className="intel-note" role="status">No advisory in our data names this robot or a component it uses.
              That does not mean it is safe.</p>
          )}
        </div>
      )}
    </section>
  );
}
