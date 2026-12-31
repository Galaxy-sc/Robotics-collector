import { useMemo, useState } from 'react';
import { Bot } from 'lucide-react';
import { EntryList } from './Alerts';

const KIND_ORDER = ['Humanoid and legged', 'Mobile robots', 'Robot arms', 'Drones', 'Robot vacuums',
  'Lawn mowers', 'Service and education', 'Software stacks'];
const MATCH_ORDER = { named: 0, uses: 1, ai: 2 };
const safeUrl = (value) => typeof value === 'string' && /^https?:\/\//i.test(value.trim()) ? value.trim() : undefined;

export default function Robots({ data }) {
  const [selected, setSelected] = useState('');
  const robots = data?.robots ?? [];
  const matchesByRobot = useMemo(() => {
    const out = new Map();
    for (const [rid, hits] of Object.entries(data?.robotMatches ?? {})) {
      for (const hit of Array.isArray(hits) ? hits : []) {
        if (!hit || typeof hit.robot !== 'string') continue;
        if (!out.has(hit.robot)) out.set(hit.robot, []);
        out.get(hit.robot).push({ rid, match: hit.match, why: hit.why || '' });
      }
    }
    return out;
  }, [data]);
  const recordsById = useMemo(() => new Map((data?.records ?? []).map((r) => [r.id, r])), [data]);
  const groups = useMemo(() => {
    const map = new Map(KIND_ORDER.map((kind) => [kind, []]));
    for (const robot of robots) {
      const kind = KIND_ORDER.includes(robot.kind) ? robot.kind : 'Other';
      if (!map.has(kind)) map.set(kind, []);
      map.get(kind).push(robot);
    }
    return [...map].filter(([, list]) => list.length > 0);
  }, [robots]);
  if (!robots.length) return null;
  const robot = robots.find((r) => r.id === selected);
  const hits = robot ? matchesByRobot.get(robot.id) ?? [] : [];
  const records = hits.map((hit) => {
    const record = recordsById.get(hit.rid);
    return record ? { ...record, robotMatch: { match: hit.match, why: hit.why } } : null;
  }).filter(Boolean).sort((a, b) => (MATCH_ORDER[a.robotMatch.match] ?? 3) - (MATCH_ORDER[b.robotMatch.match] ?? 3)
    || (b.score ?? 0) - (a.score ?? 0) || String(b.published || '').localeCompare(String(a.published || '')));
  const mapped = robots.filter((r) => (matchesByRobot.get(r.id)?.length ?? 0) > 0).length;
  const source = safeUrl(robot?.source);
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
      <div className="robot-groups">
        {groups.map(([kind, list]) => (
          <div className="robot-group" key={kind}>
            <h3>{kind}</h3>
            <div className="robot-chips">
              {list.map((r) => {
                const count = matchesByRobot.get(r.id)?.length ?? 0;
                const active = selected === r.id;
                return (
                  <button type="button" key={r.id} className={active ? 'robot-chip is-active' : 'robot-chip'}
                    aria-pressed={active} onClick={() => setSelected(active ? '' : r.id)}>
                    {r.name}{count > 0 && <span className="robot-count">{count}</span>}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </div>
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
                that component. &quot;AI guess&quot; is a model guess.</p>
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
