import { useEffect, useState } from 'react';
import { ArrowUpRight, ChevronLeft, ChevronRight, Radio } from 'lucide-react';

// A glob, so the build still works before the first brief exists.
const files = import.meta.glob('../../data/ai_brief.json', { eager: true, query: '?url', import: 'default' });
const url = Object.values(files)[0];

export function useBrief() {
  const [brief, setBrief] = useState(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (!url) { setBrief({ unavailable: true }); return; }
    const controller = new AbortController();
    fetch(url, { signal: controller.signal })
      .then((res) => { if (!res.ok) throw new Error(`HTTP ${res.status}`); return res.json(); })
      .then((data) => {
        if (controller.signal.aborted) return;
        if (!Array.isArray(data?.items)) throw new Error('Invalid brief');
        setBrief({ ...data, items: data.items.filter((item) => item && typeof item.title === 'string') });
      })
      .catch(() => { if (!controller.signal.aborted) setBrief({ unavailable: true }); });
    return () => controller.abort();
  }, [attempt]);
  return { brief, retry: () => { setBrief(null); setAttempt((n) => n + 1); } };
}

export default function Brief({ brief, onRetry }) {
  const [index, setIndex] = useState(0);
  if (!brief || brief.unavailable || !brief.items?.length) return (
    <aside className="intel-panel intel-brief" aria-label="Robot's daily brief">
      <header className="intel-heading"><Radio className="intel-heading-icon" size={20} aria-hidden="true" /><div><h2>Today’s picks</h2></div></header>
      <p className="intel-note" role="status">{!brief ? 'Loading daily brief…' : brief.unavailable ? 'Daily brief unavailable.' : 'No picks available today.'}</p>
      {brief?.unavailable && <button className="intel-more" type="button" onClick={onRetry}>Retry daily brief</button>}
    </aside>
  );
  const item = brief.items[index % brief.items.length];
  const safe = /^https?:\/\//i.test(item.url);
  const position = index % brief.items.length;
  const step = (direction) => setIndex((current) => (current + direction + brief.items.length) % brief.items.length);
  return (
    <aside className={brief.alert ? 'intel-panel intel-brief intel-brief-alert' : 'intel-panel intel-brief'} aria-label="Robot's daily brief">
      <header className="intel-heading">
        <Radio className="intel-heading-icon" size={20} aria-hidden="true" />
        <div><h2>Today’s picks</h2><p>{brief.date}{brief.alert && ' · Active exploitation reported'}</p></div>
      </header>
      {brief.alert && <p className="intel-warning">Heads up: something here is being actively exploited.</p>}
      <div className="intel-brief-content" aria-live="polite">
        {safe ? <a className="intel-link" href={item.url} target="_blank" rel="noreferrer">{item.title}<ArrowUpRight size={13} aria-hidden="true" /></a> : <span className="intel-link">{item.title}</span>}
        {item.line && <p>{item.line} <span className="intel-ai">AI-written</span></p>}
      </div>
      <footer className="intel-brief-footer">
        <span>{position + 1} of {brief.items.length}</span>
        <div className="intel-brief-nav">
          <button type="button" aria-label="Previous pick" disabled={brief.items.length < 2} onClick={() => step(-1)}><ChevronLeft size={17} aria-hidden="true" /></button>
          <button type="button" aria-label="Next pick" disabled={brief.items.length < 2} onClick={() => step(1)}><ChevronRight size={17} aria-hidden="true" /></button>
        </div>
      </footer>
    </aside>
  );
}
