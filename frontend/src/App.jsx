import { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { ArrowDown, ArrowDownUp, ArrowUp, ChevronDown, ChevronLeft, ChevronRight, Palette, Search, SlidersHorizontal, X } from 'lucide-react';
import { loadItems, label, totals, SOURCES, RECENT_DAYS } from './data';
import Robot from './Robot';
import CopyCve from './CopyCve';
import Brief, { useBrief } from './Brief';
import Robots from './Robots';
import Alerts, { Backlog, backlog, useAlerts, urgent } from './Alerts';

const FACETS = [
  ['platforms', 'Platform'],
  ['severity', 'Severity'],
  ['risks', 'Risk category'],
  ['source', 'Source'],
];
const FLAGS = [
  ['exploited', 'Known exploited'],
  ['poc', 'Has public PoC'],
  ['kinetic', 'Possible physical impact'],
];
const TYPE_ORDER = ['Vulnerabilities', 'Research', 'News and issues', 'Code', 'Exploits'];
const TYPE_LABELS = { Vulnerabilities: 'Vulnerability', Exploits: 'Exploit', 'News and issues': 'News & issues' };
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'None', 'Unscored'];
const EMPTY = { q: '', type: '', platforms: '', severity: '', risks: '', source: '', exploited: false, poc: false, kinetic: false };
const PAGE_SIZE = 12;
const LOADING = { items: [], status: 'loading', skipped: 0 };
const THEMES = { classic: 'Classic', graphite: 'Graphite', silver: 'Silver', indigo: 'Indigo', titanium: 'Titanium', ocean: 'Ocean', dusk: 'Dusk' };
const THEME_KEY = 'kinetic-theme';
const SORT_OPTIONS = [
  ['date', 'Newest first'],
  ['date-asc', 'Oldest first'],
  ['cvss', 'Highest CVSS'],
  ['cvss-asc', 'Lowest CVSS'],
  ['platform-asc', 'Platform A–Z'],
  ['platform-desc', 'Platform Z–A'],
  ['score', 'Highest evidence score'],
];

const FILTER_PARAMS = { q: 'q', type: 'type', platforms: 'platform', severity: 'severity', risks: 'risk', source: 'source', exploited: 'exploited', poc: 'poc', kinetic: 'kinetic' };
function readIndexState() {
  const params = new URLSearchParams(window.location.search);
  const filters = { ...EMPTY };
  for (const [field, param] of Object.entries(FILTER_PARAMS)) {
    if (typeof EMPTY[field] === 'boolean') filters[field] = params.get(param) === '1';
    else filters[field] = params.get(param) || '';
  }
  const sort = SORT_OPTIONS.some(([key]) => key === params.get('sort')) ? params.get('sort') : 'date';
  const page = Number(params.get('page'));
  const view = params.get('view');
  // A shared link with filters, sorting or a page number means the whole index.
  const narrowed = Object.values(FILTER_PARAMS).some((param) => params.has(param)) || params.has('sort') || params.has('page');
  const scope = view !== 'new' && (view === 'all' || view === 'backlog' || narrowed) ? 'all' : 'new';
  if (scope === 'new') filters.type = '';
  return { filters, sort, scope, page: Number.isSafeInteger(page) && page > 0 ? page : 1, backlog: view === 'backlog' };
}

function syncIndexState(filters, sort, page, showBacklog, scope) {
  const url = new URL(window.location.href);
  for (const [field, param] of Object.entries(FILTER_PARAMS)) {
    if (filters[field]) url.searchParams.set(param, typeof filters[field] === 'boolean' ? '1' : filters[field]);
    else url.searchParams.delete(param);
  }
  if (sort === 'date') url.searchParams.delete('sort'); else url.searchParams.set('sort', sort);
  if (page === 1) url.searchParams.delete('page'); else url.searchParams.set('page', String(page));
  const narrowed = Object.values(FILTER_PARAMS).some((param) => url.searchParams.has(param)) || sort !== 'date' || page !== 1;
  const view = showBacklog ? 'backlog' : scope === 'new' ? narrowed && 'new' : !narrowed && 'all';
  if (view) url.searchParams.set('view', view); else url.searchParams.delete('view');
  if (url.href !== window.location.href) window.history.replaceState(window.history.state, '', url.href);
}

function readTheme() {
  try {
    const saved = window.localStorage.getItem(THEME_KEY);
    if (Object.hasOwn(THEMES, saved)) return saved;
  } catch {
    // The theme can still be changed when browser storage is unavailable.
  }
  return 'graphite';
}

const dateFormat = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' });

function facetValues(item, key) {
  const value = item[key];
  return Array.isArray(value) ? value : [value];
}

function matches(item, filters, skip) {
  if (filters.terms?.some((term) => !item.search.includes(term))) return false;
  if (skip !== 'type' && filters.type && item.type !== filters.type) return false;

  for (const [key] of FACETS) {
    if (skip !== key && filters[key] && !facetValues(item, key).includes(filters[key])) return false;
  }

  return FLAGS.every(([key]) => !filters[key] || item[key]);
}

function counts(items, filters, key) {
  const totals = new Map();
  for (const item of items) {
    const matchesOtherFilters = matches(item, filters, key);
    for (const value of facetValues(item, key)) {
      totals.set(value, (totals.get(value) ?? 0) + Number(matchesOtherFilters));
    }
  }
  return totals;
}

function facetOptions(items, filters, key) {
  const options = counts(items, filters, key);
  // A filter chosen on another tab stays visible even if nothing here has it.
  if (filters[key] && !options.has(filters[key])) options.set(filters[key], 0);
  if (key === 'severity') return SEVERITIES.map((value) => [value, options.get(value) ?? 0]);
  return [...options].sort(([a, first], [b, second]) => second - first || label(a).localeCompare(label(b)));
}

function formatDate(value) {
  if (!value) return '—';
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isNaN(date.getTime()) ? value : dateFormat.format(date);
}

function visiblePlatforms(item) {
  return item.platforms.filter((platform) => platform !== 'general');
}

function compareAvailable(a, b, compare) {
  if (a == null || b == null) return Number(a == null) - Number(b == null);
  return compare(a, b);
}

function compareDate(a, b, ascending = false) {
  return compareAvailable(a.date || null, b.date || null,
    (first, second) => ascending ? first.localeCompare(second) : second.localeCompare(first));
}

function compareRecords(a, b, sort) {
  if (sort === 'score') return b.score - a.score || compareDate(a, b);
  if (sort === 'cvss' || sort === 'cvss-asc') {
    return compareAvailable(a.cvss, b.cvss,
      (first, second) => sort === 'cvss-asc' ? first - second : second - first) || compareDate(a, b);
  }
  if (sort === 'platform-asc' || sort === 'platform-desc') {
    const first = visiblePlatforms(a)[0];
    const second = visiblePlatforms(b)[0];
    return compareAvailable(first ? label(first) : null, second ? label(second) : null,
      (left, right) => (sort === 'platform-asc' ? 1 : -1) * left.localeCompare(right, 'en', { sensitivity: 'base' }))
      || compareDate(a, b);
  }
  return compareDate(a, b, sort === 'date-asc');
}

function SortHeading({ name, ascending, descending, initial = descending, sort, onSort, disabled, className }) {
  const direction = sort === ascending ? 'ascending' : sort === descending ? 'descending' : undefined;
  const next = direction === 'ascending' ? descending : direction === 'descending' ? ascending : initial;
  const Icon = direction === 'ascending' ? ArrowUp : direction === 'descending' ? ArrowDown : ArrowDownUp;
  return (
    <th scope="col" className={className} aria-sort={direction}>
      <button type="button" className="column-sort" disabled={disabled}
        aria-label={`Sort by ${name}`} title={`Sort by ${name} (${next === ascending ? 'ascending' : 'descending'})`}
        onClick={() => onSort(next)}>
        {name}<Icon size={12} aria-hidden="true" />
      </button>
      <span className="column-sort-mobile">{name}</span>
    </th>
  );
}

const animate = () => !window.matchMedia('(prefers-reduced-motion: reduce)').matches;

function pageNumbers(current, total) {
  const nearby = [1, current - 1, current, current + 1, total];
  return [...new Set(nearby)].filter((page) => page >= 1 && page <= total).sort((a, b) => a - b);
}

function Facet({ field, name, items, filters, onChange, compact = false }) {
  const options = useMemo(() => facetOptions(items, filters, field), [items, filters, field]);
  return (
    <label className={compact ? 'control facet facet-compact' : 'facet'}>
      <span className={compact ? 'sr-only' : undefined}>{name}</span>
      <span className="select-shell">
        <select aria-label={name} value={filters[field]} onChange={(event) => onChange({ [field]: event.target.value })}>
          <option value="">{compact ? name : 'All'}</option>
          {options.map(([value, n]) => (
            <option key={value} value={value}>{label(value)} ({n})</option>
          ))}
        </select>
        <ChevronDown size={14} aria-hidden="true" />
      </span>
    </label>
  );
}

function LoadingRows() {
  return (
    <tbody className="boot-placeholders" aria-hidden="true">
      {['wide', 'short', 'medium'].map((width) => (
        <tr key={width} className={`boot-row boot-row-${width}`}>
          <td colSpan={5}>
            <span className="boot-line" />
            <span className="boot-meta" />
          </td>
        </tr>
      ))}
    </tbody>
  );
}

function Record({ item, expanded, onToggle, detailId }) {
  const platforms = visiblePlatforms(item);
  const tags = [...new Set([...item.risks, ...platforms])].filter((tag) => tag !== 'UNMAPPED');
  return (
    <>
      <tr className="record-row" onClick={(event) => {
        if (event.target.closest('a, button')) return;
        const selection = window.getSelection();
        if (selection && !selection.isCollapsed &&
          (event.currentTarget.contains(selection.anchorNode) || event.currentTarget.contains(selection.focusNode))) return;
        onToggle();
      }}>
        <td className="record-main">
          {item.url ? (
            <a className="record-title record-link" href={item.url} target="_blank" rel="noopener noreferrer">
              {item.title}<span className="sr-only"> (opens in a new tab)</span>
            </a>
          ) : <span className="record-title">{item.title}</span>}
          <div className="record-meta">
            <span className="record-type">{TYPE_LABELS[item.type] ?? item.type}</span>
            {item.cve && <><span className="separator" aria-hidden="true" /><span className="cve-label">{item.cve}<CopyCve value={item.cve} /></span></>}
            <span className="separator" aria-hidden="true" />
            <span>{item.source}</span>
            {item.exploited && <span className="evidence-tag evidence-confirmed">Known exploited</span>}
            {item.poc && <span className="evidence-tag evidence-possible">Public PoC</span>}
            {item.kinetic && <span className="evidence-tag">Physical impact</span>}
          </div>
          {item.summary && <p className="record-excerpt">{item.summary}</p>}
        </td>
        <td className="platform-cell">
          {platforms.length ? (
            <span title={platforms.map(label).join(', ')}>
              {label(platforms[0])}{platforms.length > 1 && <span className="extra-platforms"> +{platforms.length - 1}</span>}
            </span>
          ) : '—'}
        </td>
        <td className="date-cell"><time dateTime={item.date || undefined}>{formatDate(item.date)}</time></td>
        <td className="cvss-cell">
          {item.cvss != null ? (
            <span className={`cvss severity-${item.severity.toLowerCase()}`} title={`CVSS ${item.cvss.toFixed(1)} · ${item.severity}`}>
              <span className="severity-dot" aria-hidden="true" />
              <span>{item.cvss.toFixed(1)}</span>
              <span className="severity-text">{item.severity}</span>
            </span>
          ) : <span className="muted" aria-label="CVSS unavailable">—</span>}
        </td>
        <td className="details-cell">
          <button type="button" className="record-toggle" aria-expanded={expanded}
            aria-label={`Details for ${item.title}`}
            aria-controls={expanded ? detailId : undefined} onClick={onToggle}>
            Details <ChevronDown className="record-chevron" size={14} aria-hidden="true" />
          </button>
        </td>
      </tr>
      {expanded && (
        <tr className="record-details" id={detailId}>
          <td colSpan={5}>
            <div className="details-inner">
              {item.summary && <p>{item.summary}</p>}
              <ul className="record-tags">
                <li>Evidence score <b>{item.score}</b></li>
                {FLAGS.filter(([key]) => item[key]).map(([key, name]) => <li key={key}>{name}</li>)}
                {tags.map((tag) => <li key={tag}>{label(tag)}</li>)}
              </ul>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

export default function App() {
  const [recent, setRecent] = useState(LOADING);
  const [all, setAll] = useState(LOADING);
  const [initial] = useState(readIndexState);
  const [scope, setScope] = useState(initial.scope);
  // A set is downloaded the first time it is shown, and kept after that.
  const [wanted, setWanted] = useState(() => ({ recent: initial.scope === 'new', all: initial.scope === 'all' && !initial.backlog }));
  const [filters, setFilters] = useState(initial.filters);
  const effectiveFilters = useMemo(() => ({ ...filters, terms: filters.q.trim().toLowerCase().split(/\s+/).filter(Boolean) }), [filters]);
  const [theme, setTheme] = useState(readTheme);
  const [sort, setSort] = useState(initial.sort);
  const [page, setPage] = useState(initial.page);
  const [openRecord, setOpenRecord] = useState(null);
  const [moreFilters, setMoreFilters] = useState(false);
  const [attempt, setAttempt] = useState({ recent: 0, all: 0 });
  const { brief, retry: retryBrief } = useBrief();
  const { data: alerts, retry: retryAlerts } = useAlerts();
  const [showBacklog, setShowBacklog] = useState(initial.backlog);
  const search = useRef(null);
  const tableTop = useRef(null);
  const controls = useRef(null);
  const current = scope === 'new' ? recent : all;
  const setCurrent = scope === 'new' ? setRecent : setAll;
  const { items, status, skipped } = current;
  const loading = status === 'loading';

  useLayoutEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = theme;
    const background = window.getComputedStyle(root).getPropertyValue('--bg').trim();
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', background);
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch {
      // The selected theme remains active until the page is reloaded.
    }
  }, [theme]);

  useEffect(() => {
    if (!wanted.recent) return;
    const controller = new AbortController();
    loadItems(SOURCES.recent, controller.signal)
      .then((result) => { if (!controller.signal.aborted) setRecent({ ...result, status: 'ready', reveal: animate() }); })
      .catch(() => { if (!controller.signal.aborted) setRecent({ ...LOADING, status: 'error' }); });
    return () => controller.abort();
  }, [wanted.recent, attempt.recent]);

  useEffect(() => {
    if (!wanted.all) return;
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      // First the small index so the table appears, then the full summaries for search and details.
      let shown = false;
      try {
        const index = await loadItems(SOURCES.index, signal);
        if (signal.aborted) return;
        setAll({ ...index, status: 'ready', reveal: animate() });
        shown = true;
      } catch {
        if (signal.aborted) return;
      }
      try {
        const full = await loadItems(SOURCES.full, signal);
        if (!signal.aborted) setAll({ ...full, status: 'ready', complete: true });
      } catch {
        if (signal.aborted) return;
        setAll((previous) => shown ? { ...previous, fullFailed: true } : { ...LOADING, status: 'error' });
      }
    }
    load();
    return () => controller.abort();
  }, [wanted.all, attempt.all]);

  useEffect(() => {
    function focusShortcut(event) {
      const field = event.target;
      const target = search.current || document.getElementById('backlog-search');
      if (!target || event.key !== '/' || event.metaKey || event.ctrlKey || event.altKey || event.defaultPrevented) return;
      if (field instanceof HTMLElement && (field.matches('input, textarea, select') || field.isContentEditable)) return;
      event.preventDefault();
      target.focus();
    }
    window.addEventListener('keydown', focusShortcut);
    return () => window.removeEventListener('keydown', focusShortcut);
  }, []);

  const results = useMemo(() => items.filter((item) => matches(item, effectiveFilters))
    .sort((a, b) => compareRecords(a, b, sort)), [items, effectiveFilters, sort]);
  const pages = Math.ceil(results.length / PAGE_SIZE);
  const currentPage = Math.min(page, Math.max(1, pages));
  const start = (currentPage - 1) * PAGE_SIZE;
  const activeFilters = Object.entries(filters).filter(([key, value]) => key !== 'type' && Boolean(value)).length;
  // Tab numbers: counted from the records when they are here, else known from the build.
  const types = useMemo(() => {
    const known = all.status === 'ready' ? counts(all.items, effectiveFilters, 'type') : activeFilters ? null : totals.types;
    const choices = [...TYPE_ORDER, ...[...(known ?? totals.types).keys()].filter((value) => !TYPE_ORDER.includes(value))];
    const sum = known && [...known.values()].reduce((total, n) => total + n, 0);
    return [['', 'All records', sum],
      ...choices.map((value) => [value, value === 'News and issues' ? 'News & issues' : value, known && (known.get(value) ?? 0)])];
  }, [all, effectiveFilters, activeFilters]);
  const newCount = useMemo(() => recent.status === 'ready'
    ? recent.items.filter((item) => matches(item, effectiveFilters, 'type')).length
    : activeFilters ? null : totals.recent, [recent, effectiveFilters, activeFilters]);
  const advancedCount = Number(Boolean(filters.risks)) + Number(Boolean(filters.source)) + FLAGS.filter(([key]) => filters[key]).length;

  useEffect(() => {
    if (status !== 'ready' && !showBacklog) return;
    if (status === 'ready' && page !== currentPage) setPage(currentPage);
    syncIndexState(filters, sort, status === 'ready' ? currentPage : page, showBacklog, scope);
  }, [filters, sort, currentPage, page, showBacklog, scope, status]);

  useEffect(() => {
    const restore = () => {
      const next = readIndexState();
      setFilters(next.filters); setSort(next.sort); setPage(next.page);
      setShowBacklog(next.backlog); setOpenRecord(null); setScope(next.scope);
      if (!next.backlog) setWanted((previous) => ({ ...previous, [next.scope === 'new' ? 'recent' : 'all']: true }));
    };
    window.addEventListener('popstate', restore);
    return () => window.removeEventListener('popstate', restore);
  }, []);

  useEffect(() => {
    const element = controls.current;
    if (!element || !window.ResizeObserver) return;
    const observer = new ResizeObserver(() => document.documentElement.style.setProperty('--index-controls-height', `${element.offsetHeight}px`));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  function updateFilters(patch) {
    setFilters((previous) => ({ ...previous, ...patch }));
    setPage(1);
    setOpenRecord(null);
  }

  function showScope(next, patch = {}) {
    setScope(next);
    setShowBacklog(false);
    setWanted((previous) => ({ ...previous, [next === 'new' ? 'recent' : 'all']: true }));
    updateFilters(patch);
  }

  function retry() {
    const name = scope === 'new' ? 'recent' : 'all';
    setCurrent((previous) => previous.status === 'error' ? LOADING : { ...previous, fullFailed: false });
    setAttempt((previous) => ({ ...previous, [name]: previous[name] + 1 }));
  }

  function updateSort(next) {
    setSort(next);
    setPage(1);
    setOpenRecord(null);
  }

  function goToPage(next) {
    setPage(next);
    setOpenRecord(null);
    tableTop.current?.focus({ preventScroll: true });
    tableTop.current?.scrollIntoView({ block: 'start' });
  }

  return (
    <>
      <header className="topbar">
        <div className="wrap topbar-inner">
          <a className="brand" href={import.meta.env.BASE_URL} aria-label="Kinetic home">
            <img src={`${import.meta.env.BASE_URL}favicon.svg`} width="24" height="24" alt="" />
            <span>Kinetic</span>
          </a>
          <span className="topbar-divider" aria-hidden="true" />
          <span className="product">Robotics security index</span>
          <label className="theme-picker">
            <Palette size={15} aria-hidden="true" />
            <span>Theme</span>
            <span className="select-shell">
              <select aria-label="Theme" value={theme} onChange={(event) => setTheme(event.target.value)}>
                {Object.entries(THEMES).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
              </select>
              <ChevronDown size={14} aria-hidden="true" />
            </span>
          </label>
        </div>
      </header>

      <main className="wrap">
        <section className="hero" aria-labelledby="page-title">
          <div>
            <h1 id="page-title">Know what can hack your robot.</h1>
            <p>Vulnerabilities, exploits and research for ROS, drones and physical AI, collected daily.</p>
          </div>
          <Robot booting={loading} mood={brief?.alert || urgent(alerts).length ? 'worried' : undefined} />
        </section>

        <Alerts data={alerts} onRetry={retryAlerts} />
        <Robots data={alerts} />
        <Brief brief={brief} onRetry={retryBrief} />

        <div className="index-controls" ref={controls}>
        <nav className="type-tabs" aria-label="Record type">
          <button type="button" aria-pressed={!showBacklog && scope === 'new'} title={`Published in the last ${RECENT_DAYS} days`}
            onClick={() => showScope('new', { type: '' })}>
            New{newCount != null && <span className="tab-count">{newCount.toLocaleString('en-US')}</span>}
          </button>
          {types.map(([value, name, total]) => (
            <button type="button" key={value} aria-pressed={!showBacklog && scope === 'all' && filters.type === value}
              onClick={() => showScope('all', { type: value })}>
              {name}{total != null && <span className="tab-count">{total.toLocaleString('en-US')}</span>}
            </button>
          ))}
          {alerts?.rulesAvailable || alerts?.aiAvailable ? (
            <button type="button" aria-pressed={showBacklog} onClick={() => setShowBacklog(true)}>
              Older exploitable<span className="tab-count">{backlog(alerts).length}</span>
            </button>
          ) : null}
        </nav>

        {!showBacklog && <>
        <div className="toolbar">
          <div className="search-field">
            <Search size={17} aria-hidden="true" />
            <input ref={search} type="search" aria-label="Search records" placeholder="Search by CVE, vendor or keyword" aria-keyshortcuts="/"
              value={filters.q} onChange={(event) => updateFilters({ q: event.target.value })} />
            {filters.q && (
              <button type="button" aria-label="Clear search" onClick={() => { updateFilters({ q: '' }); search.current?.focus(); }}>
                <X size={15} aria-hidden="true" />
              </button>
            )}
          </div>
          <Facet field="platforms" name="Platform" items={items} filters={effectiveFilters} onChange={updateFilters} compact />
          <Facet field="severity" name="Severity" items={items} filters={effectiveFilters} onChange={updateFilters} compact />
          <button type="button" className="control advanced-toggle" aria-expanded={moreFilters} aria-controls="advanced-filters"
            onClick={() => setMoreFilters((open) => !open)}>
            <SlidersHorizontal size={16} aria-hidden="true" />
            <span>More filters</span>{advancedCount > 0 && <span className="active-count">{advancedCount}</span>}
          </button>
          {activeFilters > 0 && (
            <button type="button" className="reset" onClick={() => updateFilters({ ...EMPTY, type: filters.type })}>Clear filters</button>
          )}
          <label className="control sort">
            <span className="sr-only">Sort by</span>
            <ArrowDownUp size={14} aria-hidden="true" />
            <span className="select-shell">
              <select aria-label="Sort by" value={sort} onChange={(event) => updateSort(event.target.value)}>
                {SORT_OPTIONS.map(([value, name]) => <option key={value} value={value}>{name}</option>)}
              </select>
              <ChevronDown size={14} aria-hidden="true" />
            </span>
          </label>
        </div>

        {activeFilters > 0 && <div className="filter-chips" aria-label="Active filters">
          {Object.entries(filters).filter(([field, value]) => field !== 'type' && Boolean(value)).map(([field, value]) => {
            const name = field === 'q' ? 'Search' : FACETS.find(([key]) => key === field)?.[1] || FLAGS.find(([key]) => key === field)?.[1];
            const title = typeof value === 'boolean' ? name : `${name}: ${label(value)}`;
            return <button type="button" className="filter-chip" key={field} aria-label={`Remove ${title}`} onClick={() => updateFilters({ [field]: EMPTY[field] })}><span>{title}</span><X size={13} aria-hidden="true" /></button>;
          })}
        </div>}
        <section id="advanced-filters" className="advanced-filters" aria-label="More filters" hidden={!moreFilters}>
          <Facet field="risks" name="Risk category" items={items} filters={effectiveFilters} onChange={updateFilters} />
          <Facet field="source" name="Source" items={items} filters={effectiveFilters} onChange={updateFilters} />
          <div className="flag-filters">
            {FLAGS.map(([key, name]) => (
              <label key={key}>
                <input type="checkbox" checked={filters[key]} onChange={(event) => updateFilters({ [key]: event.target.checked })} />
                {name}
              </label>
            ))}
          </div>
        </section>
        </>}
        </div>

        {showBacklog ? <Backlog data={alerts} /> : (
        <section className="results" aria-labelledby="records-heading">
          <h2 className="sr-only" id="records-heading">Records</h2>
          {loading && <p className="boot-status" role="status">{scope === 'all' ? `Loading all ${totals.all.toLocaleString('en-US')} records` : 'Loading records'}</p>}
          {scope === 'new' && status === 'ready' && activeFilters > 0 && (
            <p className="warning">Showing the last {RECENT_DAYS} days only. <button type="button" className="quiet-button" onClick={() => showScope('all')}>Search all records</button></p>
          )}
          {scope === 'all' && current.fullFailed && (
            <p className="warning" role="alert">Full summaries couldn’t be loaded, so search covers only their beginning. <button type="button" className="quiet-button" onClick={retry}>Retry</button></p>
          )}
          {scope === 'all' && status === 'ready' && !current.complete && !current.fullFailed && filters.q && (
            <p className="warning" role="status">Still loading full summaries; more matches may appear.</p>
          )}
          {status === 'error' && (
            <div className="notice" role="alert">
              <h3>Records couldn’t be loaded</h3>
              <p>Try fetching the index again.</p>
              <button type="button" className="quiet-button" onClick={retry}>Retry</button>
            </div>
          )}
          {!!skipped && <p className="warning">{skipped} unreadable records were skipped.</p>}
          {status === 'ready' && !results.length && (
            <div className="notice" role="status">
              <h3>No matching records</h3>
              <p>Change your search or clear the filters.</p>
              <button type="button" className="quiet-button" onClick={() => updateFilters(EMPTY)}>Reset filters</button>
            </div>
          )}
          {(loading || (status === 'ready' && results.length > 0)) && (
            <>
              <div ref={tableTop} className="table-start" tabIndex={-1} aria-label={`Results, page ${currentPage}`} />
              <table className={loading ? 'records-table records-loading' : 'records-table'} role="table"
                aria-label="Threat intelligence records" aria-busy={loading}>
                <colgroup><col /><col className="platform-column" /><col className="date-column" /><col className="cvss-column" /><col className="details-column" /></colgroup>
                <thead role="rowgroup">
                  <tr role="row">
                    <th scope="col">Record</th>
                    <SortHeading name="Platform" ascending="platform-asc" descending="platform-desc" initial="platform-asc"
                      sort={sort} onSort={updateSort} disabled={loading} />
                    <SortHeading name="Published" ascending="date-asc" descending="date"
                      sort={sort} onSort={updateSort} disabled={loading} />
                    <SortHeading name="CVSS" ascending="cvss-asc" descending="cvss" className="cvss-heading"
                      sort={sort} onSort={updateSort} disabled={loading} />
                    <th scope="col"><span className="sr-only">Details</span></th>
                  </tr>
                </thead>
                {loading ? <LoadingRows /> : (
                  <tbody role="rowgroup" className={current.reveal ? 'records-revealing' : undefined}
                    onAnimationEnd={(event) => {
                      if (event.target === event.currentTarget && event.animationName === 'records-reveal') {
                        setCurrent((previous) => ({ ...previous, reveal: false }));
                      }
                    }}>
                    {results.slice(start, start + PAGE_SIZE).map((item, index) => (
                      <Record key={item.key} item={item} detailId={`record-details-${start + index}`}
                        expanded={openRecord === item.key} onToggle={() => setOpenRecord((open) => open === item.key ? null : item.key)} />
                    ))}
                  </tbody>
                )}
              </table>
            </>
          )}
          {status === 'ready' && results.length > 0 && (
              <div className="results-footer">
                <p role="status">Showing {start + 1}–{Math.min(start + PAGE_SIZE, results.length)} of {results.length.toLocaleString('en-US')}</p>
                {pages > 1 && (
                  <nav className="pagination" aria-label="Results pages">
                    <button type="button" aria-label="Previous page" disabled={currentPage === 1} onClick={() => goToPage(currentPage - 1)}>
                      <ChevronLeft size={16} aria-hidden="true" />
                    </button>
                    {pageNumbers(currentPage, pages).map((number, index, numbers) => (
                      <Fragment key={number}>
                        {index > 0 && number - numbers[index - 1] > 1 && <span aria-hidden="true">…</span>}
                        <button type="button" aria-label={`Page ${number}`} aria-current={currentPage === number ? 'page' : undefined}
                          onClick={() => goToPage(number)}>{number}</button>
                      </Fragment>
                    ))}
                    <button type="button" aria-label="Next page" disabled={currentPage === pages} onClick={() => goToPage(currentPage + 1)}>
                      <ChevronRight size={16} aria-hidden="true" />
                    </button>
                  </nav>
                )}
              </div>
          )}
        </section>
        )}
      </main>
    </>
  );
}

