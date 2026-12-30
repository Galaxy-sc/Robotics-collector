import { useEffect, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';

export default function CopyCve({ value }) {
  const [status, setStatus] = useState('');
  const timer = useRef();
  useEffect(() => () => window.clearTimeout(timer.current), []);
  if (!/^CVE-\d{4}-\d+$/i.test(value || '')) return null;
  async function copy() {
    window.clearTimeout(timer.current);
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(value.toUpperCase());
      setStatus('Copied');
    } catch { setStatus('Copy failed'); }
    timer.current = window.setTimeout(() => setStatus(''), 1800);
  }
  return <button className="copy-cve" type="button" aria-label={`Copy ${value.toUpperCase()}`} title={status || 'Copy CVE'} onClick={copy}>
    {status === 'Copied' ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
    <span className="sr-only" role="status">{status}</span>
  </button>;
}
