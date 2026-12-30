import { useEffect, useRef, useState } from 'react';

const EYE_TRAVEL_X = 4;
const EYE_TRAVEL_Y = 2.5;
const HEAD_TILT = 6;
const HEAD_NOD = 0.035;
const REACTIONS = ['greet', 'scan', 'curious', 'double-blink', 'wink', 'surprise',
  'happy', 'blush', 'heart', 'sleepy', 'sparkle', 'thinking', 'giggle', 'silly'];
const REACTION_DURATION = 900;
const RAPID_CLICK_INTERVAL = 750;
const ESCALATION_DURATION = 1400;
const DIZZY_DURATION = 650;
const KNOCKOUT_DURATION = 4000;
const REBOOT_DURATION = 1500;

function escalatedReaction(count) {
  if (count >= 10) return 'dizzy';
  if (count >= 8) return 'cry';
  if (count >= 6) return 'furious';
  if (count >= 4) return 'angry';
  return '';
}
const BLINK_DURATION = 240;

function nextBlinkDelay() {
  return 2800 + Math.random() * 2700;
}

export default function Robot({ booting = false, mood }) {
  const robot = useRef(null);
  const reactionIndex = useRef(0);
  const reactionTimer = useRef(0);
  const clicks = useRef({ count: 0, last: 0, recovering: false });
  const [reaction, setReaction] = useState('');
  const [blinking, setBlinking] = useState(false);

  function reactToClick() {
    const streak = clicks.current;
    if (streak.recovering) return;
    window.clearTimeout(reactionTimer.current);
    const now = performance.now();
    streak.count = now - streak.last <= RAPID_CLICK_INTERVAL ? streak.count + 1 : 1;
    streak.last = now;

    const escalation = escalatedReaction(streak.count);
    let expression = escalation;
    if (!expression) {
      expression = REACTIONS[reactionIndex.current];
      reactionIndex.current = (reactionIndex.current + 1) % REACTIONS.length;
    }
    setBlinking(false);
    setReaction(expression);
    const reset = () => {
      clicks.current = { count: 0, last: 0, recovering: false };
      setReaction('');
    };
    if (expression === 'dizzy') {
      streak.recovering = true;
      reactionTimer.current = window.setTimeout(() => {
        setReaction('knockout');
        reactionTimer.current = window.setTimeout(() => {
          setReaction('reboot');
          reactionTimer.current = window.setTimeout(reset, REBOOT_DURATION);
        }, KNOCKOUT_DURATION);
      }, DIZZY_DURATION);
      return;
    }
    reactionTimer.current = window.setTimeout(reset, escalation ? ESCALATION_DURATION : REACTION_DURATION);
  }

  useEffect(() => () => window.clearTimeout(reactionTimer.current), []);

  useEffect(() => {
    if (booting || reaction) return;
    const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    let nextTimer;
    let closeTimer;

    function clearTimers() {
      window.clearTimeout(nextTimer);
      window.clearTimeout(closeTimer);
    }

    function schedule() {
      clearTimers();
      setBlinking(false);
      if (motion.matches || document.hidden) return;
      nextTimer = window.setTimeout(() => {
        setBlinking(true);
        closeTimer = window.setTimeout(schedule, BLINK_DURATION);
      }, nextBlinkDelay());
    }

    schedule();
    motion.addEventListener('change', schedule);
    document.addEventListener('visibilitychange', schedule);
    return () => {
      clearTimers();
      motion.removeEventListener('change', schedule);
      document.removeEventListener('visibilitychange', schedule);
    };
  }, [booting, reaction]);

  useEffect(() => {
    if (booting) return;

    const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    const pointer = window.matchMedia('(any-pointer: fine)');
    const element = robot.current;
    let frame = 0;
    let position = null;

    function paint() {
      let x = 0;
      let y = 0;
      if (position) {
        const bounds = element.getBoundingClientRect();
        x = Math.tanh((position.x - bounds.left - bounds.width / 2) / 260);
        y = Math.tanh((position.y - bounds.top - bounds.height / 2) / 210);
      }

      element.style.setProperty('--look-x', `${x * EYE_TRAVEL_X}px`);
      element.style.setProperty('--look-y', `${y * EYE_TRAVEL_Y}px`);
      element.style.setProperty('--head-tilt', `${x * HEAD_TILT}deg`);
      element.style.setProperty('--head-nod', `${1 - y * HEAD_NOD}`);
      frame = 0;
    }

    function aim(event) {
      if (event.pointerType === 'touch' || !pointer.matches || motion.matches) return;
      position = { x: event.clientX, y: event.clientY };
      if (!frame) frame = requestAnimationFrame(paint);
    }

    function center() {
      position = null;
      if (!frame) frame = requestAnimationFrame(paint);
    }

    window.addEventListener('pointermove', aim, { passive: true });
    document.documentElement.addEventListener('pointerleave', center);
    window.addEventListener('blur', center);
    motion.addEventListener('change', center);
    pointer.addEventListener('change', center);
    return () => {
      window.removeEventListener('pointermove', aim);
      document.documentElement.removeEventListener('pointerleave', center);
      window.removeEventListener('blur', center);
      motion.removeEventListener('change', center);
      pointer.removeEventListener('change', center);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [booting]);

  return (
    <button type="button" className="robot-trigger" aria-label="Interact with the robot"
      onClick={reactToClick} disabled={booting}>
      <svg ref={robot} className={booting ? 'robot robot-booting' : 'robot'} viewBox="0 0 142 110"
        fill="none" aria-hidden="true" data-reaction={booting ? undefined : reaction || undefined}
        data-mood={booting ? undefined : mood}
        data-blinking={!booting && !reaction && blinking ? "true" : undefined}>
        <defs>
          <linearGradient id="robot-metal" gradientUnits="userSpaceOnUse" x1="20" y1="8" x2="105" y2="100">
            <stop offset="0" stopColor="#e0e5e9" />
            <stop offset=".36" stopColor="#88949e" />
            <stop offset=".58" stopColor="#d2dbe1" />
            <stop offset="1" stopColor="#929da6" />
          </linearGradient>
          <linearGradient id="robot-eye-metal" gradientUnits="userSpaceOnUse" x1="0" y1="37" x2="0" y2="43">
            <stop offset="0" stopColor="#d8e0e6" />
            <stop offset=".45" stopColor="#f0f3f5" />
            <stop offset="1" stopColor="#a1adb7" />
          </linearGradient>
        </defs>
        <g className="robot-body" stroke="currentColor" strokeWidth="1.55" strokeLinecap="round" strokeLinejoin="round">
          <path d="M66 65v15m17-18v15c0 3-4 5-9 5-4 0-8-1-8-2" />
          <path d="M39 101c5-14 16-21 27-22m17-2c17 3 28 11 31 24M79 101c4-8 9-13 18-17M21 101h111" />
        </g>
        <g className="robot-head">
          <g className="robot-expression">
            <path className="robot-shell" d="M20 46c1-13 18-26 39-33 12-4 24-6 34-6 20 0 32 10 34 27 3 17-11 27-38 30l-40 1c-17 0-29-7-29-19Z"
              stroke="currentColor" strokeWidth="1.6" />
            <path d="M21 41c3-10 23-19 41-23 13-3 28-4 35 1 12 8 10 25 6 33-4 8-11 11-23 12m21-44c8-5 16-5 21-4"
              stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" />
            <path className="robot-shell" d="M127 28c6-1 10 3 9 10l-1 6c-1 6-7 9-12 6l2-19c0-2 1-3 2-3Z"
              stroke="currentColor" strokeWidth="1.5" />
            <path d="M128 32c3 0 5 2 4 6l-1 6c-1 3-3 4-5 4" stroke="currentColor" strokeWidth="1.05" />
            <g className="robot-eyelids">
              <path className="robot-eye" d="M39 40h13m19 0h13" stroke="currentColor" strokeWidth="5.6" strokeLinecap="round" />
              <path className="robot-blink-eye robot-face" d="M40 40q5.5 3 11 0m21 0q5.5 3 11 0" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
              <path className="robot-smile robot-face" d="M39 42q6.5-9 13 0m19 0q6.5-9 13 0" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" />
              <path className="robot-face robot-wink" d="M39 41q6.5-7 13 0m19-1h13" stroke="currentColor" strokeWidth="3.7" strokeLinecap="round" />
              <path className="robot-face robot-surprise" d="M45.5 35v10m32-10v10" stroke="currentColor" strokeWidth="5.6" strokeLinecap="round" />
              <path className="robot-face robot-angry" d="M39 36l13 6m19 0 13-6" stroke="currentColor" strokeWidth="4.3" strokeLinecap="round" />
              <path className="robot-face robot-furious" d="M38 34l14 10m19 0 14-10M38 45l10-1m27 0 10 1" stroke="currentColor" strokeWidth="3.4" strokeLinecap="round" strokeLinejoin="round" />
              <path className="robot-face robot-cry" d="M39 38q6.5 8 13 0m19 0q6.5 8 13 0" stroke="currentColor" strokeWidth="3.7" strokeLinecap="round" />
              <path className="robot-face robot-knockout" d="M40 34l11 12m0-12-11 12m32-12 11 12m0-12-11 12" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" />
              <path className="robot-face robot-happy" d="M39 43q6.5-11 13 0m19 0q6.5-11 13 0" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" />
              <path className="robot-face robot-blush" d="M40 39q5.5 6 11 0m21 0q5.5 6 11 0" stroke="currentColor" strokeWidth="3.2" strokeLinecap="round" />
              <path className="robot-face robot-heart" d="M45.5 45 39 38c-3-4 3-8 6.5-3 4-5 10-1 6.5 3Zm32 0L71 38c-3-4 3-8 6.5-3 4-5 10-1 6.5 3Z" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" fill="currentColor" />
              <path className="robot-face robot-sleepy" d="M39 41q6.5 3 13 0m19 0q6.5 3 13 0" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" />
              <path className="robot-face robot-sparkle" d="M45.5 32l2.2 5.8L54 40l-6.3 2.2-2.2 5.8-2.2-5.8L37 40l6.3-2.2Zm32 0 2.2 5.8L86 40l-6.3 2.2-2.2 5.8-2.2-5.8L69 40l6.3-2.2Z" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" fill="currentColor" />
              <path className="robot-face robot-thinking" d="M39 37h13m19 4h13" stroke="currentColor" strokeWidth="4.4" strokeLinecap="round" />
              <path className="robot-face robot-giggle" d="M39 37l12 5-12 5m45-10-12 5 12 5" stroke="currentColor" strokeWidth="2.8" strokeLinecap="round" strokeLinejoin="round" />
              <path className="robot-face robot-silly" d="M39 42q6.5-8 13 0m19-2a6.5 6.5 0 1 0 13 0 6.5 6.5 0 1 0-13 0" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" />
              <path className="robot-face robot-dizzy" d="M46 40c4-5-7-9-9-1-2 9 14 11 16 0m25 1c4-5-7-9-9-1-2 9 14 11 16 0" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
              <path className="robot-face robot-reboot-eyes" d="M39 40h13m19 0h13" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
              <g className="robot-tears" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round">
                <path d="M43 46v5m4-2v5m28-8v5m4-2v5" />
              </g>
            </g>
            <g className="robot-mouth robot-concern" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round"><path d="M56 53q5-3 10 0" /></g>
            <g className="robot-mouth robot-cheeks" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round"><path d="M35 48l-2 3m6-2-2 3m47-4-2 3m6-2-2 3" /></g>
            <g className="robot-mouth robot-happy-mouth" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round"><path d="M56 51q5 5 10 0" /></g>
            <g className="robot-mouth robot-yawn" stroke="currentColor" strokeWidth="1.7"><ellipse cx="61" cy="53" rx="3.5" ry="3" /></g>
            <g className="robot-mouth robot-tongue" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M53 53q8 3 16 0" />
              <path className="robot-tongue-fill" d="M58 55v5q0 4 4 4t4-4v-5Z" />
              <path d="M62 56v4" />
            </g>
            <g className="robot-reboot" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
              <path d="M44 51h34" opacity=".25" />
              <path className="robot-reboot-progress" d="M44 51h34" pathLength="1" />
              <path className="robot-reboot-scan" d="M34 29h55" opacity=".55" />
            </g>
          </g>
        </g>
      </svg>
    </button>
  );
}

