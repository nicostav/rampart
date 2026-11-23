import React from 'react';
export function Badge(props) {
  const { tone = 'neutral', children } = props;
  const map = {
    neutral: { bg: 'var(--bg-elev-3)', color: 'var(--text-light)', border: 'var(--border-strong)' },
    brand: { bg: 'var(--brand-subtle)', color: 'var(--brand)', border: 'var(--brand-glow)' },
    success: { bg: 'transparent', color: 'var(--success)', border: 'var(--success)' },
    warning: { bg: 'transparent', color: 'var(--warning)', border: 'var(--warning)' },
    error: { bg: 'transparent', color: 'var(--error)', border: 'var(--error)' },
  };
  const t = map[tone] || map.neutral;
  return React.createElement('span', { style: {
    display: 'inline-flex', alignItems: 'center', padding: '3px 10px', borderRadius: 'var(--radius-pill)',
    background: t.bg, color: t.color, border: `1px solid ${t.border}`,
    fontFamily: 'var(--font-mono)', fontSize: 11, letterSpacing: 'var(--letter-mono)', textTransform: 'uppercase',
  } }, children);
}
