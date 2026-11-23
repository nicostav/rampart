import React from 'react';
export function Toast(props) {
  const { tone = 'neutral', children } = props;
  const color = tone === 'success' ? 'var(--success)' : tone === 'error' ? 'var(--error)' : tone === 'warning' ? 'var(--warning)' : 'var(--text)';
  return React.createElement('div', { style: {
    display: 'flex', alignItems: 'center', gap: 10, background: 'var(--bg-elev-3)', border: '1px solid var(--border-strong)',
    borderLeft: `3px solid ${color}`, borderRadius: 'var(--radius-sm)', padding: '10px 14px', color: 'var(--text)',
    fontFamily: 'var(--font-display)', fontSize: 14, boxShadow: 'none',
  } }, children);
}
