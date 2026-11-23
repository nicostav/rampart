import React from 'react';
export function Select(props) {
  const { label, options = [], value, onChange } = props;
  return React.createElement('label', { style: { display: 'flex', flexDirection: 'column', gap: 6, fontFamily: 'var(--font-display)' } },
    label && React.createElement('span', { style: { fontSize: 12, letterSpacing: 'var(--letter-mono)', textTransform: 'uppercase', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' } }, label),
    React.createElement('select', {
      value, onChange,
      style: { background: 'var(--bg-elev-2)', border: '1px solid var(--border-strong)', borderRadius: 'var(--radius-sm)', padding: '9px 12px', color: 'var(--text)', fontSize: 14, outline: 'none' }
    }, options.map(o => React.createElement('option', { key: o, value: o }, o)))
  );
}
