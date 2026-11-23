import React from 'react';
export function Input(props) {
  const { label, placeholder, mono = false, value, onChange, type = 'text' } = props;
  return React.createElement('label', { style: { display: 'flex', flexDirection: 'column', gap: 6, fontFamily: 'var(--font-display)' } },
    label && React.createElement('span', { style: { fontSize: 12, letterSpacing: 'var(--letter-mono)', textTransform: 'uppercase', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' } }, label),
    React.createElement('input', {
      type, placeholder, value, onChange,
      style: {
        background: 'var(--bg-elev-2)', border: '1px solid var(--border-strong)', borderRadius: 'var(--radius-sm)',
        padding: '9px 12px', color: 'var(--text)', fontSize: 14, outline: 'none',
        fontFamily: mono ? 'var(--font-mono)' : 'var(--font-display)',
      },
      onFocus: e => { e.target.style.borderColor = 'var(--brand)'; e.target.style.boxShadow = '0 0 0 3px var(--brand-glow)'; },
      onBlur: e => { e.target.style.borderColor = 'var(--border-strong)'; e.target.style.boxShadow = 'none'; },
    })
  );
}
