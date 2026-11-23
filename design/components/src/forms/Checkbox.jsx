import React from 'react';
export function Checkbox(props) {
  const { label, checked, onChange } = props;
  return React.createElement('label', { style: { display: 'inline-flex', alignItems: 'center', gap: 8, fontFamily: 'var(--font-display)', fontSize: 14, color: 'var(--text)', cursor: 'pointer' } },
    React.createElement('span', {
      onClick: () => onChange && onChange(!checked),
      style: {
        width: 18, height: 18, borderRadius: 'var(--radius-sm)', border: `1px solid ${checked ? 'var(--brand)' : 'var(--border-strong)'}`,
        background: checked ? 'var(--brand)' : 'transparent', display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-on-brand)', fontSize: 12,
      }
    }, checked ? '✓' : ''),
    label
  );
}
