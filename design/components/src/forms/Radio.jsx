import React from 'react';
export function Radio(props) {
  const { label, checked, onChange } = props;
  return React.createElement('label', { style: { display: 'inline-flex', alignItems: 'center', gap: 8, fontFamily: 'var(--font-display)', fontSize: 14, color: 'var(--text)', cursor: 'pointer' } },
    React.createElement('span', {
      onClick: () => onChange && onChange(),
      style: {
        width: 18, height: 18, borderRadius: '50%', border: `1px solid ${checked ? 'var(--brand)' : 'var(--border-strong)'}`,
        display: 'flex', alignItems: 'center', justifyContent: 'center',
      }
    }, checked && React.createElement('span', { style: { width: 8, height: 8, borderRadius: '50%', background: 'var(--brand)' } })),
    label
  );
}
