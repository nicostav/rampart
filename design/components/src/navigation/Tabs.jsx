import React from 'react';
export function Tabs(props) {
  const { items = [], active, onChange } = props;
  return React.createElement('div', { style: { display: 'flex', gap: 4, borderBottom: '1px solid var(--border)' } },
    items.map(it => React.createElement('button', {
      key: it, onClick: () => onChange && onChange(it),
      style: {
        background: 'none', border: 'none', borderBottom: `2px solid ${it === active ? 'var(--brand)' : 'transparent'}`,
        color: it === active ? 'var(--text-strong)' : 'var(--text-muted)', padding: '10px 14px', fontFamily: 'var(--font-display)',
        fontSize: 14, cursor: 'pointer', fontWeight: it === active ? 600 : 400,
      }
    }, it))
  );
}
