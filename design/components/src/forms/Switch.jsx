import React from 'react';
export function Switch(props) {
  const { checked, onChange } = props;
  return React.createElement('span', {
    onClick: () => onChange && onChange(!checked),
    style: {
      width: 36, height: 20, borderRadius: 'var(--radius-pill)', background: checked ? 'var(--brand)' : 'var(--bg-elev-3)',
      border: `1px solid ${checked ? 'var(--brand)' : 'var(--border-strong)'}`, position: 'relative', cursor: 'pointer', display: 'inline-block', transition: 'background 150ms ease-out',
    }
  }, React.createElement('span', {
    style: { position: 'absolute', top: 1, left: checked ? 17 : 1, width: 16, height: 16, borderRadius: '50%', background: checked ? 'var(--text-on-brand)' : 'var(--text-muted)', transition: 'left 150ms ease-out' }
  }));
}
