import React from 'react';
export function Tag(props) {
  const { children, onRemove } = props;
  return React.createElement('span', { style: {
    display: 'inline-flex', alignItems: 'center', gap: 6, padding: '4px 10px', borderRadius: 'var(--radius-sm)',
    background: 'var(--bg-elev-2)', border: '1px solid var(--border)', color: 'var(--text-light)',
    fontFamily: 'var(--font-display)', fontSize: 13,
  } }, children, onRemove && React.createElement('button', {
    onClick: onRemove, style: { background: 'none', border: 'none', color: 'var(--text-muted)', cursor: 'pointer', fontSize: 14, padding: 0, lineHeight: 1 }
  }, '×'));
}
