import React from 'react';
export function Dialog(props) {
  const { open, title, children, onClose } = props;
  if (!open) return null;
  return React.createElement('div', { style: {
    position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 100,
  }, onClick: onClose },
    React.createElement('div', { style: {
      background: 'var(--bg-elev-2)', border: '1px solid var(--border)', borderRadius: 'var(--radius-lg)', padding: 24, width: 360,
      fontFamily: 'var(--font-display)',
    }, onClick: e => e.stopPropagation() },
      title && React.createElement('h3', { style: { margin: '0 0 12px', color: 'var(--text-strong)', fontSize: 18, fontWeight: 600 } }, title),
      children
    )
  );
}
