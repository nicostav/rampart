import React from 'react';
export function Card(props) {
  const { title, subtitle, children, interactive = false } = props;
  const [hover, setHover] = React.useState(false);
  return React.createElement('div', {
    onMouseEnter: () => interactive && setHover(true),
    onMouseLeave: () => interactive && setHover(false),
    style: {
      background: hover ? 'var(--bg-elev-3)' : 'var(--bg-elev-2)', border: '1px solid var(--border)',
      borderRadius: 'var(--radius-lg)', padding: 20, transition: 'background 150ms ease-out',
      cursor: interactive ? 'pointer' : 'default', fontFamily: 'var(--font-display)',
    }
  },
    title && React.createElement('h4', { style: { margin: '0 0 4px', color: 'var(--text-strong)', fontSize: 16, fontWeight: 600 } }, title),
    subtitle && React.createElement('p', { style: { margin: '0 0 12px', color: 'var(--text-muted)', fontSize: 13, fontFamily: 'var(--font-mono)' } }, subtitle),
    children
  );
}
