import React from 'react';
export function Tooltip(props) {
  const { label, children } = props;
  const [show, setShow] = React.useState(false);
  return React.createElement('span', { style: { position: 'relative', display: 'inline-flex' }, onMouseEnter: () => setShow(true), onMouseLeave: () => setShow(false) },
    children,
    show && React.createElement('span', { style: {
      position: 'absolute', bottom: '125%', left: '50%', transform: 'translateX(-50%)', background: 'var(--bg-elev-4)',
      border: '1px solid var(--border-strong)', color: 'var(--text)', fontSize: 12, fontFamily: 'var(--font-mono)',
      padding: '5px 9px', borderRadius: 'var(--radius-sm)', whiteSpace: 'nowrap', zIndex: 10,
    } }, label)
  );
}
