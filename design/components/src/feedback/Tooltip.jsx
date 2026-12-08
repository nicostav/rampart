// Tooltip — inverted ink block, 2px edge, appears on hover/focus.
function Tooltip(props) {
  const { label, children } = props;
  const [show, setShow] = React.useState(false);
  return React.createElement('span', { style: { position: 'relative', display: 'inline-flex' },
    onMouseEnter: () => setShow(true), onMouseLeave: () => setShow(false), onFocus: () => setShow(true), onBlur: () => setShow(false) },
    children,
    show && React.createElement('span', { role: 'tooltip', style: {
      position: 'absolute', bottom: 'calc(100% + 6px)', left: 0, padding: '4px 8px', whiteSpace: 'nowrap',
      background: 'var(--text-strong)', color: 'var(--bg)', borderRadius: 'var(--radius-sm)', fontFamily: 'var(--font-sans)', fontSize: 12, lineHeight: '16px', zIndex: 20 } }, label));
}
