// Dialog — square panel on the surface plane, 1px control edge, scrim behind. No radius, no shadow.
function Dialog(props) {
  const { open, title, children, actions = null, onClose } = props;
  if (!open) return null;
  return React.createElement('div', { onClick: onClose, style: { position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.55)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 50 } },
    React.createElement('div', { role: 'dialog', 'aria-modal': true, onClick: e => e.stopPropagation(), style: {
      width: 440, maxWidth: 'calc(100vw - 32px)', background: 'var(--surface)', border: '1px solid var(--border-strong)',
      borderRadius: 'var(--radius-none)', fontFamily: 'var(--font-sans)', color: 'var(--text)', fontSize: 14, lineHeight: '20px' } },
      title && React.createElement('h3', { style: { margin: 0, padding: '18px 24px 14px', fontFamily: 'var(--font-serif)', fontSize: 20, fontWeight: 500, color: 'var(--text-strong)', borderBottom: '1px solid var(--border)' } }, title),
      React.createElement('div', { style: { padding: '16px 24px' } }, children),
      actions && React.createElement('div', { style: { display: 'flex', justifyContent: 'flex-end', gap: 8, padding: '12px 24px 18px' } }, actions)));
}
