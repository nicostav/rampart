// Toast — a square note on the surface plane: marker, message. No coloured side border.
function Toast(props) {
  const { tone = 'neutral', children } = props;
  const mark = { neutral: 'var(--text-muted)', success: 'var(--success)', warning: 'var(--warning)', error: 'var(--error)' }[tone] || 'var(--text-muted)';
  return React.createElement('div', { role: 'status', style: {
    display: 'inline-flex', alignItems: 'center', gap: 10, padding: '10px 14px', background: 'var(--surface)',
    border: '1px solid var(--border-strong)', borderRadius: 'var(--radius-none)', fontFamily: 'var(--font-sans)', fontSize: 14, color: 'var(--text)' } },
    React.createElement('span', { 'aria-hidden': true, style: { width: 8, height: 8, background: mark, flex: 'none' } }),
    children);
}
