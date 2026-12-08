// Badge — a square marker plus an uppercase mono word. No pill, no outline.
function Badge(props) {
  const { tone = 'neutral', children } = props;
  const map = {
    neutral: { mark: 'var(--text-muted)', color: 'var(--text-light)' },
    brand: { mark: 'var(--brand)', color: 'var(--brand-ink)' },
    success: { mark: 'var(--success)', color: 'var(--success)' },
    warning: { mark: 'var(--warning)', color: 'var(--warning)' },
    error: { mark: 'var(--error)', color: 'var(--error)' },
  };
  const t = map[tone] || map.neutral;
  return React.createElement('span', { style: {
    display: 'inline-flex', alignItems: 'center', gap: 6, color: t.color, whiteSpace: 'nowrap',
    fontFamily: 'var(--font-mono)', fontSize: 11, fontWeight: 500, lineHeight: '16px',
    letterSpacing: 'var(--letter-mono)', textTransform: 'uppercase',
  } },
    React.createElement('span', { 'aria-hidden': true, style: { width: 7, height: 7, background: t.mark, flex: 'none' } }),
    children);
}
