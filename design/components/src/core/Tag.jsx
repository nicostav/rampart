// Tag — a config object in a cell: mono name, optional muted kind suffix, 2px edge.
function Tag(props) {
  const { children, kind, onRemove } = props;
  return React.createElement('span', { style: {
    display: 'inline-flex', alignItems: 'baseline', gap: 6, padding: '1px 6px', border: '1px solid var(--border)',
    borderRadius: 'var(--radius-sm)', fontFamily: 'var(--font-mono)', fontSize: 12, lineHeight: '18px', color: 'var(--text)', whiteSpace: 'nowrap',
  } },
    children,
    kind && React.createElement('span', { style: { fontSize: 10, letterSpacing: 'var(--letter-mono)', textTransform: 'uppercase', color: 'var(--text-muted)' } }, kind),
    onRemove && React.createElement('button', { type: 'button', onClick: onRemove, 'aria-label': 'Remove',
      style: { border: 0, background: 'none', color: 'var(--text-muted)', cursor: 'pointer', padding: 0, font: 'inherit', fontSize: 14, lineHeight: 1 } }, '×'));
}
