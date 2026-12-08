// Select — native select styled like Input, with a drawn caret.
function Select(props) {
  const { label, options = [], value, onChange, width } = props;
  return React.createElement('label', { style: { display: 'inline-flex', flexDirection: 'column', gap: 6, fontFamily: 'var(--font-sans)', width } },
    label && React.createElement('span', { style: { fontSize: 13, fontWeight: 500, color: 'var(--text-light)' } }, label),
    React.createElement('span', { style: { position: 'relative', display: 'inline-flex' } },
      React.createElement('select', { value, onChange, style: {
        appearance: 'none', WebkitAppearance: 'none', height: 32, padding: '0 30px 0 10px', width: '100%', background: 'var(--bg)', color: 'var(--text)',
        border: '1px solid var(--border-strong)', borderRadius: 'var(--radius-sm)', fontFamily: 'var(--font-sans)', fontSize: 14, outline: 'none', cursor: 'pointer' } },
        options.map(o => React.createElement('option', { key: o, value: o }, o))),
      React.createElement('svg', { width: 10, height: 6, viewBox: '0 0 10 6', 'aria-hidden': true, style: { position: 'absolute', right: 11, top: 13, pointerEvents: 'none' } },
        React.createElement('path', { d: 'M1 1l4 4 4-4', fill: 'none', stroke: 'var(--text-light)', strokeWidth: 1.4 }))));
}
