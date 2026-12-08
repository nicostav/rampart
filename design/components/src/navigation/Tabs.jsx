// Tabs — text on a hairline; the active tab gets a 2px brand underline.
function Tabs(props) {
  const { items = [], active, onChange } = props;
  return React.createElement('div', { role: 'tablist', style: { display: 'flex', gap: 4, borderBottom: '1px solid var(--border)', fontFamily: 'var(--font-sans)' } },
    items.map(it => {
      const on = it === active;
      return React.createElement('button', { key: it, role: 'tab', 'aria-selected': on, type: 'button', onClick: () => onChange && onChange(it), style: {
        border: 0, background: 'transparent', padding: '8px 10px', marginBottom: -1, cursor: 'pointer', fontSize: 14, fontWeight: 500,
        color: on ? 'var(--text-strong)' : 'var(--text-light)', borderBottom: `2px solid ${on ? 'var(--brand)' : 'transparent'}` } }, it);
    }));
}
