// Radio — the one circle in the system (convention wins); checked shows a brand dot.
function Radio(props) {
  const { label, checked = false, onChange, name } = props;
  return React.createElement('label', { style: { display: 'inline-flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontFamily: 'var(--font-sans)', fontSize: 14, color: 'var(--text)' } },
    React.createElement('input', { type: 'radio', name, checked, onChange: () => onChange && onChange(), style: { position: 'absolute', opacity: 0, width: 1, height: 1 } }),
    React.createElement('span', { 'aria-hidden': true, style: { width: 14, height: 14, flex: 'none', borderRadius: '50%', boxSizing: 'border-box',
      border: `1px solid ${checked ? 'var(--brand)' : 'var(--border-strong)'}`, display: 'inline-flex', alignItems: 'center', justifyContent: 'center' } },
      checked && React.createElement('span', { style: { width: 6, height: 6, borderRadius: '50%', background: 'var(--brand)' } })),
    label);
}
