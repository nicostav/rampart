// Switch — rectangular track, square knob. Checked fills brand.
function Switch(props) {
  const { checked = false, onChange, label } = props;
  return React.createElement('label', { style: { display: 'inline-flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontFamily: 'var(--font-sans)', fontSize: 14, color: 'var(--text)' } },
    React.createElement('button', { type: 'button', role: 'switch', 'aria-checked': checked, onClick: () => onChange && onChange(!checked), style: {
      width: 30, height: 16, padding: 0, position: 'relative', cursor: 'pointer', borderRadius: 'var(--radius-sm)',
      border: `1px solid ${checked ? 'var(--brand)' : 'var(--border-strong)'}`, background: checked ? 'var(--brand)' : 'transparent', transition: 'background 120ms ease-out' } },
      React.createElement('span', { style: { position: 'absolute', top: 2, left: checked ? 16 : 2, width: 10, height: 10,
        background: checked ? 'var(--text-on-brand)' : 'var(--text-light)', transition: 'left 120ms ease-out' } })),
    label);
}
