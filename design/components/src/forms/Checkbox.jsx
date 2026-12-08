// Checkbox — 14px square, 2px edge; checked fills brand with a dark tick.
function Checkbox(props) {
  const { label, checked = false, onChange } = props;
  return React.createElement('label', { style: { display: 'inline-flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontFamily: 'var(--font-sans)', fontSize: 14, color: 'var(--text)' } },
    React.createElement('input', { type: 'checkbox', checked, onChange: e => onChange && onChange(e.target.checked), style: { position: 'absolute', opacity: 0, width: 1, height: 1 } }),
    React.createElement('span', { 'aria-hidden': true, style: { width: 14, height: 14, flex: 'none', borderRadius: 'var(--radius-sm)', display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
      border: `1px solid ${checked ? 'var(--brand)' : 'var(--border-strong)'}`, background: checked ? 'var(--brand)' : 'transparent' } },
      checked && React.createElement('svg', { width: 10, height: 10, viewBox: '0 0 10 10' }, React.createElement('path', { d: 'M1.5 5.2 4 7.5 8.5 2.5', fill: 'none', stroke: 'var(--text-on-brand)', strokeWidth: 1.6 }))),
    label);
}
