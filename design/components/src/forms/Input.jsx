// Input — label above, 32px field on the page ground, 1px control edge, brand edge + 1px inset ring on focus.
function Input(props) {
  const { label, placeholder, mono = false, value, type = 'text', onChange, width } = props;
  const [focus, setFocus] = React.useState(false);
  return React.createElement('label', { style: { display: 'inline-flex', flexDirection: 'column', gap: 6, fontFamily: 'var(--font-sans)', width } },
    label && React.createElement('span', { style: { fontSize: 13, fontWeight: 500, color: 'var(--text-light)' } }, label),
    React.createElement('input', { type, placeholder, value, onChange, onFocus: () => setFocus(true), onBlur: () => setFocus(false), style: {
      height: 32, padding: '0 10px', boxSizing: 'border-box', width: '100%', background: 'var(--bg)', color: 'var(--text)',
      border: `1px solid ${focus ? 'var(--brand)' : 'var(--border-strong)'}`, boxShadow: focus ? 'inset 0 0 0 1px var(--brand)' : 'none',
      borderRadius: 'var(--radius-sm)', outline: 'none', fontFamily: mono ? 'var(--font-mono)' : 'var(--font-sans)', fontSize: mono ? 13 : 14 } }));
}
