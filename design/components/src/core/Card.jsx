// Card — kept for API compatibility, but it is a ruled SECTION, not a box: a serif heading on a hairline,
// optional meta on the right, content below on the page ground. No fill, no radius, no frame.
function Card(props) {
  const { title, subtitle, actions = null, interactive = false, children } = props;
  const [hover, setHover] = React.useState(false);
  return React.createElement('section', {
    onMouseEnter: () => interactive && setHover(true), onMouseLeave: () => interactive && setHover(false),
    style: { borderTop: '1px solid var(--border)', paddingTop: 12, cursor: interactive ? 'pointer' : 'default', fontFamily: 'var(--font-sans)', color: 'var(--text)' },
  },
    (title || subtitle || actions) && React.createElement('header', { style: { display: 'flex', alignItems: 'baseline', gap: 16, marginBottom: 16 } },
      title && React.createElement('h3', { style: { margin: 0, fontFamily: 'var(--font-serif)', fontSize: 20, lineHeight: '26px', fontWeight: 500,
        color: 'var(--text-strong)', textDecoration: hover ? 'underline' : 'none', textUnderlineOffset: 4, textDecorationThickness: 1 } }, title),
      subtitle && React.createElement('span', { style: { fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-muted)' } }, subtitle),
      actions && React.createElement('div', { style: { marginLeft: 'auto', display: 'flex', gap: 8 } }, actions)),
    children);
}
