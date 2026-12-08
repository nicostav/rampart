// Button — square-edged (2px). Primary is a solid chartreuse block; secondary is an outline; ghost is text.
function Button(props) {
  const { variant = 'primary', size = 'md', disabled = false, children, onClick, icon = null, type = 'button' } = props;
  const [hover, setHover] = React.useState(false);
  const dims = size === 'sm' ? { h: 28, px: 10, fs: 13 } : size === 'lg' ? { h: 40, px: 18, fs: 15 } : { h: 32, px: 14, fs: 14 };
  const v = {
    primary: { bg: 'var(--brand)', bgH: 'var(--brand-ink-hover)', color: 'var(--text-on-brand)', border: 'var(--brand)' },
    secondary: { bg: 'transparent', bgH: 'var(--surface-hover)', color: 'var(--text)', border: 'var(--border-strong)' },
    ghost: { bg: 'transparent', bgH: 'var(--surface-hover)', color: 'var(--text-light)', border: 'transparent' },
  }[variant] || {};
  const isPrimaryHover = variant === 'primary' && hover && !disabled;
  return React.createElement('button', {
    type, disabled, onClick,
    onMouseEnter: () => setHover(true), onMouseLeave: () => setHover(false),
    style: {
      display: 'inline-flex', alignItems: 'center', justifyContent: 'center', gap: 6,
      height: dims.h, padding: `0 ${dims.px}px`, fontFamily: 'var(--font-sans)', fontSize: dims.fs, fontWeight: 500,
      borderRadius: 'var(--radius-sm)', border: `1px solid ${v.border}`,
      background: hover && !disabled ? (variant === 'primary' ? 'var(--brand)' : v.bgH) : v.bg,
      filter: isPrimaryHover ? 'brightness(1.08)' : 'none',
      color: v.color, cursor: disabled ? 'not-allowed' : 'pointer', opacity: disabled ? 0.45 : 1,
      transition: 'background 120ms ease-out, filter 120ms ease-out', whiteSpace: 'nowrap',
    },
  }, icon, children);
}
