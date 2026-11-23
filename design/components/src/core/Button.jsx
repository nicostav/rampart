import React from 'react';
export function Button(props) {
  const { variant = 'primary', size = 'md', disabled = false, children, onClick, icon = null } = props;
  const isPrimary = variant === 'primary';
  const isGhost = variant === 'ghost';
  const pad = size === 'sm' ? '6px 16px' : size === 'lg' ? '12px 28px' : '9px 22px';
  const font = size === 'sm' ? 13 : size === 'lg' ? 16 : 14;
  const style = {
    display: 'inline-flex', alignItems: 'center', gap: 8, justifyContent: 'center',
    fontFamily: 'var(--font-display)', fontWeight: 600, fontSize: font,
    padding: pad, borderRadius: 'var(--radius-pill)', cursor: disabled ? 'not-allowed' : 'pointer',
    border: isPrimary ? '1px solid var(--brand-glow)' : isGhost ? '1px solid transparent' : '1px solid var(--border-strong)',
    background: isPrimary ? 'var(--brand)' : isGhost ? 'transparent' : 'var(--bg-elev-2)',
    color: isPrimary ? 'var(--text-on-brand)' : 'var(--text)',
    opacity: disabled ? 0.45 : 1, transition: 'filter 150ms ease-out',
  };
  return React.createElement('button', { style, disabled, onClick,
    onMouseEnter: e => { if (!disabled) e.currentTarget.style.filter = 'brightness(1.12)'; },
    onMouseLeave: e => { e.currentTarget.style.filter = 'none'; },
  }, icon, children);
}
