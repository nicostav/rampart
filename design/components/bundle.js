/* @ds-bundle: {"format":4,"namespace":"NorthgridDesignSystem_b9d65c","components":[{"name":"Badge","sourcePath":"components/core/Badge.jsx"},{"name":"Button","sourcePath":"components/core/Button.jsx"},{"name":"Card","sourcePath":"components/core/Card.jsx"},{"name":"Tag","sourcePath":"components/core/Tag.jsx"},{"name":"Dialog","sourcePath":"components/feedback/Dialog.jsx"},{"name":"Toast","sourcePath":"components/feedback/Toast.jsx"},{"name":"Tooltip","sourcePath":"components/feedback/Tooltip.jsx"},{"name":"Checkbox","sourcePath":"components/forms/Checkbox.jsx"},{"name":"Input","sourcePath":"components/forms/Input.jsx"},{"name":"Radio","sourcePath":"components/forms/Radio.jsx"},{"name":"Select","sourcePath":"components/forms/Select.jsx"},{"name":"Switch","sourcePath":"components/forms/Switch.jsx"},{"name":"Tabs","sourcePath":"components/navigation/Tabs.jsx"},{"name":"Table","sourcePath":"components/data/Table.jsx"}],"sourceHashes":{"components/core/Badge.jsx":"2c8227907962","components/core/Button.jsx":"85caa44befd6","components/core/Card.jsx":"6a0622b349b1","components/core/Tag.jsx":"eda72e5276be","components/feedback/Dialog.jsx":"7a250551c2fc","components/feedback/Toast.jsx":"8606b4c2fc74","components/feedback/Tooltip.jsx":"b4d6e5ce3548","components/forms/Checkbox.jsx":"2a7bac6bc9ce","components/forms/Input.jsx":"8b28b2269d39","components/forms/Radio.jsx":"bc41509db6bc","components/forms/Select.jsx":"35f3503fca9d","components/forms/Switch.jsx":"14bec36fd0d9","components/navigation/Tabs.jsx":"0d9a21a66ca7","components/data/Table.jsx":"c6e8a905e32e"},"inlinedExternals":[],"unexposedExports":[]} */

(() => {

const __ds_ns = (window.NorthgridDesignSystem_b9d65c = window.NorthgridDesignSystem_b9d65c || {});

const __ds_scope = {};

(__ds_ns.__errors = __ds_ns.__errors || []);

// components/core/Badge.jsx
try { (() => {
// Badge — a square marker plus an uppercase mono word. No pill, no outline.
function Badge(props) {
  const { tone = 'neutral', children } = props;
  const map = {
    neutral: { mark: 'var(--text-muted)', color: 'var(--text-light)' },
    brand: { mark: 'var(--brand)', color: 'var(--brand-ink)' },
    success: { mark: 'var(--success)', color: 'var(--success)' },
    warning: { mark: 'var(--warning)', color: 'var(--warning)' },
    error: { mark: 'var(--error)', color: 'var(--error)' },
  };
  const t = map[tone] || map.neutral;
  return React.createElement('span', { style: {
    display: 'inline-flex', alignItems: 'center', gap: 6, color: t.color, whiteSpace: 'nowrap',
    fontFamily: 'var(--font-mono)', fontSize: 11, fontWeight: 500, lineHeight: '16px',
    letterSpacing: 'var(--letter-mono)', textTransform: 'uppercase',
  } },
    React.createElement('span', { 'aria-hidden': true, style: { width: 7, height: 7, background: t.mark, flex: 'none' } }),
    children);
}

Object.assign(__ds_scope, { Badge });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Badge.jsx", error: String((e && e.message) || e) }); }

// components/core/Button.jsx
try { (() => {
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

Object.assign(__ds_scope, { Button });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Button.jsx", error: String((e && e.message) || e) }); }

// components/core/Card.jsx
try { (() => {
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

Object.assign(__ds_scope, { Card });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Card.jsx", error: String((e && e.message) || e) }); }

// components/core/Tag.jsx
try { (() => {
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

Object.assign(__ds_scope, { Tag });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Tag.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Dialog.jsx
try { (() => {
// Dialog — square panel on the surface plane, 1px control edge, scrim behind. No radius, no shadow.
function Dialog(props) {
  const { open, title, children, actions = null, onClose } = props;
  if (!open) return null;
  return React.createElement('div', { onClick: onClose, style: { position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.55)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 50 } },
    React.createElement('div', { role: 'dialog', 'aria-modal': true, onClick: e => e.stopPropagation(), style: {
      width: 440, maxWidth: 'calc(100vw - 32px)', background: 'var(--surface)', border: '1px solid var(--border-strong)',
      borderRadius: 'var(--radius-none)', fontFamily: 'var(--font-sans)', color: 'var(--text)', fontSize: 14, lineHeight: '20px' } },
      title && React.createElement('h3', { style: { margin: 0, padding: '18px 24px 14px', fontFamily: 'var(--font-serif)', fontSize: 20, fontWeight: 500, color: 'var(--text-strong)', borderBottom: '1px solid var(--border)' } }, title),
      React.createElement('div', { style: { padding: '16px 24px' } }, children),
      actions && React.createElement('div', { style: { display: 'flex', justifyContent: 'flex-end', gap: 8, padding: '12px 24px 18px' } }, actions)));
}

Object.assign(__ds_scope, { Dialog });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Dialog.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Toast.jsx
try { (() => {
// Toast — a square note on the surface plane: marker, message. No coloured side border.
function Toast(props) {
  const { tone = 'neutral', children } = props;
  const mark = { neutral: 'var(--text-muted)', success: 'var(--success)', warning: 'var(--warning)', error: 'var(--error)' }[tone] || 'var(--text-muted)';
  return React.createElement('div', { role: 'status', style: {
    display: 'inline-flex', alignItems: 'center', gap: 10, padding: '10px 14px', background: 'var(--surface)',
    border: '1px solid var(--border-strong)', borderRadius: 'var(--radius-none)', fontFamily: 'var(--font-sans)', fontSize: 14, color: 'var(--text)' } },
    React.createElement('span', { 'aria-hidden': true, style: { width: 8, height: 8, background: mark, flex: 'none' } }),
    children);
}

Object.assign(__ds_scope, { Toast });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Toast.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Tooltip.jsx
try { (() => {
// Tooltip — inverted ink block, 2px edge, appears on hover/focus.
function Tooltip(props) {
  const { label, children } = props;
  const [show, setShow] = React.useState(false);
  return React.createElement('span', { style: { position: 'relative', display: 'inline-flex' },
    onMouseEnter: () => setShow(true), onMouseLeave: () => setShow(false), onFocus: () => setShow(true), onBlur: () => setShow(false) },
    children,
    show && React.createElement('span', { role: 'tooltip', style: {
      position: 'absolute', bottom: 'calc(100% + 6px)', left: 0, padding: '4px 8px', whiteSpace: 'nowrap',
      background: 'var(--text-strong)', color: 'var(--bg)', borderRadius: 'var(--radius-sm)', fontFamily: 'var(--font-sans)', fontSize: 12, lineHeight: '16px', zIndex: 20 } }, label));
}

Object.assign(__ds_scope, { Tooltip });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Tooltip.jsx", error: String((e && e.message) || e) }); }

// components/forms/Checkbox.jsx
try { (() => {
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

Object.assign(__ds_scope, { Checkbox });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Checkbox.jsx", error: String((e && e.message) || e) }); }

// components/forms/Input.jsx
try { (() => {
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

Object.assign(__ds_scope, { Input });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Input.jsx", error: String((e && e.message) || e) }); }

// components/forms/Radio.jsx
try { (() => {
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

Object.assign(__ds_scope, { Radio });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Radio.jsx", error: String((e && e.message) || e) }); }

// components/forms/Select.jsx
try { (() => {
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

Object.assign(__ds_scope, { Select });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Select.jsx", error: String((e && e.message) || e) }); }

// components/forms/Switch.jsx
try { (() => {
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

Object.assign(__ds_scope, { Switch });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Switch.jsx", error: String((e && e.message) || e) }); }

// components/navigation/Tabs.jsx
try { (() => {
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

Object.assign(__ds_scope, { Tabs });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/navigation/Tabs.jsx", error: String((e && e.message) || e) }); }

// components/data/Table.jsx
try { (() => {
// Table — the main surface of the product. Sits on the page ground with hairline rows, a surface-plane header,
// tabular figures, optional mono columns. No outer frame, no radius.
function Table(props) {
  const { columns = [], rows = [], dense = false, onRowClick, rowKey } = props;
  const [hover, setHover] = React.useState(-1);
  const pad = dense ? '6px 12px' : '9px 12px';
  return React.createElement('table', { style: { width: '100%', borderCollapse: 'collapse', fontFamily: 'var(--font-sans)', fontSize: 14, lineHeight: '20px', color: 'var(--text)', fontVariantNumeric: 'tabular-nums' } },
    React.createElement('thead', null, React.createElement('tr', null, columns.map(c => React.createElement('th', { key: c.key, style: {
      textAlign: c.align || 'left', padding: pad, fontSize: 12, fontWeight: 500, color: 'var(--text-light)', background: 'var(--surface)',
      borderTop: '1px solid var(--border)', borderBottom: '1px solid var(--border)', whiteSpace: 'nowrap', width: c.width } }, c.label)))),
    React.createElement('tbody', null, rows.map((r, i) => React.createElement('tr', {
      key: rowKey ? r[rowKey] : i, onClick: onRowClick ? () => onRowClick(r) : undefined,
      onMouseEnter: () => setHover(i), onMouseLeave: () => setHover(-1),
      style: { background: hover === i ? 'var(--surface-hover)' : 'transparent', cursor: onRowClick ? 'pointer' : 'default' } },
      columns.map(c => React.createElement('td', { key: c.key, style: {
        textAlign: c.align || 'left', padding: pad, borderBottom: '1px solid var(--border)', verticalAlign: 'top',
        fontFamily: c.mono ? 'var(--font-mono)' : 'inherit', fontSize: c.mono ? 13 : 14 } }, c.render ? c.render(r) : r[c.key]))))));
}

Object.assign(__ds_scope, { Table });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/data/Table.jsx", error: String((e && e.message) || e) }); }

__ds_ns.Badge = __ds_scope.Badge;

__ds_ns.Button = __ds_scope.Button;

__ds_ns.Card = __ds_scope.Card;

__ds_ns.Tag = __ds_scope.Tag;

__ds_ns.Dialog = __ds_scope.Dialog;

__ds_ns.Toast = __ds_scope.Toast;

__ds_ns.Tooltip = __ds_scope.Tooltip;

__ds_ns.Checkbox = __ds_scope.Checkbox;

__ds_ns.Input = __ds_scope.Input;

__ds_ns.Radio = __ds_scope.Radio;

__ds_ns.Select = __ds_scope.Select;

__ds_ns.Switch = __ds_scope.Switch;

__ds_ns.Tabs = __ds_scope.Tabs;

__ds_ns.Table = __ds_scope.Table;

})();
