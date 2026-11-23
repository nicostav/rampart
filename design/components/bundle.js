/* @ds-bundle: {"format":4,"namespace":"NorthgridDesignSystem_b9d65c","components":[{"name":"Badge","sourcePath":"components/core/Badge.jsx"},{"name":"Button","sourcePath":"components/core/Button.jsx"},{"name":"Card","sourcePath":"components/core/Card.jsx"},{"name":"Tag","sourcePath":"components/core/Tag.jsx"},{"name":"Dialog","sourcePath":"components/feedback/Dialog.jsx"},{"name":"Toast","sourcePath":"components/feedback/Toast.jsx"},{"name":"Tooltip","sourcePath":"components/feedback/Tooltip.jsx"},{"name":"Checkbox","sourcePath":"components/forms/Checkbox.jsx"},{"name":"Input","sourcePath":"components/forms/Input.jsx"},{"name":"Radio","sourcePath":"components/forms/Radio.jsx"},{"name":"Select","sourcePath":"components/forms/Select.jsx"},{"name":"Switch","sourcePath":"components/forms/Switch.jsx"},{"name":"Tabs","sourcePath":"components/navigation/Tabs.jsx"}],"sourceHashes":{"components/core/Badge.jsx":"ef497499c9e9","components/core/Button.jsx":"4cdb23c08298","components/core/Card.jsx":"0bfd7520cf6b","components/core/Tag.jsx":"07816e9bd1b4","components/feedback/Dialog.jsx":"6f536446a8ef","components/feedback/Toast.jsx":"83f0f44af0ca","components/feedback/Tooltip.jsx":"9208b72b675e","components/forms/Checkbox.jsx":"e7fa351ba61c","components/forms/Input.jsx":"f87bd8ebe909","components/forms/Radio.jsx":"18e268e3ff2e","components/forms/Select.jsx":"a14e67fcb9ae","components/forms/Switch.jsx":"1da2a1aa4e78","components/navigation/Tabs.jsx":"73d30d206f57","ui_kits/dashboard/Dashboard.jsx":"a3649cde7e8f","ui_kits/marketing-site/Homepage.jsx":"40b2f44f44c9","ui_kits/mobile-app/MobileApp.jsx":"3030a1e6299c"},"inlinedExternals":[],"unexposedExports":[]} */

(() => {

const __ds_ns = (window.NorthgridDesignSystem_b9d65c = window.NorthgridDesignSystem_b9d65c || {});

const __ds_scope = {};

(__ds_ns.__errors = __ds_ns.__errors || []);

// components/core/Badge.jsx
try { (() => {
function Badge(props) {
  const {
    tone = 'neutral',
    children
  } = props;
  const map = {
    neutral: {
      bg: 'var(--bg-elev-3)',
      color: 'var(--text-light)',
      border: 'var(--border-strong)'
    },
    brand: {
      bg: 'var(--brand-subtle)',
      color: 'var(--brand)',
      border: 'var(--brand-glow)'
    },
    success: {
      bg: 'transparent',
      color: 'var(--success)',
      border: 'var(--success)'
    },
    warning: {
      bg: 'transparent',
      color: 'var(--warning)',
      border: 'var(--warning)'
    },
    error: {
      bg: 'transparent',
      color: 'var(--error)',
      border: 'var(--error)'
    }
  };
  const t = map[tone] || map.neutral;
  return React.createElement('span', {
    style: {
      display: 'inline-flex',
      alignItems: 'center',
      padding: '3px 10px',
      borderRadius: 'var(--radius-pill)',
      background: t.bg,
      color: t.color,
      border: `1px solid ${t.border}`,
      fontFamily: 'var(--font-mono)',
      fontSize: 11,
      letterSpacing: 'var(--letter-mono)',
      textTransform: 'uppercase'
    }
  }, children);
}
Object.assign(__ds_scope, { Badge });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Badge.jsx", error: String((e && e.message) || e) }); }

// components/core/Button.jsx
try { (() => {
function Button(props) {
  const {
    variant = 'primary',
    size = 'md',
    disabled = false,
    children,
    onClick,
    icon = null
  } = props;
  const isPrimary = variant === 'primary';
  const isGhost = variant === 'ghost';
  const pad = size === 'sm' ? '6px 16px' : size === 'lg' ? '12px 28px' : '9px 22px';
  const font = size === 'sm' ? 13 : size === 'lg' ? 16 : 14;
  const style = {
    display: 'inline-flex',
    alignItems: 'center',
    gap: 8,
    justifyContent: 'center',
    fontFamily: 'var(--font-display)',
    fontWeight: 600,
    fontSize: font,
    padding: pad,
    borderRadius: 'var(--radius-pill)',
    cursor: disabled ? 'not-allowed' : 'pointer',
    border: isPrimary ? '1px solid var(--brand-glow)' : isGhost ? '1px solid transparent' : '1px solid var(--border-strong)',
    background: isPrimary ? 'var(--brand)' : isGhost ? 'transparent' : 'var(--bg-elev-2)',
    color: isPrimary ? 'var(--text-on-brand)' : 'var(--text)',
    opacity: disabled ? 0.45 : 1,
    transition: 'filter 150ms ease-out'
  };
  return React.createElement('button', {
    style,
    disabled,
    onClick,
    onMouseEnter: e => {
      if (!disabled) e.currentTarget.style.filter = 'brightness(1.12)';
    },
    onMouseLeave: e => {
      e.currentTarget.style.filter = 'none';
    }
  }, icon, children);
}
Object.assign(__ds_scope, { Button });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Button.jsx", error: String((e && e.message) || e) }); }

// components/core/Card.jsx
try { (() => {
function Card(props) {
  const {
    title,
    subtitle,
    children,
    interactive = false
  } = props;
  const [hover, setHover] = React.useState(false);
  return React.createElement('div', {
    onMouseEnter: () => interactive && setHover(true),
    onMouseLeave: () => interactive && setHover(false),
    style: {
      background: hover ? 'var(--bg-elev-3)' : 'var(--bg-elev-2)',
      border: '1px solid var(--border)',
      borderRadius: 'var(--radius-lg)',
      padding: 20,
      transition: 'background 150ms ease-out',
      cursor: interactive ? 'pointer' : 'default',
      fontFamily: 'var(--font-display)'
    }
  }, title && React.createElement('h4', {
    style: {
      margin: '0 0 4px',
      color: 'var(--text-strong)',
      fontSize: 16,
      fontWeight: 600
    }
  }, title), subtitle && React.createElement('p', {
    style: {
      margin: '0 0 12px',
      color: 'var(--text-muted)',
      fontSize: 13,
      fontFamily: 'var(--font-mono)'
    }
  }, subtitle), children);
}
Object.assign(__ds_scope, { Card });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Card.jsx", error: String((e && e.message) || e) }); }

// components/core/Tag.jsx
try { (() => {
function Tag(props) {
  const {
    children,
    onRemove
  } = props;
  return React.createElement('span', {
    style: {
      display: 'inline-flex',
      alignItems: 'center',
      gap: 6,
      padding: '4px 10px',
      borderRadius: 'var(--radius-sm)',
      background: 'var(--bg-elev-2)',
      border: '1px solid var(--border)',
      color: 'var(--text-light)',
      fontFamily: 'var(--font-display)',
      fontSize: 13
    }
  }, children, onRemove && React.createElement('button', {
    onClick: onRemove,
    style: {
      background: 'none',
      border: 'none',
      color: 'var(--text-muted)',
      cursor: 'pointer',
      fontSize: 14,
      padding: 0,
      lineHeight: 1
    }
  }, '×'));
}
Object.assign(__ds_scope, { Tag });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/core/Tag.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Dialog.jsx
try { (() => {
function Dialog(props) {
  const {
    open,
    title,
    children,
    onClose
  } = props;
  if (!open) return null;
  return React.createElement('div', {
    style: {
      position: 'fixed',
      inset: 0,
      background: 'rgba(0,0,0,0.6)',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      zIndex: 100
    },
    onClick: onClose
  }, React.createElement('div', {
    style: {
      background: 'var(--bg-elev-2)',
      border: '1px solid var(--border)',
      borderRadius: 'var(--radius-lg)',
      padding: 24,
      width: 360,
      fontFamily: 'var(--font-display)'
    },
    onClick: e => e.stopPropagation()
  }, title && React.createElement('h3', {
    style: {
      margin: '0 0 12px',
      color: 'var(--text-strong)',
      fontSize: 18,
      fontWeight: 600
    }
  }, title), children));
}
Object.assign(__ds_scope, { Dialog });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Dialog.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Toast.jsx
try { (() => {
function Toast(props) {
  const {
    tone = 'neutral',
    children
  } = props;
  const color = tone === 'success' ? 'var(--success)' : tone === 'error' ? 'var(--error)' : tone === 'warning' ? 'var(--warning)' : 'var(--text)';
  return React.createElement('div', {
    style: {
      display: 'flex',
      alignItems: 'center',
      gap: 10,
      background: 'var(--bg-elev-3)',
      border: '1px solid var(--border-strong)',
      borderLeft: `3px solid ${color}`,
      borderRadius: 'var(--radius-sm)',
      padding: '10px 14px',
      color: 'var(--text)',
      fontFamily: 'var(--font-display)',
      fontSize: 14,
      boxShadow: 'none'
    }
  }, children);
}
Object.assign(__ds_scope, { Toast });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Toast.jsx", error: String((e && e.message) || e) }); }

// components/feedback/Tooltip.jsx
try { (() => {
function Tooltip(props) {
  const {
    label,
    children
  } = props;
  const [show, setShow] = React.useState(false);
  return React.createElement('span', {
    style: {
      position: 'relative',
      display: 'inline-flex'
    },
    onMouseEnter: () => setShow(true),
    onMouseLeave: () => setShow(false)
  }, children, show && React.createElement('span', {
    style: {
      position: 'absolute',
      bottom: '125%',
      left: '50%',
      transform: 'translateX(-50%)',
      background: 'var(--bg-elev-4)',
      border: '1px solid var(--border-strong)',
      color: 'var(--text)',
      fontSize: 12,
      fontFamily: 'var(--font-mono)',
      padding: '5px 9px',
      borderRadius: 'var(--radius-sm)',
      whiteSpace: 'nowrap',
      zIndex: 10
    }
  }, label));
}
Object.assign(__ds_scope, { Tooltip });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/feedback/Tooltip.jsx", error: String((e && e.message) || e) }); }

// components/forms/Checkbox.jsx
try { (() => {
function Checkbox(props) {
  const {
    label,
    checked,
    onChange
  } = props;
  return React.createElement('label', {
    style: {
      display: 'inline-flex',
      alignItems: 'center',
      gap: 8,
      fontFamily: 'var(--font-display)',
      fontSize: 14,
      color: 'var(--text)',
      cursor: 'pointer'
    }
  }, React.createElement('span', {
    onClick: () => onChange && onChange(!checked),
    style: {
      width: 18,
      height: 18,
      borderRadius: 'var(--radius-sm)',
      border: `1px solid ${checked ? 'var(--brand)' : 'var(--border-strong)'}`,
      background: checked ? 'var(--brand)' : 'transparent',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      color: 'var(--text-on-brand)',
      fontSize: 12
    }
  }, checked ? '✓' : ''), label);
}
Object.assign(__ds_scope, { Checkbox });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Checkbox.jsx", error: String((e && e.message) || e) }); }

// components/forms/Input.jsx
try { (() => {
function Input(props) {
  const {
    label,
    placeholder,
    mono = false,
    value,
    onChange,
    type = 'text'
  } = props;
  return React.createElement('label', {
    style: {
      display: 'flex',
      flexDirection: 'column',
      gap: 6,
      fontFamily: 'var(--font-display)'
    }
  }, label && React.createElement('span', {
    style: {
      fontSize: 12,
      letterSpacing: 'var(--letter-mono)',
      textTransform: 'uppercase',
      color: 'var(--text-muted)',
      fontFamily: 'var(--font-mono)'
    }
  }, label), React.createElement('input', {
    type,
    placeholder,
    value,
    onChange,
    style: {
      background: 'var(--bg-elev-2)',
      border: '1px solid var(--border-strong)',
      borderRadius: 'var(--radius-sm)',
      padding: '9px 12px',
      color: 'var(--text)',
      fontSize: 14,
      outline: 'none',
      fontFamily: mono ? 'var(--font-mono)' : 'var(--font-display)'
    },
    onFocus: e => {
      e.target.style.borderColor = 'var(--brand)';
      e.target.style.boxShadow = '0 0 0 3px var(--brand-glow)';
    },
    onBlur: e => {
      e.target.style.borderColor = 'var(--border-strong)';
      e.target.style.boxShadow = 'none';
    }
  }));
}
Object.assign(__ds_scope, { Input });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Input.jsx", error: String((e && e.message) || e) }); }

// components/forms/Radio.jsx
try { (() => {
function Radio(props) {
  const {
    label,
    checked,
    onChange
  } = props;
  return React.createElement('label', {
    style: {
      display: 'inline-flex',
      alignItems: 'center',
      gap: 8,
      fontFamily: 'var(--font-display)',
      fontSize: 14,
      color: 'var(--text)',
      cursor: 'pointer'
    }
  }, React.createElement('span', {
    onClick: () => onChange && onChange(),
    style: {
      width: 18,
      height: 18,
      borderRadius: '50%',
      border: `1px solid ${checked ? 'var(--brand)' : 'var(--border-strong)'}`,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center'
    }
  }, checked && React.createElement('span', {
    style: {
      width: 8,
      height: 8,
      borderRadius: '50%',
      background: 'var(--brand)'
    }
  })), label);
}
Object.assign(__ds_scope, { Radio });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Radio.jsx", error: String((e && e.message) || e) }); }

// components/forms/Select.jsx
try { (() => {
function Select(props) {
  const {
    label,
    options = [],
    value,
    onChange
  } = props;
  return React.createElement('label', {
    style: {
      display: 'flex',
      flexDirection: 'column',
      gap: 6,
      fontFamily: 'var(--font-display)'
    }
  }, label && React.createElement('span', {
    style: {
      fontSize: 12,
      letterSpacing: 'var(--letter-mono)',
      textTransform: 'uppercase',
      color: 'var(--text-muted)',
      fontFamily: 'var(--font-mono)'
    }
  }, label), React.createElement('select', {
    value,
    onChange,
    style: {
      background: 'var(--bg-elev-2)',
      border: '1px solid var(--border-strong)',
      borderRadius: 'var(--radius-sm)',
      padding: '9px 12px',
      color: 'var(--text)',
      fontSize: 14,
      outline: 'none'
    }
  }, options.map(o => React.createElement('option', {
    key: o,
    value: o
  }, o))));
}
Object.assign(__ds_scope, { Select });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Select.jsx", error: String((e && e.message) || e) }); }

// components/forms/Switch.jsx
try { (() => {
function Switch(props) {
  const {
    checked,
    onChange
  } = props;
  return React.createElement('span', {
    onClick: () => onChange && onChange(!checked),
    style: {
      width: 36,
      height: 20,
      borderRadius: 'var(--radius-pill)',
      background: checked ? 'var(--brand)' : 'var(--bg-elev-3)',
      border: `1px solid ${checked ? 'var(--brand)' : 'var(--border-strong)'}`,
      position: 'relative',
      cursor: 'pointer',
      display: 'inline-block',
      transition: 'background 150ms ease-out'
    }
  }, React.createElement('span', {
    style: {
      position: 'absolute',
      top: 1,
      left: checked ? 17 : 1,
      width: 16,
      height: 16,
      borderRadius: '50%',
      background: checked ? 'var(--text-on-brand)' : 'var(--text-muted)',
      transition: 'left 150ms ease-out'
    }
  }));
}
Object.assign(__ds_scope, { Switch });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/forms/Switch.jsx", error: String((e && e.message) || e) }); }

// components/navigation/Tabs.jsx
try { (() => {
function Tabs(props) {
  const {
    items = [],
    active,
    onChange
  } = props;
  return React.createElement('div', {
    style: {
      display: 'flex',
      gap: 4,
      borderBottom: '1px solid var(--border)'
    }
  }, items.map(it => React.createElement('button', {
    key: it,
    onClick: () => onChange && onChange(it),
    style: {
      background: 'none',
      border: 'none',
      borderBottom: `2px solid ${it === active ? 'var(--brand)' : 'transparent'}`,
      color: it === active ? 'var(--text-strong)' : 'var(--text-muted)',
      padding: '10px 14px',
      fontFamily: 'var(--font-display)',
      fontSize: 14,
      cursor: 'pointer',
      fontWeight: it === active ? 600 : 400
    }
  }, it)));
}
Object.assign(__ds_scope, { Tabs });
})(); } catch (e) { __ds_ns.__errors.push({ path: "components/navigation/Tabs.jsx", error: String((e && e.message) || e) }); }

// ui_kits/dashboard/Dashboard.jsx
try { (() => {
function Dashboard() {
  const {
    Button,
    Badge,
    Card,
    Tabs,
    Toast
  } = window.NorthgridDesignSystem_b9d65c;
  const [tab, setTab] = React.useState("Deployments");
  const [deploying, setDeploying] = React.useState(false);
  const [toast, setToast] = React.useState(null);
  const nav = [{
    icon: "layout-grid",
    label: "Overview"
  }, {
    icon: "rocket",
    label: "Deployments"
  }, {
    icon: "terminal",
    label: "Logs"
  }, {
    icon: "database",
    label: "Storage"
  }, {
    icon: "settings",
    label: "Settings"
  }];
  const builds = [{
    id: "#1042",
    branch: "main@a3f9c1",
    status: "success",
    time: "12s"
  }, {
    id: "#1041",
    branch: "feat/edge-cache@9b2e0d",
    status: "warning",
    time: "—"
  }, {
    id: "#1040",
    branch: "main@71cf88",
    status: "success",
    time: "9s"
  }, {
    id: "#1039",
    branch: "fix/auth-redirect@0f4a21",
    status: "error",
    time: "—"
  }];
  const statusTone = {
    success: "success",
    warning: "warning",
    error: "error"
  };
  const statusLabel = {
    success: "DEPLOYED",
    warning: "BUILDING",
    error: "FAILED"
  };
  React.useEffect(() => {
    window.lucide && window.lucide.createIcons();
  }, [tab]);
  const runDeploy = () => {
    setDeploying(true);
    setTimeout(() => {
      setDeploying(false);
      setToast("Deployment live at nodath.app");
      setTimeout(() => setToast(null), 3000);
    }, 1200);
  };
  return /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      height: "760px"
    }
  }, /*#__PURE__*/React.createElement("aside", {
    style: {
      width: 220,
      borderRight: "1px solid var(--border)",
      padding: "20px 14px",
      display: "flex",
      flexDirection: "column",
      gap: 2
    }
  }, /*#__PURE__*/React.createElement("img", {
    src: "../../assets/nodath-wordmark-white.png",
    style: {
      height: 16,
      padding: "0 10px 20px"
    }
  }), nav.map(n => /*#__PURE__*/React.createElement("div", {
    key: n.label,
    onClick: () => setTab(n.label),
    style: {
      display: "flex",
      alignItems: "center",
      gap: 10,
      padding: "9px 10px",
      borderRadius: "var(--radius-sm)",
      cursor: "pointer",
      background: tab === n.label ? "var(--bg-elev-2)" : "transparent",
      color: tab === n.label ? "var(--text-strong)" : "var(--text-muted)",
      fontSize: 14
    }
  }, /*#__PURE__*/React.createElement("i", {
    "data-lucide": n.icon,
    style: {
      width: 16,
      height: 16
    }
  }), n.label))), /*#__PURE__*/React.createElement("main", {
    style: {
      flex: 1,
      padding: "24px 32px",
      overflow: "auto"
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      justifyContent: "space-between",
      alignItems: "center",
      marginBottom: 20
    }
  }, /*#__PURE__*/React.createElement("h2", {
    style: {
      margin: 0,
      color: "var(--text-strong)",
      fontSize: 22,
      fontWeight: 600
    }
  }, tab), /*#__PURE__*/React.createElement(Button, {
    variant: "primary",
    onClick: runDeploy,
    disabled: deploying
  }, deploying ? "Deploying…" : "Deploy")), toast && /*#__PURE__*/React.createElement("div", {
    style: {
      marginBottom: 16
    }
  }, /*#__PURE__*/React.createElement(Toast, {
    tone: "success"
  }, toast)), /*#__PURE__*/React.createElement(Tabs, {
    items: ["Production", "Preview", "All"],
    active: "Production",
    onChange: () => {}
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      marginTop: 16,
      display: "flex",
      flexDirection: "column",
      gap: 10
    }
  }, builds.map(b => /*#__PURE__*/React.createElement(Card, {
    key: b.id
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      justifyContent: "space-between",
      alignItems: "center"
    }
  }, /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("div", {
    style: {
      color: "var(--text-strong)",
      fontSize: 14,
      fontWeight: 600,
      marginBottom: 4
    }
  }, b.id), /*#__PURE__*/React.createElement("div", {
    style: {
      color: "var(--text-muted)",
      fontFamily: "var(--font-mono)",
      fontSize: 12
    }
  }, b.branch)), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      alignItems: "center",
      gap: 16
    }
  }, /*#__PURE__*/React.createElement("span", {
    style: {
      color: "var(--text-muted)",
      fontFamily: "var(--font-mono)",
      fontSize: 12
    }
  }, b.time), /*#__PURE__*/React.createElement(Badge, {
    tone: statusTone[b.status]
  }, statusLabel[b.status]))))))));
}
window.Dashboard = Dashboard;
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/dashboard/Dashboard.jsx", error: String((e && e.message) || e) }); }

// ui_kits/marketing-site/Homepage.jsx
try { (() => {
function Homepage() {
  const {
    Button,
    Badge,
    Card
  } = window.NorthgridDesignSystem_b9d65c;
  const nav = ["Product", "Pricing", "Docs", "Changelog"];
  const features = [{
    icon: "zap",
    title: "Deploy in seconds",
    body: "Push to main, get a build. No pipeline to configure."
  }, {
    icon: "terminal",
    title: "CLI-first",
    body: "Everything in the dashboard has a CLI equivalent."
  }, {
    icon: "git-branch",
    title: "Preview branches",
    body: "Every PR gets its own isolated environment."
  }, {
    icon: "activity",
    title: "Realtime logs",
    body: "Stream build and runtime logs as they happen."
  }];
  return /*#__PURE__*/React.createElement("div", null, /*#__PURE__*/React.createElement("header", {
    style: {
      display: "flex",
      alignItems: "center",
      justifyContent: "space-between",
      padding: "20px 48px",
      borderBottom: "1px solid var(--border)"
    }
  }, /*#__PURE__*/React.createElement("img", {
    src: "../../assets/nodath-wordmark-white.png",
    style: {
      height: 22
    }
  }), /*#__PURE__*/React.createElement("nav", {
    style: {
      display: "flex",
      gap: 28
    }
  }, nav.map(n => /*#__PURE__*/React.createElement("a", {
    key: n,
    href: "#",
    style: {
      fontSize: 14,
      color: "var(--text-light)"
    }
  }, n))), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      gap: 10
    }
  }, /*#__PURE__*/React.createElement(Button, {
    variant: "ghost",
    size: "sm"
  }, "Sign in"), /*#__PURE__*/React.createElement(Button, {
    variant: "primary",
    size: "sm"
  }, "Deploy"))), /*#__PURE__*/React.createElement("section", {
    style: {
      padding: "96px 48px 64px",
      textAlign: "center"
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: "inline-flex",
      marginBottom: 20
    }
  }, /*#__PURE__*/React.createElement(Badge, {
    tone: "brand"
  }, "NOW IN BETA")), /*#__PURE__*/React.createElement("h1", {
    style: {
      fontSize: 56,
      lineHeight: 1.05,
      color: "var(--text-strong)",
      margin: "0 0 20px",
      fontWeight: 700,
      letterSpacing: "-0.02em"
    }
  }, "Infrastructure that", /*#__PURE__*/React.createElement("br", null), "gets out of your way"), /*#__PURE__*/React.createElement("p", {
    style: {
      fontSize: 18,
      color: "var(--text-light)",
      maxWidth: 520,
      margin: "0 auto 32px"
    }
  }, "Deploy, observe, and scale your app without touching a YAML file."), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      gap: 12,
      justifyContent: "center"
    }
  }, /*#__PURE__*/React.createElement(Button, {
    variant: "primary",
    size: "lg"
  }, "Start deploying"), /*#__PURE__*/React.createElement(Button, {
    variant: "secondary",
    size: "lg"
  }, "View docs"))), /*#__PURE__*/React.createElement("section", {
    style: {
      display: "grid",
      gridTemplateColumns: "repeat(4,1fr)",
      gap: 20,
      padding: "0 48px 96px",
      maxWidth: 1180,
      margin: "0 auto"
    }
  }, features.map(f => /*#__PURE__*/React.createElement(Card, {
    key: f.title
  }, /*#__PURE__*/React.createElement("i", {
    "data-lucide": f.icon,
    style: {
      color: "var(--brand)",
      width: 20,
      height: 20,
      marginBottom: 12,
      display: "block"
    }
  }), /*#__PURE__*/React.createElement("h4", {
    style: {
      margin: "0 0 6px",
      color: "var(--text-strong)",
      fontSize: 15,
      fontWeight: 600
    }
  }, f.title), /*#__PURE__*/React.createElement("p", {
    style: {
      margin: 0,
      color: "var(--text-muted)",
      fontSize: 13,
      lineHeight: 1.5
    }
  }, f.body)))), /*#__PURE__*/React.createElement("footer", {
    style: {
      borderTop: "1px solid var(--border)",
      padding: "32px 48px",
      display: "flex",
      justifyContent: "space-between",
      color: "var(--text-muted)",
      fontSize: 13,
      fontFamily: "var(--font-mono)"
    }
  }, /*#__PURE__*/React.createElement("span", null, "\xA9 NODATH"), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      gap: 20
    }
  }, /*#__PURE__*/React.createElement("a", {
    href: "#"
  }, "DOCS"), /*#__PURE__*/React.createElement("a", {
    href: "#"
  }, "STATUS"), /*#__PURE__*/React.createElement("a", {
    href: "#"
  }, "GITHUB"))));
}
window.Homepage = Homepage;
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/marketing-site/Homepage.jsx", error: String((e && e.message) || e) }); }

// ui_kits/mobile-app/MobileApp.jsx
try { (() => {
function Screen({
  children,
  label
}) {
  return /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      flexDirection: "column",
      gap: 10
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      fontFamily: "var(--font-mono)",
      fontSize: 11,
      letterSpacing: "var(--letter-mono)",
      textTransform: "uppercase",
      color: "var(--text-muted)"
    }
  }, label), /*#__PURE__*/React.createElement("div", {
    style: {
      width: 320,
      height: 640,
      background: "var(--bg)",
      border: "1px solid var(--border-strong)",
      borderRadius: 28,
      padding: "18px 16px",
      overflow: "hidden",
      display: "flex",
      flexDirection: "column"
    }
  }, children));
}
function MobileApp() {
  const {
    Button,
    Badge,
    Card,
    Switch
  } = window.NorthgridDesignSystem_b9d65c;
  const projects = [{
    name: "api-gateway",
    status: "success"
  }, {
    name: "web-app",
    status: "warning"
  }, {
    name: "worker",
    status: "success"
  }];
  const statusTone = {
    success: "success",
    warning: "warning"
  };
  const statusLabel = {
    success: "LIVE",
    warning: "BUILDING"
  };
  return /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      gap: 32,
      padding: "20px 32px",
      flexWrap: "wrap"
    }
  }, /*#__PURE__*/React.createElement(Screen, {
    label: "Home"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      justifyContent: "space-between",
      alignItems: "center",
      marginBottom: 16
    }
  }, /*#__PURE__*/React.createElement("img", {
    src: "../../assets/nodath-wordmark-white.png",
    style: {
      height: 17
    }
  }), /*#__PURE__*/React.createElement("i", {
    "data-lucide": "bell",
    style: {
      width: 18,
      height: 18,
      color: "var(--text-muted)"
    }
  })), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      flexDirection: "column",
      gap: 10,
      flex: 1
    }
  }, projects.map(p => /*#__PURE__*/React.createElement(Card, {
    key: p.name
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      justifyContent: "space-between",
      alignItems: "center"
    }
  }, /*#__PURE__*/React.createElement("span", {
    style: {
      color: "var(--text-strong)",
      fontSize: 14,
      fontWeight: 600
    }
  }, p.name), /*#__PURE__*/React.createElement(Badge, {
    tone: statusTone[p.status]
  }, statusLabel[p.status]))))), /*#__PURE__*/React.createElement(Button, {
    variant: "primary"
  }, "New project")), /*#__PURE__*/React.createElement(Screen, {
    label: "Project Detail"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      alignItems: "center",
      gap: 10,
      marginBottom: 16
    }
  }, /*#__PURE__*/React.createElement("i", {
    "data-lucide": "chevron-left",
    style: {
      width: 18,
      height: 18,
      color: "var(--text-muted)"
    }
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      color: "var(--text-strong)",
      fontWeight: 600,
      fontSize: 15
    }
  }, "api-gateway")), /*#__PURE__*/React.createElement("div", {
    style: {
      fontFamily: "var(--font-mono)",
      fontSize: 12,
      color: "var(--text-muted)",
      marginBottom: 12
    }
  }, "main@a3f9c1 \u2014 12s build"), /*#__PURE__*/React.createElement(Card, {
    title: "Latest deploy",
    subtitle: "2 minutes ago"
  }, /*#__PURE__*/React.createElement(Badge, {
    tone: "success"
  }, "DEPLOYED")), /*#__PURE__*/React.createElement("div", {
    style: {
      flex: 1
    }
  }), /*#__PURE__*/React.createElement(Button, {
    variant: "secondary"
  }, "View logs")), /*#__PURE__*/React.createElement(Screen, {
    label: "Settings"
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      color: "var(--text-strong)",
      fontWeight: 600,
      fontSize: 17,
      marginBottom: 16
    }
  }, "Settings"), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      flexDirection: "column",
      gap: 16
    }
  }, /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      justifyContent: "space-between",
      alignItems: "center"
    }
  }, /*#__PURE__*/React.createElement("span", {
    style: {
      color: "var(--text)",
      fontSize: 14
    }
  }, "Auto-deploy on push"), /*#__PURE__*/React.createElement(Switch, {
    checked: true,
    onChange: () => {}
  })), /*#__PURE__*/React.createElement("div", {
    style: {
      display: "flex",
      justifyContent: "space-between",
      alignItems: "center"
    }
  }, /*#__PURE__*/React.createElement("span", {
    style: {
      color: "var(--text)",
      fontSize: 14
    }
  }, "Build notifications"), /*#__PURE__*/React.createElement(Switch, {
    checked: false,
    onChange: () => {}
  })), /*#__PURE__*/React.createElement("div", {
    style: {
      height: 1,
      background: "var(--border)"
    }
  }), /*#__PURE__*/React.createElement("div", {
    style: {
      color: "var(--text-muted)",
      fontSize: 13
    }
  }, "Region"), /*#__PURE__*/React.createElement("div", {
    style: {
      color: "var(--text)",
      fontSize: 14,
      fontFamily: "var(--font-mono)"
    }
  }, "us-east-1")), /*#__PURE__*/React.createElement("div", {
    style: {
      flex: 1
    }
  }), /*#__PURE__*/React.createElement(Button, {
    variant: "ghost"
  }, "Sign out")));
}
window.MobileApp = MobileApp;
})(); } catch (e) { __ds_ns.__errors.push({ path: "ui_kits/mobile-app/MobileApp.jsx", error: String((e && e.message) || e) }); }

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

})();
