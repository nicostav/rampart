Primary action button — pill-shaped chartreuse fill for the single highest-priority action on a screen; secondary/ghost variants use hairline borders on the gray surface ladder instead of a shadow.

```jsx
<Button variant="primary">Deploy</Button>
<Button variant="secondary" size="sm">Cancel</Button>
<Button variant="ghost">View logs</Button>
```

Variants: `primary` (chartreuse, pill), `secondary` (elev-2 fill, hairline border, 6px-radius look via pill shape kept but rendered secondary tone), `ghost` (transparent, no border). Sizes: `sm`/`md`/`lg`. Use `disabled` to dim to 45% opacity. Never use more than one `primary` button per view — that's the accent-frequency rule.
