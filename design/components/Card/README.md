A ruled section, not a box: serif `heading` on a `border` hairline, optional meta and actions on the same line, content below on the page ground.

```jsx
<Card title="Config audit" subtitle="469 findings" actions={<Button variant="secondary" size="sm">Export</Button>}>…</Card>
```

The name stays `Card` so existing code keeps working, but nothing is framed: no fill, no radius, no border box. Do not nest sections, and do not wrap a Table in one more frame — the Table sits directly under the heading. `interactive` underlines the heading on hover.
