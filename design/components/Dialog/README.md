Modal on the `surface` plane with a `border-strong` frame and a square corner; heading on a hairline, actions bottom-right.

```jsx
<Dialog open title="Delete firewall entry" actions={<><Button variant="ghost">Cancel</Button><Button>Delete</Button></>} onClose={close}>…</Dialog>
```

The consumer provides open state and close handling. No shadow; the scrim separates it.
