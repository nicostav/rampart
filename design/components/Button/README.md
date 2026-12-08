Square-edged action button — `radius-sm` (2px), never a pill.

```jsx
<Button variant="primary">Add firewall</Button>
<Button variant="secondary" size="sm">Review</Button>
<Button variant="ghost">Reset</Button>
```

`primary` is a solid `brand` block with `text-on-brand`; one per view. `secondary` is an outline in `border-strong` on whatever it sits on — use it for row actions like Review. `ghost` is text only, for Reset/Cancel. Sizes `sm` 28px, `md` 32px, `lg` 40px. No glow, no shadow; hover is a fill step (`surface-hover`) or, on primary, a slight brightening.
