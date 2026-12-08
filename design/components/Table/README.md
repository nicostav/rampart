The product's main surface: rows on the page ground divided by `border` hairlines, a `surface` header row, tabular figures.

```jsx
<Table columns={[{key:'name',label:'Name'},{key:'vendor',label:'Vendor',mono:true},{key:'findings',label:'Findings',align:'right'}]} rows={rows} />
```

No outer frame and no radius — the table runs edge to edge of its section. Right-align numbers, use `mono` columns for identifiers, and put Badge or Tag in cells via `render`. Row hover is `surface-hover`.
