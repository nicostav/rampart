import type * as React from 'react';

export interface TableColumn<R = any> { key: string; label: string; align?: 'left' | 'right' | 'center'; mono?: boolean; width?: number | string; render?: (row: R) => React.ReactNode; }
/** Data table on the page ground: hairline rows, surface header, tabular figures. */
export interface TableProps<R = any> { columns: TableColumn<R>[]; rows: R[]; dense?: boolean; rowKey?: string; onRowClick?: (row: R) => void; }
export declare function Table(props: TableProps): React.ReactElement;
