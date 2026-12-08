import type * as React from 'react';

/** A ruled section (serif heading on a hairline), not a box. Name kept for compatibility. */
export interface CardProps { title?: string; subtitle?: string; actions?: React.ReactNode; interactive?: boolean; children?: React.ReactNode; }
export declare function Card(props: CardProps): React.ReactElement;
