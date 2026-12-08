import type * as React from 'react';

/** Square marker + uppercase mono word. */
export interface BadgeProps { tone?: 'neutral' | 'brand' | 'success' | 'warning' | 'error'; children: React.ReactNode; }
export declare function Badge(props: BadgeProps): React.ReactElement;
