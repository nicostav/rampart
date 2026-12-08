import type * as React from 'react';

/** A config object: mono name with an optional kind suffix (GROUP, SVC, VIP…). */
export interface TagProps { children: React.ReactNode; kind?: string; onRemove?: () => void; }
export declare function Tag(props: TagProps): React.ReactElement;
