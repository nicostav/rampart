import type * as React from 'react';

export interface SelectProps { label?: string; options: string[]; value?: string; width?: number | string; onChange?: (e: any) => void; }
export declare function Select(props: SelectProps): React.ReactElement;
