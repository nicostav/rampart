import type * as React from 'react';

export interface CheckboxProps { label?: string; checked?: boolean; onChange?: (v: boolean) => void; }
export declare function Checkbox(props: CheckboxProps): React.ReactElement;
