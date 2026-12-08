import type * as React from 'react';

export interface InputProps { label?: string; placeholder?: string; mono?: boolean; value?: string; type?: string; width?: number | string; onChange?: (e: any) => void; }
export declare function Input(props: InputProps): React.ReactElement;
