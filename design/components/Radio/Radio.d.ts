import type * as React from 'react';

export interface RadioProps { label?: string; name?: string; checked?: boolean; onChange?: () => void; }
export declare function Radio(props: RadioProps): React.ReactElement;
