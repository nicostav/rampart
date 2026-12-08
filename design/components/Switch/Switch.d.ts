import type * as React from 'react';

export interface SwitchProps { checked?: boolean; label?: string; onChange?: (v: boolean) => void; }
export declare function Switch(props: SwitchProps): React.ReactElement;
