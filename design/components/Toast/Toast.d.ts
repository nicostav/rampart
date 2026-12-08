import type * as React from 'react';

export interface ToastProps { tone?: 'neutral' | 'success' | 'warning' | 'error'; children: React.ReactNode; }
export declare function Toast(props: ToastProps): React.ReactElement;
