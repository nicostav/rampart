import type * as React from 'react';

export interface DialogProps { open: boolean; title?: string; actions?: React.ReactNode; children?: React.ReactNode; onClose?: () => void; }
export declare function Dialog(props: DialogProps): React.ReactElement | null;
