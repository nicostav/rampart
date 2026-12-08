import type * as React from 'react';

/** Square marker + uppercase mono word. */
export interface BadgeProps { tone?: 'neutral' | 'brand' | 'success' | 'warning' | 'error'; children: React.ReactNode; }
export declare function Badge(props: BadgeProps): React.ReactElement;

/** 2px-edged button. One primary per view. */
export interface ButtonProps {
  variant?: 'primary' | 'secondary' | 'ghost';
  size?: 'sm' | 'md' | 'lg';
  disabled?: boolean;
  icon?: React.ReactNode;
  type?: 'button' | 'submit';
  children: React.ReactNode;
  onClick?: () => void;
}
export declare function Button(props: ButtonProps): React.ReactElement;

/** A ruled section (serif heading on a hairline), not a box. Name kept for compatibility. */
export interface CardProps { title?: string; subtitle?: string; actions?: React.ReactNode; interactive?: boolean; children?: React.ReactNode; }
export declare function Card(props: CardProps): React.ReactElement;

/** A config object: mono name with an optional kind suffix (GROUP, SVC, VIP…). */
export interface TagProps { children: React.ReactNode; kind?: string; onRemove?: () => void; }
export declare function Tag(props: TagProps): React.ReactElement;

export interface DialogProps { open: boolean; title?: string; actions?: React.ReactNode; children?: React.ReactNode; onClose?: () => void; }
export declare function Dialog(props: DialogProps): React.ReactElement | null;

export interface ToastProps { tone?: 'neutral' | 'success' | 'warning' | 'error'; children: React.ReactNode; }
export declare function Toast(props: ToastProps): React.ReactElement;

export interface TooltipProps { label: string; children: React.ReactNode; }
export declare function Tooltip(props: TooltipProps): React.ReactElement;

export interface CheckboxProps { label?: string; checked?: boolean; onChange?: (v: boolean) => void; }
export declare function Checkbox(props: CheckboxProps): React.ReactElement;

export interface InputProps { label?: string; placeholder?: string; mono?: boolean; value?: string; type?: string; width?: number | string; onChange?: (e: any) => void; }
export declare function Input(props: InputProps): React.ReactElement;

export interface RadioProps { label?: string; name?: string; checked?: boolean; onChange?: () => void; }
export declare function Radio(props: RadioProps): React.ReactElement;

export interface SelectProps { label?: string; options: string[]; value?: string; width?: number | string; onChange?: (e: any) => void; }
export declare function Select(props: SelectProps): React.ReactElement;

export interface SwitchProps { checked?: boolean; label?: string; onChange?: (v: boolean) => void; }
export declare function Switch(props: SwitchProps): React.ReactElement;

export interface TabsProps { items: string[]; active?: string; onChange?: (item: string) => void; }
export declare function Tabs(props: TabsProps): React.ReactElement;

export interface TableColumn<R = any> { key: string; label: string; align?: 'left' | 'right' | 'center'; mono?: boolean; width?: number | string; render?: (row: R) => React.ReactNode; }
/** Data table on the page ground: hairline rows, surface header, tabular figures. */
export interface TableProps<R = any> { columns: TableColumn<R>[]; rows: R[]; dense?: boolean; rowKey?: string; onRowClick?: (row: R) => void; }
export declare function Table(props: TableProps): React.ReactElement;

declare global {
  interface Window {
    NorthgridDesignSystem_b9d65c: {
      Badge: typeof Badge; Button: typeof Button; Card: typeof Card; Tag: typeof Tag;
      Dialog: typeof Dialog; Toast: typeof Toast; Tooltip: typeof Tooltip;
      Checkbox: typeof Checkbox; Input: typeof Input; Radio: typeof Radio; Select: typeof Select; Switch: typeof Switch;
      Tabs: typeof Tabs; Table: typeof Table;
    };
  }
}
