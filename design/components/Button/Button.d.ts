import type * as React from 'react';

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
