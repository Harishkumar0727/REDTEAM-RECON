import * as React from 'react';
import { cn } from '@/utils/formatters';

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, type = 'text', ...props }, ref) => (
    <input
      ref={ref}
      type={type}
      className={cn(
        'flex h-10 w-full rounded-[8px] border border-[#2A2D33] bg-[#0B0B0C] px-3 py-2 text-[14px] text-[#FFFFFF] placeholder:text-[#7C828E] focus-visible:border-[#C6F432] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C6F432]/40 disabled:cursor-not-allowed disabled:opacity-50',
        className,
      )}
      {...props}
    />
  ),
);
Input.displayName = 'Input';

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement>
>(({ className, ...props }, ref) => (
  <textarea
    ref={ref}
    className={cn(
      'flex min-h-[88px] w-full rounded-[8px] border border-[#2A2D33] bg-[#0B0B0C] px-3 py-2 text-[14px] text-[#FFFFFF] placeholder:text-[#7C828E] focus-visible:border-[#C6F432] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C6F432]/40 disabled:cursor-not-allowed disabled:opacity-50',
      className,
    )}
    {...props}
  />
));
Textarea.displayName = 'Textarea';

export const NativeSelect = React.forwardRef<
  HTMLSelectElement,
  React.SelectHTMLAttributes<HTMLSelectElement>
>(({ className, children, ...props }, ref) => (
  <select
    ref={ref}
    className={cn(
      'h-10 truncate whitespace-nowrap rounded-[8px] border border-[#2A2D33] bg-[#0B0B0C] px-3 text-[14px] text-[#FFFFFF] focus-visible:border-[#C6F432] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C6F432]/40 disabled:cursor-not-allowed disabled:opacity-50',
      className,
    )}
    {...props}
  >
    {children}
  </select>
));
NativeSelect.displayName = 'NativeSelect';
