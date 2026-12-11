import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/utils/formatters';

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-[8px] text-[14px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#DC2626] disabled:pointer-events-none disabled:opacity-45',
  {
    variants: {
      variant: {
        default: 'bg-[#DC2626] text-white hover:bg-[#EF4444] active:bg-[#B91C1C]',
        secondary:
          'border border-[#303030] bg-[#1C1C1C] text-[#F5F5F5] hover:bg-[#242424] active:bg-[#151515]',
        outline:
          'border border-[#303030] bg-transparent text-[#F5F5F5] hover:border-[#DC2626]/70 hover:bg-[#1C1C1C]',
        ghost: 'text-[#A3A3A3] hover:bg-[#242424] hover:text-[#F5F5F5]',
        danger:
          'border border-[#EF4444]/60 bg-[#7F1D1D] text-[#FEE2E2] hover:bg-[#991B1B] active:bg-[#450A0A]',
      },
      size: {
        sm: 'h-9 px-3 text-[13px]',
        md: 'h-10 px-4 text-[14px]',
        lg: 'h-11 px-5 text-[14px]',
        icon: 'h-9 w-9',
      },
    },
    defaultVariants: {
      variant: 'secondary',
      size: 'md',
    },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, ...props }, ref) => (
    <button
      ref={ref}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  ),
);
Button.displayName = 'Button';
