import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/utils/formatters';

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-[8px] text-[14px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C6F432] disabled:pointer-events-none disabled:opacity-45',
  {
    variants: {
      variant: {
        default: 'bg-[#C6F432] font-semibold text-[#0B0B0C] hover:bg-[#D5F75E] active:bg-[#A6D418]',
        secondary:
          'border border-[#2A2D33] bg-[#1D1F23] text-[#FFFFFF] hover:bg-[#26292E] active:bg-[#16171A]',
        outline:
          'border border-[#2A2D33] bg-transparent text-[#FFFFFF] hover:border-[#C6F432]/70 hover:bg-[#1D1F23]',
        ghost: 'text-[#A6ACB8] hover:bg-[#26292E] hover:text-[#FFFFFF]',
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
