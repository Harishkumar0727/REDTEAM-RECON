import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/utils/formatters';

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-[8px] text-[14px] font-medium transition-all duration-150 active:scale-[0.99] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FF2E2E] disabled:pointer-events-none disabled:opacity-45',
  {
    variants: {
      variant: {
        default:
          'bg-gradient-to-b from-[#FF3B3B] to-[#DC2626] font-semibold text-[#FFFFFF] shadow-[0_2px_14px_rgba(255,46,46,0.28),inset_0_1px_0_rgba(255,255,255,0.18)] hover:from-[#FF5252] hover:to-[#FF2E2E] active:from-[#DC2626] active:to-[#B91C1C]',
        secondary:
          'border border-[#2C2C30] bg-[#1C1C1C] text-[#FFFFFF] shadow-[inset_0_1px_0_rgba(255,255,255,0.04)] hover:border-[#3A3A40] hover:bg-[#242424] active:bg-[#151515]',
        outline:
          'border border-[#2C2C30] bg-transparent text-[#FFFFFF] hover:border-[#FF2E2E]/70 hover:bg-[#1C1C1C]',
        ghost: 'text-[#A3A3A3] hover:bg-[#242424] hover:text-[#FFFFFF]',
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
