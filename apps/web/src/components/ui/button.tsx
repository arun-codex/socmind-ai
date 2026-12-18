"use client";

import React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 rounded-[9px] font-medium transition-colors duration-150 disabled:opacity-50 disabled:pointer-events-none whitespace-nowrap select-none",
  {
    variants: {
      variant: {
        default:
          "bg-surface border border-border text-secondary shadow-card hover:bg-soft hover:text-ink",
        primary:
          "bg-gradient-to-b from-[#3969ff] to-[#2553e6] text-white border border-[#2856e5] shadow-sm hover:from-[#2c5df5] hover:to-[#204bd1]",
        ghost:
          "bg-transparent text-secondary hover:bg-soft hover:text-ink",
        danger:
          "bg-[color-mix(in_srgb,var(--red)_10%,var(--surface))] border border-[color-mix(in_srgb,var(--red)_30%,var(--border))] text-danger hover:bg-[color-mix(in_srgb,var(--red)_16%,var(--surface))]",
        link: "bg-transparent text-primary hover:underline px-1.5",
      },
      size: {
        sm: "min-h-[34px] px-2.5 text-[0.8125rem] rounded-[8px]",
        md: "min-h-[40px] px-3.5 text-[0.875rem]",
        lg: "min-h-[44px] px-4 text-[0.9rem]",
        icon: "h-9 w-9 p-0 rounded-[8px]",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "md",
    },
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, type = "button", ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  )
);
Button.displayName = "Button";
