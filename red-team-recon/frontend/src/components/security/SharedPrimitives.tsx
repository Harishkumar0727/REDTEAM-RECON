import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  ChevronDown,
  ChevronRight,
  Database,
  Inbox,
  Info,
  Search,
  X,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/utils/formatters';

export function InfoHint({
  label = 'More information',
  children,
}: {
  label?: string;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <span className="relative inline-flex items-center">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        onBlur={() => window.setTimeout(() => setOpen(false), 160)}
        aria-label={label}
        aria-expanded={open}
        className="inline-flex h-6 w-6 items-center justify-center rounded-full text-[#858585] transition-colors hover:bg-[#242424] hover:text-[#FFFFFF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FF2E2E]"
      >
        <Info className="h-3.5 w-3.5" />
      </button>
      {open && (
        <div
          role="dialog"
          aria-label={label}
          className="absolute left-0 top-7 z-40 w-80 rounded-[8px] border border-[#2C2C30] bg-[#1C1C1C] p-3.5 text-left text-[13px] leading-relaxed text-[#E5E7EB] shadow-2xl"
        >
          {children}
        </div>
      )}
    </span>
  );
}

export function CollapsibleSection({
  title,
  summary,
  defaultOpen = false,
  actions,
  children,
}: {
  title: string;
  summary?: string;
  defaultOpen?: boolean;
  actions?: React.ReactNode;
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <section className="rounded-[10px] border border-[#2C2C30] bg-[#151515]">
      <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5">
        <button
          type="button"
          onClick={() => setOpen((prev) => !prev)}
          aria-expanded={open}
          className="flex min-w-0 flex-1 items-center gap-2.5 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FF2E2E]"
        >
          {open ? (
            <ChevronDown className="h-4 w-4 shrink-0 text-[#FF2E2E]" />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0 text-[#A3A3A3]" />
          )}
          <span className="text-[15px] font-semibold text-[#FFFFFF]">{title}</span>
          {summary && <span className="truncate text-[13px] text-[#858585]">· {summary}</span>}
        </button>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      {open && <div className="border-t border-[#2C2C30] p-5">{children}</div>}
    </section>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
  meta,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
  meta?: React.ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-col gap-3 border-b border-[#2C2C30] pb-4 lg:flex-row lg:items-center lg:justify-between">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-[24px] font-semibold tracking-tight text-[#FFFFFF] lg:text-[26px]">
            {title}
          </h1>
          {meta}
        </div>
        {subtitle && (
          <p className="max-w-3xl text-[14px] leading-relaxed text-[#A3A3A3]">{subtitle}</p>
        )}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2.5">{actions}</div>}
    </div>
  );
}

export function MetricPanel({
  label,
  value,
  sublabel,
  accentColor,
  onClick,
  icon,
}: {
  label: string;
  value: string | number;
  sublabel?: string;
  accentColor?: string;
  onClick?: () => void;
  icon?: React.ReactNode;
}) {
  const Wrapper = onClick ? 'button' : 'div';
  return (
    <Wrapper
      type={onClick ? 'button' : undefined}
      onClick={onClick}
      className={cn(
        'flex min-h-[124px] w-full flex-col justify-between rounded-[10px] border border-[#2C2C30] bg-gradient-to-b from-[#17171A] to-[#121215] p-5 text-left shadow-[0_6px_24px_rgba(0,0,0,0.45),inset_0_1px_0_rgba(255,255,255,0.04)] transition-all duration-150',
        onClick &&
          'cursor-pointer hover:border-[#FF2E2E]/70 hover:from-[#1D1D22] hover:to-[#16161A] hover:shadow-[0_8px_28px_rgba(255,46,46,0.12)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FF2E2E]',
      )}
    >
      <div className="flex items-center justify-between gap-3">
        <span className="text-[14px] font-medium text-[#A3A3A3]">{label}</span>
        {icon && <span className="shrink-0 text-[#858585]">{icon}</span>}
      </div>
      <div className="mt-3 space-y-1">
        <div
          className="text-[32px] font-semibold leading-none tracking-tight tabular-nums"
          style={{ color: accentColor ?? '#FFFFFF' }}
        >
          {value}
        </div>
        {sublabel && <div className="text-[13px] text-[#858585]">{sublabel}</div>}
      </div>
    </Wrapper>
  );
}

export function SearchInput({
  value,
  onChange,
  placeholder = 'Search...',
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  className?: string;
}) {
  return (
    <div className={cn('relative', className)}>
      <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-[#858585]" />
      <Input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="pl-9 pr-9"
      />
      {value && (
        <button
          type="button"
          aria-label="Clear search"
          onClick={() => onChange('')}
          className="absolute right-2.5 top-2.5 rounded p-0.5 text-[#858585] hover:text-[#FFFFFF]"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}

export function FilterToolbar({
  children,
  right,
}: {
  children: React.ReactNode;
  right?: React.ReactNode;
}) {
  return (
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-4">
      <div className="flex flex-wrap items-center gap-3">{children}</div>
      {right && <div className="flex flex-wrap items-center gap-3">{right}</div>}
    </div>
  );
}

export function DetailDrawer({
  open,
  onClose,
  title,
  subtitle,
  children,
  footer,
  widthClass = 'max-w-[520px]',
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
  widthClass?: string;
}) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-black/75 backdrop-blur-sm" onClick={onClose} />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className={cn(
          'relative z-10 flex h-full w-full flex-col border-l border-[#2C2C30] bg-[#151515] text-[#FFFFFF] shadow-2xl',
          widthClass,
        )}
      >
        <div className="flex items-start justify-between gap-4 border-b border-[#2C2C30] bg-[#111111] px-6 py-4">
          <div className="min-w-0">
            <h2 className="text-[18px] font-semibold leading-snug text-[#FFFFFF]">{title}</h2>
            {subtitle && <p className="mt-1 text-[13px] text-[#A3A3A3]">{subtitle}</p>}
          </div>
          <button
            type="button"
            aria-label="Close drawer"
            onClick={onClose}
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[8px] text-[#A3A3A3] hover:bg-[#242424] hover:text-[#FFFFFF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FF2E2E]"
          >
            <X className="h-5 w-5" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-6">{children}</div>
        {footer && (
          <div className="border-t border-[#2C2C30] bg-[#111111] px-6 py-4">{footer}</div>
        )}
      </aside>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-[10px] border border-dashed border-[#2C2C30] bg-[#111111] px-6 py-12 text-center">
      <Inbox className="mb-3 h-8 w-8 text-[#858585]" />
      <p className="text-[16px] font-medium text-[#FFFFFF]">{title}</p>
      <p className="mt-1.5 max-w-md text-[14px] text-[#A3A3A3]">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function AwaitingIngestionPanel({
  contextLabel,
  onNavigateDataSources,
}: {
  contextLabel?: string;
  onNavigateDataSources?: () => void;
}) {
  return (
    <div
      data-testid="awaiting-ingestion-panel"
      className="flex flex-col items-center justify-center rounded-[10px] border border-dashed border-[#2C2C30] bg-[#111111] px-6 py-12 text-center"
    >
      <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-full border border-[#FF2E2E]/45 bg-[#240B0D] text-[#FF2E2E]">
        <Database className="h-5 w-5" />
      </div>
      <h2 className="text-[17px] font-semibold text-[#FFFFFF]">No assets discovered.</h2>
      <p className="mt-1.5 text-[14px] text-[#A3A3A3]">
        Waiting for infrastructure observations{contextLabel ? ` (${contextLabel})` : ''}.
      </p>
      {onNavigateDataSources && (
        <Button variant="outline" size="sm" className="mt-5" onClick={onNavigateDataSources}>
          View Data Sources
        </Button>
      )}
    </div>
  );
}

export function ErrorState({
  title = 'Backend Unavailable',
  description,
  onRetry,
}: {
  title?: string;
  description: string;
  onRetry?: () => void;
}) {
  return (
    <div
      data-testid="backend-error-state"
      className="flex flex-col items-center justify-center rounded-[10px] border border-[#EF4444]/40 bg-[#151515] px-6 py-10 text-center"
    >
      <AlertCircle className="mb-3 h-8 w-8 text-[#EF4444]" />
      <p className="text-[16px] font-semibold text-[#FFFFFF]">{title}</p>
      <p className="mt-1.5 max-w-lg text-[14px] text-[#A3A3A3]">{description}</p>
      {onRetry && (
        <Button variant="default" className="mt-4" onClick={onRetry}>
          Retry Connection
        </Button>
      )}
    </div>
  );
}

export function LoadingSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-3 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-6">
      <div className="h-5 w-56 animate-pulse rounded bg-[#1C1C1C]" />
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="h-10 w-full animate-pulse rounded bg-[#1C1C1C]" />
      ))}
    </div>
  );
}

export function ConfirmationDialog({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  destructive = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  destructive?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
      <div
        role="dialog"
        aria-modal="true"
        className="w-full max-w-md rounded-[10px] border border-[#2C2C30] bg-[#151515] p-6 shadow-xl"
      >
        <h3 className="text-[18px] font-semibold text-[#FFFFFF]">{title}</h3>
        <p className="mt-2 text-[14px] leading-relaxed text-[#A3A3A3]">{description}</p>
        <div className="mt-6 flex justify-end gap-3">
          <Button variant="secondary" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant={destructive ? 'danger' : 'default'} onClick={onConfirm}>
            {confirmLabel}
          </Button>
        </div>
      </div>
    </div>
  );
}

export function ExportMenu({
  onExportCsv,
  onExportJson,
  label = 'Export',
}: {
  onExportCsv?: () => void;
  onExportJson?: () => void;
  label?: string;
}) {
  const [open, setOpen] = React.useState(false);
  return (
    <div className="relative">
      <Button variant="secondary" size="md" onClick={() => setOpen((o) => !o)}>
        {label}
        <ChevronDown className="h-4 w-4 text-[#A3A3A3]" />
      </Button>
      {open && (
        <div
          className="absolute right-0 z-30 mt-2 w-48 rounded-[8px] border border-[#2C2C30] bg-[#1C1C1C] py-1.5 shadow-xl"
          onMouseLeave={() => setOpen(false)}
        >
          {onExportCsv && (
            <button
              type="button"
              onClick={() => {
                onExportCsv();
                setOpen(false);
              }}
              className="block w-full px-4 py-2 text-left text-[14px] text-[#FFFFFF] hover:bg-[#242424]"
            >
              Export CSV
            </button>
          )}
          {onExportJson && (
            <button
              type="button"
              onClick={() => {
                onExportJson();
                setOpen(false);
              }}
              className="block w-full px-4 py-2 text-left text-[14px] text-[#FFFFFF] hover:bg-[#242424]"
            >
              Export JSON
            </button>
          )}
        </div>
      )}
    </div>
  );
}
