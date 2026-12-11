import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  HelpCircle,
  MinusCircle,
  ShieldAlert,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import type {
  ApplicabilityStatus,
  CollectionStatus,
  ConfigCheckResult,
  PriorityBand,
  SeverityLevel,
} from '@/types/domain';
import {
  cn,
  formatApplicabilityStatus,
  getConfigResultColor,
  getPriorityColor,
  getSeverityColor,
} from '@/utils/formatters';

export function SeverityIndicator({
  severity,
  compact = false,
}: {
  severity: SeverityLevel;
  compact?: boolean;
}) {
  const color = getSeverityColor(severity);
  const label =
    severity === 'CRITICAL'
      ? 'Critical'
      : severity === 'HIGH'
        ? 'High'
        : severity === 'MEDIUM'
          ? 'Medium'
          : severity === 'LOW'
            ? 'Low'
            : 'Info';
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 text-[12px] font-medium',
        compact && 'px-2 py-0.5 text-[12px]',
      )}
      style={{
        borderColor: `${color}55`,
        backgroundColor: `${color}16`,
        color,
      }}
    >
      <span className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} />
      {label}
    </span>
  );
}

export function PriorityIndicator({
  priority,
  score,
}: {
  priority: PriorityBand;
  score?: number | null;
}) {
  const color = getPriorityColor(priority);
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 text-[12px] font-medium tabular-nums"
      style={{
        borderColor: `${color}55`,
        backgroundColor: `${color}14`,
        color,
      }}
    >
      <span className="h-2 w-2 rounded-sm" style={{ backgroundColor: color }} />
      <span>{priority}</span>
      {score !== undefined && (
        <span className="font-mono-tech">({score !== null ? score : 'N/A'})</span>
      )}
    </span>
  );
}

export function VerificationIndicator({
  status,
  isSimulated = true,
}: {
  status: ApplicabilityStatus;
  isSimulated?: boolean;
}) {
  const map: Record<ApplicabilityStatus, { color: string; icon: React.ReactNode }> = {
    POTENTIAL_MATCH: {
      color: '#F97316',
      icon: <AlertTriangle className="h-3.5 w-3.5" />,
    },
    NEEDS_VERIFICATION: {
      color: '#F59E0B',
      icon: <HelpCircle className="h-3.5 w-3.5" />,
    },
    PARTIAL_EVIDENCE: {
      color: '#A3A3A3',
      icon: <ShieldAlert className="h-3.5 w-3.5" />,
    },
    MITIGATED_BY_CONFIG: {
      color: '#22C55E',
      icon: <CheckCircle2 className="h-3.5 w-3.5" />,
    },
  };
  const cfg = map[status];
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 text-[12px] font-medium"
      style={{
        borderColor: `${cfg.color}44`,
        backgroundColor: `${cfg.color}14`,
        color: cfg.color,
      }}
      title={isSimulated ? 'Correlated from simulated endpoint observation' : undefined}
    >
      {cfg.icon}
      {formatApplicabilityStatus(status)}
    </span>
  );
}

export function ConfigResultIndicator({ result }: { result: ConfigCheckResult }) {
  const color = getConfigResultColor(result);
  const icon =
    result === 'PASS' ? (
      <CheckCircle2 className="h-3.5 w-3.5" />
    ) : result === 'FAIL' ? (
      <ShieldAlert className="h-3.5 w-3.5" />
    ) : result === 'UNKNOWN' ? (
      <HelpCircle className="h-3.5 w-3.5" />
    ) : (
      <MinusCircle className="h-3.5 w-3.5" />
    );

  const label =
    result === 'PASS'
      ? 'Passed'
      : result === 'FAIL'
        ? 'Failed'
        : result === 'UNKNOWN'
          ? 'Unknown'
          : 'Not Applicable';

  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 text-[12px] font-medium"
      style={{
        borderColor: `${color}55`,
        backgroundColor: `${color}15`,
        color,
      }}
    >
      {icon}
      {label}
    </span>
  );
}

export function CollectionStatusIndicator({ status }: { status: CollectionStatus }) {
  const color =
    status === 'Complete'
      ? '#22C55E'
      : status === 'Partial'
        ? '#F59E0B'
        : status === 'Stale'
          ? '#EF4444'
          : '#858585';
  return (
    <span className="inline-flex items-center gap-2 text-[13px] text-[#A3A3A3]">
      <span className="h-2 w-2 rounded-full" style={{ backgroundColor: color }} />
      {status}
    </span>
  );
}

export function DataSourceIndicator({
  label = 'Synthetic Simulator',
  compact = false,
  variant = 'info',
  title = 'Connected to RED TEAM RECON backend API using simulated endpoint telemetry.',
}: {
  label?: string;
  compact?: boolean;
  variant?: 'info' | 'success' | 'warning' | 'danger';
  title?: string;
}) {
  const styleMap = {
    info: 'border-[#303030] bg-[#1C1C1C] text-[#D4D4D4]',
    success: 'border-[#22C55E]/40 bg-[#22C55E]/10 text-[#86EFAC]',
    warning: 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]',
    danger: 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]',
  };
  const iconColor =
    variant === 'success'
      ? 'text-[#22C55E]'
      : variant === 'warning'
        ? 'text-[#F59E0B]'
        : variant === 'danger'
          ? 'text-[#EF4444]'
          : 'text-[#A3A3A3]';

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-[6px] border px-2.5 py-1 text-[12px] font-medium whitespace-nowrap',
        styleMap[variant],
        compact && 'px-2 py-0.5 text-[12px]',
      )}
      title={title}
    >
      <Database className={cn('h-3.5 w-3.5 shrink-0', iconColor)} />
      <span>{label}</span>
    </span>
  );
}

export function TechnicalValue({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span className={cn('font-mono-tech text-[13px] text-[#F5F5F5]', className)}>{children}</span>
  );
}

export function AssetLink({
  assetId,
  hostname,
  subtext,
}: {
  assetId: string;
  hostname: string;
  subtext?: string;
}) {
  return (
    <Link
      to={`/assets/${assetId}`}
      className="group inline-flex max-w-full min-w-0 flex-col text-left hover:underline"
    >
      <span className="break-words font-mono-tech text-[13px] font-medium text-[#FF6666] group-hover:text-[#FFFFFF]">
        {hostname}
      </span>
      {subtext && (
        <span className="break-words font-mono-tech text-[12px] text-[#858585]">{subtext}</span>
      )}
    </Link>
  );
}

export function EvidencePanel({
  title = 'Observation Evidence',
  source,
  timestamp,
  schemaVersion,
  items,
  rawExcerpt,
  disclaimer = 'Synthetic simulator observation persisted in the RED TEAM RECON backend.',
}: {
  title?: string;
  source: string;
  timestamp: string;
  schemaVersion?: string;
  items?: Array<{ label: string; value: string }>;
  rawExcerpt?: unknown;
  disclaimer?: string;
}) {
  return (
    <div className="rounded-[10px] border border-[#303030] bg-[#111111] p-5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-[#303030] pb-3">
        <span className="text-[16px] font-semibold text-[#F5F5F5]">{title}</span>
        <span className="font-mono-tech text-[12px] text-[#858585]">
          {schemaVersion ?? 'rtr.observation.v2'}
        </span>
      </div>
      <div className="mb-3 grid grid-cols-1 gap-3 text-[14px] sm:grid-cols-2">
        <div>
          <span className="text-[#858585]">Source: </span>
          <span className="text-[#F5F5F5]">{source}</span>
        </div>
        <div>
          <span className="text-[#858585]">Observed: </span>
          <span className="font-mono-tech text-[13px] text-[#F5F5F5]">{timestamp}</span>
        </div>
      </div>
      {items && items.length > 0 && (
        <div className="mb-3 space-y-2 border-t border-[#303030] pt-3">
          {items.map((item) => (
            <div key={item.label} className="flex justify-between gap-4 text-[14px]">
              <span className="text-[#A3A3A3]">{item.label}</span>
              <span className="font-mono-tech text-[13px] text-right text-[#F5F5F5]">
                {item.value}
              </span>
            </div>
          ))}
        </div>
      )}
      {rawExcerpt !== undefined && (
        <pre className="mt-3 max-h-64 overflow-auto rounded-[8px] border border-[#303030] bg-[#090909] p-4 font-mono-tech text-[13px] text-[#A3A3A3]">
          {JSON.stringify(rawExcerpt, null, 2)}
        </pre>
      )}
      <p className="mt-3 text-[12px] text-[#858585]">{disclaimer}</p>
    </div>
  );
}
