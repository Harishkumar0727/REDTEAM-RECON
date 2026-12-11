import type {
  ApplicabilityStatus,
  BusinessCriticality,
  ChangeState,
  CollectionStatus,
  ConfigCheckResult,
  DeviceType,
  PriorityBand,
  SeverityLevel,
} from '@/types/domain';

export function formatUtcTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatShortDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

export function getSeverityColor(severity: SeverityLevel): string {
  switch (severity) {
    case 'CRITICAL':
      return '#DC2626';
    case 'HIGH':
      return '#EF4444';
    case 'MEDIUM':
      return '#F59E0B';
    case 'LOW':
      return '#858585';
    case 'INFO':
      return '#A3A3A3';
  }
}

export function getPriorityColor(priority: PriorityBand): string {
  switch (priority) {
    case 'Critical':
      return '#DC2626';
    case 'High':
      return '#EF4444';
    case 'Medium':
      return '#F59E0B';
    case 'Low':
      return '#858585';
    case 'Insufficient Evidence':
    case 'Not Assessed':
    case 'Unassessed':
      return '#737373';
  }
}

export function getConfigResultColor(result: ConfigCheckResult): string {
  switch (result) {
    case 'PASS':
      return '#22C55E';
    case 'FAIL':
      return '#EF4444';
    case 'UNKNOWN':
      return '#737373';
    case 'NOT_APPLICABLE':
      return '#858585';
  }
}

export function formatDeviceType(type: DeviceType): string {
  return type === 'NetworkDevice' ? 'Network Device' : type;
}

export function formatApplicabilityStatus(status: ApplicabilityStatus): string {
  switch (status) {
    case 'POTENTIAL_MATCH':
      return 'Potential Match';
    case 'NEEDS_VERIFICATION':
      return 'Needs Verification';
    case 'PARTIAL_EVIDENCE':
      return 'Partial Evidence';
    case 'MITIGATED_BY_CONFIG':
      return 'Mitigated by Config';
  }
}

export function formatChangeState(state: ChangeState): string {
  switch (state) {
    case 'NEWLY_OBSERVED':
      return 'Newly Observed';
    case 'CHANGED':
      return 'Changed';
    case 'REMOVED':
      return 'Removed (Confirmed)';
    case 'NOT_OBSERVED':
      return 'Not Observed';
    case 'UNKNOWN':
      return 'Unknown';
  }
}

export function scoreToPriorityBand(score: number | null): PriorityBand {
  if (score === null) return 'Insufficient Evidence';
  if (score >= 85) return 'Critical';
  if (score >= 70) return 'High';
  if (score >= 40) return 'Medium';
  return 'Low';
}

export function criticalityOrder(c: BusinessCriticality): number {
  switch (c) {
    case 'Critical':
      return 4;
    case 'High':
      return 3;
    case 'Medium':
      return 2;
    case 'Low':
      return 1;
  }
}

export function severityOrder(s: SeverityLevel): number {
  switch (s) {
    case 'CRITICAL':
      return 5;
    case 'HIGH':
      return 4;
    case 'MEDIUM':
      return 3;
    case 'LOW':
      return 2;
    case 'INFO':
      return 1;
  }
}

export function priorityOrder(p: PriorityBand): number {
  switch (p) {
    case 'Critical':
      return 4;
    case 'High':
      return 3;
    case 'Medium':
      return 2;
    case 'Low':
      return 1;
    case 'Insufficient Evidence':
    case 'Not Assessed':
    case 'Unassessed':
      return 0;
  }
}

export function collectionStatusLabel(status: CollectionStatus): string {
  return status;
}

export function cn(...inputs: Array<string | false | null | undefined>): string {
  return inputs.filter(Boolean).join(' ');
}
