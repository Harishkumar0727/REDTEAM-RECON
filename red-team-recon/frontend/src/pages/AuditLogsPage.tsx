import { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { RefreshCw } from 'lucide-react';
import { useWorkspace } from '@/app/useWorkspace';
import { DataTable } from '@/components/tables/DataTable';
import { DataSourceIndicator } from '@/components/security/SecurityIndicators';
import {
  DetailDrawer,
  ErrorState,
  FilterToolbar,
  LoadingSkeleton,
  PageHeader,
  SearchInput,
} from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import { NativeSelect } from '@/components/ui/input';
import { useAuditLogsQuery, useAuditVerifyQuery, useRotateSigningKeyMutation } from '@/hooks/useReconQueries';
import type { AuditEvent } from '@/types/domain';
import { formatUtcTimestamp } from '@/utils/formatters';

export function AuditLogsPage() {
  const { assessmentId } = useWorkspace();
  const logsQuery = useAuditLogsQuery(assessmentId);
  const verifyQuery = useAuditVerifyQuery();
  const rotateKeyMut = useRotateSigningKeyMutation();
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [resultFilter, setResultFilter] = useState('ALL');
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);

  const events = useMemo(() => logsQuery.data?.data ?? [], [logsQuery.data]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((e) => {
      if (typeFilter !== 'ALL' && e.eventType !== typeFilter) return false;
      if (resultFilter !== 'ALL' && e.result !== resultFilter) return false;
      if (!q) return true;
      return (
        e.eventType.toLowerCase().includes(q) ||
        e.actor.toLowerCase().includes(q) ||
        e.details.toLowerCase().includes(q) ||
        e.assessmentId.toLowerCase().includes(q)
      );
    });
  }, [events, search, typeFilter, resultFilter]);

  const columns: ColumnDef<AuditEvent, unknown>[] = [
    {
      accessorKey: 'timestamp',
      header: 'Timestamp',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#A3A3A3]">
          {formatUtcTimestamp(row.original.timestamp)}
        </span>
      ),
    },
    {
      accessorKey: 'eventType',
      header: 'Event Type',
      cell: ({ row }) => {
        const negative = row.original.result !== 'Success' && row.original.result !== 'Warning';
        return (
          <span
            className={`rounded-[6px] border px-2 py-0.5 font-mono-tech text-[12px] ${
              negative
                ? 'border-[#EF4444]/45 bg-[#EF4444]/10 text-[#FCA5A5]'
                : 'border-[#2C2C30] bg-[#111111] text-[#E5E5E5]'
            }`}
          >
            {row.original.eventType}
          </span>
        );
      },
    },
    {
      accessorKey: 'actor',
      header: 'Actor',
      cell: ({ row }) => <span className="text-[14px] text-[#FFFFFF]">{row.original.actor}</span>,
    },
    {
      accessorKey: 'assessmentId',
      header: 'Assessment',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#A3A3A3]">{row.original.assessmentId}</span>
      ),
    },
    {
      accessorKey: 'result',
      header: 'Result',
      cell: ({ row }) => {
        const res = row.original.result;
        const badgeCls =
          res === 'Success'
            ? 'border-[#22C55E]/40 bg-[#22C55E]/10 text-[#4ADE80]'
            : res === 'Warning'
              ? 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]'
              : 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]';
        return (
          <span
            className={`inline-flex items-center rounded-[4px] border px-2 py-0.5 text-[12px] font-medium ${badgeCls}`}
          >
            {res}
          </span>
        );
      },
    },
    {
      accessorKey: 'details',
      header: 'Event Details',
      cell: ({ row }) => (
        <span
          className="block max-w-[240px] truncate text-[14px] text-[#A3A3A3]"
          title={row.original.details}
        >
          {row.original.details}
        </span>
      ),
    },
  ];

  if (logsQuery.isLoading) return <LoadingSkeleton rows={6} />;

  if (logsQuery.isError) {
    return (
      <ErrorState
        title="Backend Unavailable"
        description={
          (logsQuery.error as Error | undefined)?.message ??
          'Failed to load audit events from backend API.'
        }
        onRetry={() => void logsQuery.refetch()}
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Audit Logs"
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <DataSourceIndicator compact label="Backend Audit Trail" variant="info" />
            {verifyQuery.data?.data && (
              <span
                className={`rounded border px-2 py-0.5 font-mono-tech text-[11px] ${
                  verifyQuery.data.data.valid
                    ? 'border-[#22C55E]/40 bg-[#22C55E]/10 text-[#4ADE80]'
                    : 'border-[#EF4444]/40 bg-[#EF4444]/15 text-[#FCA5A5]'
                }`}
              >
                {verifyQuery.data.data.valid
                  ? `Chain Verified (${verifyQuery.data.data.chainedEventCount} chained)`
                  : `TAMPER DETECTED (${verifyQuery.data.data.tamperedEventIds.length})`}
              </span>
            )}
          </div>
        }
        actions={
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => rotateKeyMut.mutate()}
              disabled={rotateKeyMut.isPending}
            >
              Rotate Signing Key
            </Button>
            <Button variant="secondary" size="sm" onClick={() => void verifyQuery.refetch()}>
              Verify Chain
            </Button>
            <Button variant="secondary" size="sm" onClick={() => void logsQuery.refetch()}>
              <RefreshCw className="h-4 w-4" />
              Refresh
            </Button>
          </div>
        }
      />

      <FilterToolbar>
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search event type, actor, or details..."
          className="w-72"
        />
        <NativeSelect
          aria-label="Filter by event type"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
        >
          <option value="ALL">All Event Types</option>
          <option value="INGESTION_ACCEPTED">INGESTION_ACCEPTED</option>
          <option value="INGESTION_REJECTED">INGESTION_REJECTED</option>
          <option value="ASSET_CREATED">ASSET_CREATED</option>
          <option value="ASSET_UPDATED">ASSET_UPDATED</option>
          <option value="ANALYSIS_COMPLETED">ANALYSIS_COMPLETED</option>
          <option value="ASSESSMENT_CREATED">ASSESSMENT_CREATED</option>
          <option value="ASSESSMENT_UPDATED">ASSESSMENT_UPDATED</option>
          <option value="ASSESSMENT_ARCHIVED">ASSESSMENT_ARCHIVED</option>
          <option value="REPORT_GENERATED">REPORT_GENERATED</option>
          <option value="EXPORT_DOWNLOADED">EXPORT_DOWNLOADED</option>
          <option value="SETTINGS_UPDATED">SETTINGS_UPDATED</option>
        </NativeSelect>
        <NativeSelect
          aria-label="Filter by result"
          value={resultFilter}
          onChange={(e) => setResultFilter(e.target.value)}
        >
          <option value="ALL">All Results</option>
          <option value="Success">Success</option>
          <option value="Warning">Warning</option>
          <option value="Blocked">Blocked</option>
        </NativeSelect>
      </FilterToolbar>

      <DataTable
        data={filtered}
        columns={columns}
        pageSize={12}
        initialColumnVisibility={{ actor: false }}
        onRowClick={(ev) => setSelectedEvent(ev)}
      />

      <DetailDrawer
        open={selectedEvent !== null}
        onClose={() => setSelectedEvent(null)}
        title={selectedEvent?.eventType ?? ''}
        subtitle={selectedEvent ? formatUtcTimestamp(selectedEvent.timestamp) : ''}
        widthClass="max-w-[500px]"
      >
        {selectedEvent && (
          <div className="space-y-4 text-[14px]">
            <div className="space-y-2.5 rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
              <div className="flex justify-between">
                <span className="text-[#858585]">Event ID</span>
                <span className="font-mono-tech text-[13px]">{selectedEvent.id}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#858585]">Actor</span>
                <span>{selectedEvent.actor}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#858585]">Assessment</span>
                <span className="font-mono-tech text-[13px]">{selectedEvent.assessmentId}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#858585]">Result</span>
                <span
                  className={
                    selectedEvent.result === 'Success'
                      ? 'font-semibold text-[#22C55E]'
                      : selectedEvent.result === 'Warning'
                        ? 'font-semibold text-[#F59E0B]'
                        : 'font-semibold text-[#EF4444]'
                  }
                >
                  {selectedEvent.result}
                </span>
              </div>
            </div>
            <div className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
              <div className="mb-1.5 font-semibold text-[#FFFFFF]">Event Details</div>
              <p className="leading-relaxed text-[#A3A3A3]">{selectedEvent.details}</p>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
