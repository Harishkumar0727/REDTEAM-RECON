import { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { useWorkspace } from '@/app/useWorkspace';
import { DataTable } from '@/components/tables/DataTable';
import { AssetLink, DataSourceIndicator, SeverityIndicator } from '@/components/security/SecurityIndicators';
import {
  DetailDrawer,
  ErrorState,
  FilterToolbar,
  InfoHint,
  LoadingSkeleton,
  MetricPanel,
  PageHeader,
  SearchInput,
} from '@/components/security/SharedPrimitives';
import { NativeSelect } from '@/components/ui/input';
import {
  useRemediationSlaQuery,
  useRemediationTasksQuery,
  useTransitionRemediationMutation,
  useVerifyRemediationMutation,
} from '@/hooks/useReconQueries';
import type { RemediationTaskItem } from '@/types/domain';
import { formatUtcTimestamp } from '@/utils/formatters';

export function RemediationQueuePage() {
  const { assessmentId } = useWorkspace();
  const tasksQuery = useRemediationTasksQuery(assessmentId);
  const slaQuery = useRemediationSlaQuery(assessmentId);
  const transitionMut = useTransitionRemediationMutation(assessmentId);
  const verifyMut = useVerifyRemediationMutation(assessmentId);

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [selectedTask, setSelectedTask] = useState<RemediationTaskItem | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const tasks = useMemo(() => tasksQuery.data?.data ?? [], [tasksQuery.data]);
  const sla = slaQuery.data?.data;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return tasks.filter((t) => {
      if (statusFilter !== 'ALL' && t.status !== statusFilter) return false;
      if (!q) return true;
      return (
        t.title.toLowerCase().includes(q) ||
        t.assetHostname.toLowerCase().includes(q) ||
        t.owner.toLowerCase().includes(q) ||
        t.referenceOrRuleId.toLowerCase().includes(q)
      );
    });
  }, [tasks, search, statusFilter]);

  const columns: ColumnDef<RemediationTaskItem, unknown>[] = [
    {
      accessorKey: 'id',
      header: 'Task ID',
      cell: ({ row }) => <span className="font-mono-tech text-[12px] text-[#E5E7EB]">{row.original.id}</span>,
    },
    {
      accessorKey: 'title',
      header: 'Remediation Title',
      cell: ({ row }) => (
        <span className="block max-w-[240px] truncate font-medium text-[#FFFFFF]" title={row.original.title}>
          {row.original.title}
        </span>
      ),
    },
    {
      accessorKey: 'assetHostname',
      header: 'Asset',
      cell: ({ row }) => (
        <div onClick={(e) => e.stopPropagation()}>
          <AssetLink assetId={row.original.assetId} hostname={row.original.assetHostname} />
        </div>
      ),
    },
    {
      accessorKey: 'severity',
      header: 'Severity',
      cell: ({ row }) => <SeverityIndicator severity={row.original.severity} />,
    },
    {
      accessorKey: 'status',
      header: 'Workflow State',
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <span className="rounded border border-[#2C2C30] bg-[#111111] px-2 py-0.5 text-[12px] text-[#FFFFFF]">
            {row.original.status}
          </span>
          {row.original.isOverdue && (
            <span className="rounded border border-[#EF4444]/40 bg-[#EF4444]/15 px-1.5 py-0.5 text-[10px] font-medium text-[#FCA5A5]">
              OVERDUE
            </span>
          )}
        </div>
      ),
    },
    {
      accessorKey: 'owner',
      header: 'Owner',
      cell: ({ row }) => <span className="text-[13px] text-[#A3A3A3]">{row.original.owner}</span>,
    },
    {
      accessorKey: 'slaDueAt',
      header: 'SLA Due',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[12px] text-[#A3A3A3]">
          {formatUtcTimestamp(row.original.slaDueAt)}
        </span>
      ),
    },
  ];

  if (tasksQuery.isLoading) return <LoadingSkeleton rows={6} />;
  if (tasksQuery.isError) {
    return (
      <ErrorState
        description={(tasksQuery.error as Error).message}
        onRetry={() => void tasksQuery.refetch()}
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Remediation Queue & Verification"
        meta={
          <div className="flex items-center gap-2">
            <DataSourceIndicator compact label="Human-Approved Ops" />
            <InfoHint label="Zero autonomous execution">
              Remediation changes require human approval and can only close as Verified Resolved after
              fresh Complete endpoint telemetry confirms the finding passes.
            </InfoHint>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricPanel label="Open Tasks" value={sla?.openTasks ?? 0} />
        <MetricPanel label="Overdue SLA" value={sla?.overdueTasks ?? 0} accentColor="#EF4444" />
        <MetricPanel
          label="Verified Resolved"
          value={sla?.verifiedResolvedTasks ?? 0}
          accentColor="#22C55E"
        />
        <MetricPanel label="Outbox Events" value={sla?.outboxPendingEvents ?? 0} accentColor="#F59E0B" />
      </div>

      <FilterToolbar>
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search task, asset, rule/CVE, or owner..."
          className="w-72"
        />
        <NativeSelect
          aria-label="Filter by task status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="ALL">All States</option>
          <option value="Proposed">Proposed</option>
          <option value="Assigned">Assigned</option>
          <option value="In Progress">In Progress</option>
          <option value="Awaiting Verification">Awaiting Verification</option>
          <option value="Verified Resolved">Verified Resolved</option>
          <option value="Blocked">Blocked</option>
          <option value="Risk Accepted">Risk Accepted</option>
        </NativeSelect>
      </FilterToolbar>

      <DataTable
        data={filtered}
        columns={columns}
        pageSize={10}
        onRowClick={(t) => {
          setVerifyError(null);
          setSelectedTask(t);
        }}
      />

      <DetailDrawer
        open={selectedTask !== null}
        onClose={() => setSelectedTask(null)}
        title={selectedTask ? `${selectedTask.id} — ${selectedTask.title}` : ''}
        subtitle={selectedTask ? `${selectedTask.assetHostname} · Owner: ${selectedTask.owner}` : ''}
        widthClass="max-w-[560px]"
      >
        {selectedTask && (
          <div className="space-y-5 text-[14px]">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityIndicator severity={selectedTask.severity} />
              <span className="rounded border border-[#2C2C30] bg-[#111111] px-2.5 py-0.5 text-[12px] text-[#FFFFFF]">
                {selectedTask.status}
              </span>
              {selectedTask.verificationEvidenceId && (
                <span className="font-mono-tech text-[12px] text-[#FF2E2E]">
                  Verified Evidence: {selectedTask.verificationEvidenceId}
                </span>
              )}
            </div>

            <div className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4 text-[13px]">
              <div className="font-semibold text-[#FFFFFF]">Recommended Defensive Action</div>
              <p className="mt-1 text-[#A3A3A3]">{selectedTask.recommendedAction || 'Follow baseline remediation guidance.'}</p>
            </div>

            {verifyError && (
              <div className="rounded-[8px] border border-[#EF4444]/40 bg-[#7F1D1D]/40 p-3 text-[12px] text-[#FCA5A5]">
                {verifyError}
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              {selectedTask.status === 'Proposed' && (
                <button
                  type="button"
                  onClick={() =>
                    transitionMut.mutate(
                      { taskId: selectedTask.id, toStatus: 'Assigned', reason: 'Approved for assignment' },
                      { onSuccess: (r) => setSelectedTask(r.data) },
                    )
                  }
                  className="rounded-[8px] bg-[#FF2E2E] px-3 py-1.5 text-[12px] font-semibold text-[#090909] hover:bg-[#FF5252]"
                >
                  Approve & Assign
                </button>
              )}
              {selectedTask.status === 'Assigned' && (
                <button
                  type="button"
                  onClick={() =>
                    transitionMut.mutate(
                      { taskId: selectedTask.id, toStatus: 'In Progress' },
                      { onSuccess: (r) => setSelectedTask(r.data) },
                    )
                  }
                  className="rounded-[8px] bg-[#FF2E2E] px-3 py-1.5 text-[12px] font-semibold text-[#090909] hover:bg-[#FF5252]"
                >
                  Start Work (In Progress)
                </button>
              )}
              {selectedTask.status === 'In Progress' && (
                <button
                  type="button"
                  onClick={() =>
                    transitionMut.mutate(
                      { taskId: selectedTask.id, toStatus: 'Awaiting Verification' },
                      { onSuccess: (r) => setSelectedTask(r.data) },
                    )
                  }
                  className="rounded-[8px] bg-[#FF2E2E] px-3 py-1.5 text-[12px] font-semibold text-[#090909] hover:bg-[#FF5252]"
                >
                  Mark Ready for Verification
                </button>
              )}
              {selectedTask.status === 'Awaiting Verification' && (
                <button
                  type="button"
                  onClick={() =>
                    verifyMut.mutate(selectedTask.id, {
                      onSuccess: (r) => {
                        setVerifyError(null);
                        setSelectedTask(r.data);
                      },
                      onError: (err) => setVerifyError((err as Error).message),
                    })
                  }
                  className="rounded-[8px] border border-[#FF2E2E]/50 bg-[#240B0D] px-3 py-1.5 text-[12px] font-semibold text-[#FF2E2E] hover:bg-[#FF2E2E] hover:text-[#090909]"
                >
                  Verify Against Fresh Complete Telemetry
                </button>
              )}
            </div>

            <div>
              <h3 className="mb-2 text-[13px] font-semibold text-[#858585]">Immutable Transition Log</h3>
              <div className="space-y-2">
                {selectedTask.transitions.map((tr) => (
                  <div
                    key={tr.id}
                    className="rounded border border-[#2C2C30] bg-[#090909] p-3 text-[12px]"
                  >
                    <div className="flex justify-between">
                      <span className="font-medium text-[#FFFFFF]">
                        {tr.fromStatus ?? 'START'} → {tr.toStatus}
                      </span>
                      <span className="font-mono-tech text-[#858585]">{formatUtcTimestamp(tr.createdAt)}</span>
                    </div>
                    <div className="mt-1 text-[#A3A3A3]">
                      {tr.actor}: {tr.reason}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
