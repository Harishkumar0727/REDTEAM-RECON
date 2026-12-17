import { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { Check, Copy, Database, RefreshCw, Terminal } from 'lucide-react';
import { useWorkspace } from '@/app/useWorkspace';
import { DataTable } from '@/components/tables/DataTable';
import { AssetLink, DataSourceIndicator } from '@/components/security/SecurityIndicators';
import {
  AwaitingIngestionPanel,
  CollapsibleSection,
  DetailDrawer,
  ErrorState,
  FilterToolbar,
  LoadingSkeleton,
  MetricPanel,
  PageHeader,
  SearchInput,
} from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import { NativeSelect } from '@/components/ui/input';
import {
  useAssessmentsQuery,
  useHealthQuery,
  useIngestionSubmissionsQuery,
  useReprocessSubmissionMutation,
  useSimulatorConfigQuery,
  useUpdateSimulatorConfigMutation,
} from '@/hooks/useReconQueries';
import type { IngestionSubmission } from '@/types/domain';
import { formatUtcTimestamp } from '@/utils/formatters';

function StatusBadge({ value }: { value: string }) {
  const lower = value.toLowerCase();
  const style =
    lower === 'completed' || lower === 'accepted' || lower === 'validated'
      ? 'border-[#22C55E]/40 bg-[#22C55E]/10 text-[#4ADE80]'
      : lower === 'rejected' || lower === 'failed'
        ? 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]'
        : 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]';

  return (
    <span
      className={`inline-flex items-center rounded-[4px] border px-2 py-0.5 text-[12px] font-medium ${style}`}
    >
      {value}
    </span>
  );
}

export function DataSourcesPage() {
  const { assessmentId } = useWorkspace();
  const submissionsQuery = useIngestionSubmissionsQuery(assessmentId);
  const healthQuery = useHealthQuery();
  const assessmentsQuery = useAssessmentsQuery();
  const simConfigQuery = useSimulatorConfigQuery();
  const updateSimConfigMut = useUpdateSimulatorConfigMutation();
  const reprocessMut = useReprocessSubmissionMutation();
  const [search, setSearch] = useState('');
  const [selectedSubmission, setSelectedSubmission] = useState<IngestionSubmission | null>(null);
  const [reprocessFeedback, setReprocessFeedback] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const copyCommand = (cmd: string) => {
    void navigator.clipboard?.writeText(cmd).then(() => {
      setCopiedCmd(cmd);
      window.setTimeout(() => setCopiedCmd(null), 1800);
    });
  };

  const submissions = useMemo(() => submissionsQuery.data?.data ?? [], [submissionsQuery.data]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return submissions;
    return submissions.filter(
      (s) =>
        s.submissionId.toLowerCase().includes(q) ||
        (s.agentId ?? '').toLowerCase().includes(q) ||
        s.hostname.toLowerCase().includes(q),
    );
  }, [submissions, search]);

  if (submissionsQuery.isLoading) return <LoadingSkeleton rows={6} />;

  if (submissionsQuery.isError) {
    return (
      <ErrorState
        title="Backend Unavailable"
        description={
          (submissionsQuery.error as Error | undefined)?.message ??
          'Failed to load ingestion submissions from backend API.'
        }
        onRetry={() => void submissionsQuery.refetch()}
      />
    );
  }

  const totalSubmissions = submissions.length;
  const completedCount = submissions.filter(
    (s) =>
      ['accepted', 'validated'].includes(s.ingestionStatus.toLowerCase()) &&
      ['completed', 'partially_completed'].includes(s.analysisStatus.toLowerCase()),
  ).length;
  const failedCount = submissions.filter(
    (s) =>
      s.ingestionStatus.toLowerCase() === 'rejected' ||
      s.analysisStatus.toLowerCase() === 'failed',
  ).length;
  const persistedAssets = healthQuery.data?.data?.assetCount ?? 0;

  const columns: Array<ColumnDef<IngestionSubmission, unknown>> = [
    {
      accessorKey: 'submissionId',
      header: 'Submission ID',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] font-medium text-[#E5E7EB]">
          {row.original.submissionId}
        </span>
      ),
    },
    {
      accessorKey: 'agentId',
      header: 'Simulator Agent',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
          {row.original.agentId ?? 'N/A'}
        </span>
      ),
    },
    {
      accessorKey: 'hostname',
      header: 'Endpoint',
      cell: ({ row }) =>
        row.original.assetId ? (
          <AssetLink
            assetId={row.original.assetId}
            hostname={row.original.hostname}
            subtext={row.original.assetId}
          />
        ) : (
          <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
            {row.original.hostname}
          </span>
        ),
    },
    {
      accessorKey: 'schemaVersion',
      header: 'Schema',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#A3A3A3]">
          {row.original.schemaVersion}
        </span>
      ),
    },
    {
      accessorKey: 'ingestionStatus',
      header: 'Validation',
      cell: ({ row }) => <StatusBadge value={row.original.ingestionStatus} />,
    },
    {
      accessorKey: 'analysisStatus',
      header: 'Analysis Status',
      cell: ({ row }) => <StatusBadge value={row.original.analysisStatus} />,
    },
    {
      accessorKey: 'receivedAt',
      header: 'Received (UTC)',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#858585]">
          {formatUtcTimestamp(row.original.receivedAt)}
        </span>
      ),
    },
  ];

  const simCommand = 'python simulate_agent.py';
  const resetCommand = 'python reset_demo.py';
  const simConfig = simConfigQuery.data?.data;
  const activeAssessments = (assessmentsQuery.data?.data ?? []).filter(
    (a) => a.status !== 'Archived',
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Data Sources"
        meta={<DataSourceIndicator compact label="POST /api/v1/ingest" variant="info" />}
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void submissionsQuery.refetch()}
            disabled={submissionsQuery.isFetching}
          >
            <RefreshCw
              className={`h-4 w-4 ${submissionsQuery.isFetching ? 'animate-spin' : ''}`}
            />
            Refresh
          </Button>
        }
      />

      {/* Metrics Summary */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricPanel label="Persisted Endpoints" value={persistedAssets} />
        <MetricPanel label="Submissions Logged" value={totalSubmissions} />
        <MetricPanel label="Analyzed Successfully" value={completedCount} accentColor="#22C55E" />
        <MetricPanel
          label="Rejected / Failed"
          value={failedCount}
          accentColor={failedCount > 0 ? '#EF4444' : undefined}
        />
      </div>

      {/* Collapsible Simulator Setup */}
      <CollapsibleSection
        title="Simulator Setup"
        summary={`Target: ${simConfig?.targetAssessmentId ?? assessmentId}`}
        defaultOpen={submissions.length === 0}
      >
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-[8px] border border-[#2C2C30] bg-[#111111] p-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-[14px] font-semibold text-[#FFFFFF]">
                <Terminal className="h-4 w-4 text-[#FF2E2E]" />
                Target Assessment
              </div>
              <p className="text-[13px] text-[#858585]">
                Invocations of <code className="font-mono-tech text-[#FF2E2E]">python simulate_agent.py</code>{' '}
                submit <code className="font-mono-tech">rtr.observation.v2</code> payloads with RFC 5737
                test IPs to this assessment.
              </p>
            </div>
            <NativeSelect
              aria-label="Simulator Target Assessment"
              value={simConfig?.targetAssessmentId ?? assessmentId}
              disabled={updateSimConfigMut.isPending || activeAssessments.length === 0}
              onChange={(e) => {
                const nextTarget = e.target.value;
                if (nextTarget) {
                  void updateSimConfigMut.mutateAsync({ targetAssessmentId: nextTarget });
                }
              }}
              className="w-full sm:w-[320px]"
            >
              {activeAssessments.length === 0 ? (
                <option value={simConfig?.targetAssessmentId ?? assessmentId}>
                  {simConfig?.targetAssessmentId ?? assessmentId}
                </option>
              ) : (
                activeAssessments.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.id} · {a.name}
                  </option>
                ))
              )}
            </NativeSelect>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-[8px] border border-[#2C2C30] bg-[#090909] p-4">
              <div className="mb-2 flex items-center justify-between gap-2">
                <span className="text-[12px] font-semibold uppercase tracking-wide text-[#858585]">
                  Ingest Synthetic Endpoint
                </span>
                <button
                  type="button"
                  onClick={() => copyCommand(simCommand)}
                  className="inline-flex items-center gap-1.5 rounded-[6px] border border-[#2C2C30] bg-[#151515] px-2.5 py-1 text-[12px] text-[#FFFFFF] hover:border-[#FF2E2E]/60 hover:bg-[#242424]"
                >
                  {copiedCmd === simCommand ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-[#22C55E]" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5 text-[#858585]" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="overflow-x-auto font-mono-tech text-[13px] text-[#FF2E2E]">
                {simCommand}
              </pre>
            </div>

            <div className="rounded-[8px] border border-[#2C2C30] bg-[#090909] p-4">
              <div className="mb-2 flex items-center justify-between gap-2">
                <span className="text-[12px] font-semibold uppercase tracking-wide text-[#858585]">
                  Reset Database (Optional)
                </span>
                <button
                  type="button"
                  onClick={() => copyCommand(resetCommand)}
                  className="inline-flex items-center gap-1.5 rounded-[6px] border border-[#2C2C30] bg-[#151515] px-2.5 py-1 text-[12px] text-[#FFFFFF] hover:border-[#FF2E2E]/60 hover:bg-[#242424]"
                >
                  {copiedCmd === resetCommand ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-[#22C55E]" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5 text-[#858585]" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="overflow-x-auto font-mono-tech text-[13px] text-[#A3A3A3]">
                {resetCommand}
              </pre>
            </div>
          </div>
        </div>
      </CollapsibleSection>

      {/* Ingestion Submissions Table */}
      <section className="space-y-3">
        <div className="flex items-center gap-2">
          <Database className="h-5 w-5 text-[#FF2E2E]" />
          <h2 className="text-[18px] font-semibold text-[#FFFFFF]">Ingestion History</h2>
        </div>

        {submissions.length === 0 ? (
          <AwaitingIngestionPanel contextLabel="Data Sources" />
        ) : (
          <>
            <FilterToolbar>
              <SearchInput
                value={search}
                onChange={setSearch}
                placeholder="Filter submissions by ID, agent, or hostname..."
                className="w-80"
              />
            </FilterToolbar>
            <DataTable
              data={filtered}
              columns={columns}
              onRowClick={(row) => setSelectedSubmission(row)}
              emptyMessage="No ingestion submissions matched the current search filter."
            />
          </>
        )}
      </section>

      <DetailDrawer
        open={Boolean(selectedSubmission)}
        onClose={() => setSelectedSubmission(null)}
        title={
          selectedSubmission
            ? `Submission ${selectedSubmission.submissionId}`
            : 'Submission Details'
        }
        subtitle={
          selectedSubmission
            ? `${selectedSubmission.hostname} (${selectedSubmission.agentId ?? 'Simulator'})`
            : undefined
        }
      >
        {selectedSubmission && (
          <div className="space-y-4 text-[14px]">
            <div className="grid grid-cols-2 gap-3 rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
              <div>
                <div className="text-[12px] text-[#858585]">Assessment</div>
                <div className="font-mono-tech text-[#FFFFFF]">
                  {selectedSubmission.assessmentId}
                </div>
              </div>
              <div>
                <div className="text-[12px] text-[#858585]">Schema Version</div>
                <div className="font-mono-tech text-[#FFFFFF]">
                  {selectedSubmission.schemaVersion}
                </div>
              </div>
              <div>
                <div className="text-[12px] text-[#858585]">Validation Status</div>
                <div className="mt-1">
                  <StatusBadge value={selectedSubmission.ingestionStatus} />
                </div>
              </div>
              <div>
                <div className="text-[12px] text-[#858585]">Analysis Status</div>
                <div className="mt-1">
                  <StatusBadge value={selectedSubmission.analysisStatus} />
                </div>
              </div>
              <div>
                <div className="text-[12px] text-[#858585]">Accepted Observations</div>
                <div className="font-mono-tech text-[#FFFFFF]">
                  {selectedSubmission.acceptedObservations}
                </div>
              </div>
              <div>
                <div className="text-[12px] text-[#858585]">Rejected Observations</div>
                <div className="font-mono-tech text-[#FFFFFF]">
                  {selectedSubmission.rejectedObservations}
                </div>
              </div>
              <div>
                <div className="text-[12px] text-[#858585]">Intelligence Policy</div>
                <div className="font-mono-tech text-[#FFFFFF]">
                  {selectedSubmission.analysisPolicyVersion ?? 'rtr.intelligence.v2.0'}
                </div>
              </div>
              <div>
                <div className="text-[12px] text-[#858585]">Analyzed (UTC)</div>
                <div className="font-mono-tech text-[12px] text-[#A3A3A3]">
                  {selectedSubmission.analyzedAt
                    ? formatUtcTimestamp(selectedSubmission.analyzedAt)
                    : 'Pending'}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
              <div>
                <div className="text-[13px] font-semibold text-[#FFFFFF]">
                  Deterministic Reprocessing
                </div>
                <div className="text-[12px] text-[#858585]">
                  Re-run Recon Intelligence rules safely using persisted raw telemetry.
                </div>
              </div>
              <Button
                size="sm"
                variant="secondary"
                disabled={reprocessMut.isPending}
                onClick={() => {
                  setReprocessFeedback(null);
                  reprocessMut.mutate(selectedSubmission.submissionId, {
                    onSuccess: (res) => {
                      const statusText = String(res.data.analysisStatus ?? 'COMPLETED');
                      setSelectedSubmission((prev) =>
                        prev ? { ...prev, analysisStatus: statusText } : prev,
                      );
                      setReprocessFeedback(`Reprocessed successfully (${statusText}).`);
                    },
                    onError: (err) => {
                      setReprocessFeedback(
                        err instanceof Error ? err.message : 'Reprocess request failed.',
                      );
                    },
                  });
                }}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${reprocessMut.isPending ? 'animate-spin' : ''}`} />
                {reprocessMut.isPending ? 'Reprocessing...' : 'Reprocess Submission'}
              </Button>
            </div>
            {reprocessFeedback && (
              <div className="rounded-[6px] border border-[#22C55E]/40 bg-[#22C55E]/10 px-3.5 py-2.5 text-[12px] text-[#4ADE80]">
                {reprocessFeedback}
              </div>
            )}

            {selectedSubmission.assetId && (
              <div className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
                <div className="mb-1 text-[12px] text-[#858585]">Correlated Asset</div>
                <AssetLink
                  assetId={selectedSubmission.assetId}
                  hostname={selectedSubmission.hostname}
                  subtext={selectedSubmission.assetId}
                />
              </div>
            )}

            {selectedSubmission.validationErrors.length > 0 && (
              <div className="rounded-[8px] border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-4">
                <div className="mb-1 text-[12px] font-semibold text-[#FCD34D]">
                  Validation Notes
                </div>
                <ul className="list-disc space-y-1 pl-4 font-mono-tech text-[12px] text-[#FCD34D]">
                  {selectedSubmission.validationErrors.map((err, i) => (
                    <li key={i}>{err}</li>
                  ))}
                </ul>
              </div>
            )}

            {selectedSubmission.errorMessage && (
              <div className="rounded-[6px] border border-[#EF4444]/40 bg-[#EF4444]/10 p-4">
                <div className="mb-1 text-[12px] font-semibold text-[#FCA5A5]">Error Message</div>
                <p className="font-mono-tech text-[13px] text-[#FCA5A5]">
                  {selectedSubmission.errorMessage}
                </p>
              </div>
            )}
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
