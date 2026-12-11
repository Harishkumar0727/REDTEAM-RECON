import React, { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { ArrowRight, Cpu, Database, Lock, RefreshCw, Server, Terminal } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useWorkspace } from '@/app/useWorkspace';
import { DataTable } from '@/components/tables/DataTable';
import { AssetLink, DataSourceIndicator } from '@/components/security/SecurityIndicators';
import {
  AwaitingIngestionPanel,
  CollapsibleSection,
  ErrorState,
  FilterToolbar,
  LoadingSkeleton,
  MetricPanel,
  PageHeader,
  SearchInput,
} from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import { useAgentsQuery } from '@/hooks/useReconQueries';
import type { SimulatedAgent } from '@/types/domain';
import { formatUtcTimestamp } from '@/utils/formatters';

export function AgentManagementPage() {
  const navigate = useNavigate();
  const { assessmentId } = useWorkspace();
  const agentsQuery = useAgentsQuery(assessmentId);
  const [search, setSearch] = useState('');

  const pipeline = [
    {
      title: 'Simulator CLI',
      subtitle: 'python simulate_agent.py',
      detail: 'Generates one synthetic endpoint observation per execution (no host scanning).',
      icon: Terminal,
    },
    {
      title: 'Ingestion API',
      subtitle: 'POST /api/v1/ingest',
      detail: 'Bearer token check, Pydantic v2 validation, scope check, idempotent tracking.',
      icon: Lock,
    },
    {
      title: 'SQLite Store',
      subtitle: 'Normalized Telemetry DB',
      detail: 'Persists asset records, snapshots, OS/hardware/software/services, and audit logs.',
      icon: Database,
    },
    {
      title: 'Recon Engine',
      subtitle: 'Deterministic Intelligence',
      detail: 'Correlates CVEs, config policy rules, topology edges, and 40/25/20/15 risk scores.',
      icon: Cpu,
    },
    {
      title: 'Analyst UI',
      subtitle: 'Auto-Refresh (~3s Poll)',
      detail: 'Monitors /api/v1/ingestion/status and updates workspace views automatically.',
      icon: Server,
    },
  ];

  const columns: Array<ColumnDef<SimulatedAgent, unknown>> = [
    {
      accessorKey: 'displayId',
      header: 'Agent Identity',
      cell: ({ row }) => {
        const isSynth = row.original.isSynthetic !== false;
        return (
          <div className="flex items-center gap-2">
            <span className="font-mono-tech text-[13px] font-medium text-[#D4D4D4]">
              {row.original.displayId}
            </span>
            <DataSourceIndicator
              compact
              label={isSynth ? 'Synthetic' : 'Real Agent'}
              variant={isSynth ? 'info' : 'success'}
            />
          </div>
        );
      },
    },
    {
      accessorKey: 'hostname',
      header: 'Endpoint Asset',
      cell: ({ row }) =>
        row.original.assetId ? (
          <AssetLink
            assetId={row.original.assetId}
            hostname={row.original.hostname}
            subtext={row.original.assetId}
          />
        ) : (
          <span className="font-mono-tech text-[13px] text-[#F5F5F5]">
            {row.original.hostname}
          </span>
        ),
    },
    {
      accessorKey: 'osName',
      header: 'Operating System',
      cell: ({ row }) => (
        <span className="text-[14px] text-[#A3A3A3]">{row.original.osName}</span>
      ),
    },
    {
      accessorKey: 'dataSource',
      header: 'Telemetry Source',
      cell: ({ row }) => (
        <span className="text-[13px] text-[#A3A3A3]">{row.original.dataSource}</span>
      ),
    },
    {
      accessorKey: 'submissionCount',
      header: 'Submissions',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#F5F5F5]">
          {row.original.submissionCount}
        </span>
      ),
    },
    {
      accessorKey: 'lastIngestionStatus',
      header: 'Last Submission Status',
      cell: ({ row }) => {
        const status = row.original.lastIngestionStatus;
        const lower = status.toLowerCase();
        const ok = lower === 'accepted' || lower === 'completed' || lower === 'validated';
        const partial = lower === 'partially_completed';
        return (
          <span
            className={`inline-flex items-center rounded-[4px] border px-2 py-0.5 text-[12px] font-medium ${
              ok
                ? 'border-[#22C55E]/40 bg-[#22C55E]/10 text-[#86EFAC]'
                : partial
                  ? 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]'
                  : 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]'
            }`}
          >
            {status}
          </span>
        );
      },
    },
    {
      accessorKey: 'lastReceivedAt',
      header: 'Last Received (UTC)',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#858585]">
          {formatUtcTimestamp(row.original.lastReceivedAt)}
        </span>
      ),
    },
  ];

  const agents = useMemo(() => agentsQuery.data?.data ?? [], [agentsQuery.data]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return agents;
    return agents.filter(
      (a) =>
        a.displayId.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        a.osName.toLowerCase().includes(q),
    );
  }, [agents, search]);

  if (agentsQuery.isLoading) return <LoadingSkeleton rows={6} />;

  if (agentsQuery.isError) {
    return (
      <ErrorState
        title="Backend Unavailable"
        description={
          (agentsQuery.error as Error | undefined)?.message ??
          'Unable to load simulated agent records from backend API.'
        }
        onRetry={() => void agentsQuery.refetch()}
      />
    );
  }

  const totalSubmissions = agents.reduce((acc, a) => acc + a.submissionCount, 0);
  const realAgentsCount = agents.filter((a) => a.isSynthetic === false).length;
  const synthAgentsCount = agents.length - realAgentsCount;
  const headerBadge =
    realAgentsCount > 0 && synthAgentsCount > 0
      ? `${realAgentsCount} Real · ${synthAgentsCount} Synthetic`
      : realAgentsCount > 0
        ? 'Real Endpoint Agents'
        : 'Synthetic Agents';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Agent Management"
        meta={
          <DataSourceIndicator
            compact
            label={headerBadge}
            variant={realAgentsCount > 0 ? 'success' : 'info'}
          />
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void agentsQuery.refetch()}
            disabled={agentsQuery.isFetching}
          >
            <RefreshCw className={`h-4 w-4 ${agentsQuery.isFetching ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <MetricPanel label="Agent Identities" value={agents.length} />
        <MetricPanel label="Payloads Received" value={totalSubmissions} />
        <MetricPanel
          label="Accepted Submissions"
          value={
            agents.filter((a) => {
              const lower = a.lastIngestionStatus.toLowerCase();
              return lower === 'accepted' || lower === 'completed';
            }).length
          }
          accentColor="#22C55E"
        />
      </div>

      <CollapsibleSection
        title="Ingestion Communication Pipeline"
        summary="Simulator → Auth → Schema → SQLite"
      >
        <div className="flex flex-col items-stretch gap-3 lg:flex-row lg:items-center">
          {pipeline.map((step, idx) => {
            const Icon = step.icon;
            return (
              <React.Fragment key={step.title}>
                <div className="flex-1 rounded-[8px] border border-[#303030] bg-[#111111] p-4">
                  <div className="flex items-center gap-2">
                    <Icon className="h-5 w-5 text-[#EF4444]" />
                    <span className="text-[15px] font-semibold text-[#F5F5F5]">{step.title}</span>
                  </div>
                  <div className="mt-1 font-mono-tech text-[12px] text-[#FF6666]">
                    {step.subtitle}
                  </div>
                  <p className="mt-2 text-[13px] leading-relaxed text-[#A3A3A3]">{step.detail}</p>
                </div>
                {idx < pipeline.length - 1 && (
                  <ArrowRight className="mx-auto h-5 w-5 shrink-0 rotate-90 text-[#858585] lg:rotate-0" />
                )}
              </React.Fragment>
            );
          })}
        </div>
      </CollapsibleSection>

      <section className="space-y-3">
        <h2 className="text-[18px] font-semibold text-[#F5F5F5]">
          Registered Agents
        </h2>
        {agents.length === 0 ? (
          <AwaitingIngestionPanel
            contextLabel="Synthetic Agent Registry"
            onNavigateDataSources={() => navigate('/data-sources')}
          />
        ) : (
          <>
            <FilterToolbar>
              <SearchInput
                value={search}
                onChange={setSearch}
                placeholder="Search simulator agents by ID, hostname, or OS..."
                className="w-80"
              />
            </FilterToolbar>
            <DataTable
              data={filtered}
              columns={columns}
              emptyMessage="No simulator identities matched your search."
            />
          </>
        )}
      </section>
    </div>
  );
}
