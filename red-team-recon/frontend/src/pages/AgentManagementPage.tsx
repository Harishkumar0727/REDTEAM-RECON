import React, { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import {
  ArrowRight,
  Copy,
  Cpu,
  Database,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { Link, useNavigate } from 'react-router-dom';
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  useAgentsQuery,
  useCreateEnrollmentTokenMutation,
  useFleetAgentsQuery,
} from '@/hooks/useReconQueries';
import type { EnrolledEndpointAgent, IssuedEnrollmentToken, SimulatedAgent } from '@/types/domain';
import { formatUtcTimestamp } from '@/utils/formatters';

function LivenessBadge({ status }: { status: string }) {
  const s = status.toLowerCase();
  const cls =
    s === 'online'
      ? 'border-[#22C55E]/40 bg-[#22C55E]/10 text-[#86EFAC]'
      : s === 'stale' || s === 'enrolled'
        ? 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]'
        : 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]';
  return (
    <span className={`inline-flex items-center rounded-[4px] border px-2 py-0.5 text-[12px] font-medium uppercase ${cls}`}>
      {status}
    </span>
  );
}

export function AgentManagementPage() {
  const navigate = useNavigate();
  const { assessmentId } = useWorkspace();
  const fleetQuery = useFleetAgentsQuery(assessmentId);
  const agentsQuery = useAgentsQuery(assessmentId);
  const issueTokenMut = useCreateEnrollmentTokenMutation();

  const [search, setSearch] = useState('');
  const [tokenDialogOpen, setTokenDialogOpen] = useState(false);
  const [ttlMinutes, setTtlMinutes] = useState('30');
  const [issuedToken, setIssuedToken] = useState<IssuedEnrollmentToken | null>(null);
  const [copied, setCopied] = useState(false);

  const pipeline = [
    {
      title: 'Endpoint / Simulator',
      subtitle: 'rtr-agent (v3 Ed25519) / simulator',
      detail: 'Read-only OS telemetry signed with per-device Ed25519 keys, or synthetic RFC 5737 test fixtures.',
      icon: Terminal,
    },
    {
      title: 'Secure Ingestion API',
      subtitle: 'POST /api/v1/agents/ingest',
      detail: 'Verifies Ed25519 signature, replay nonce, monotonic sequence, scope, and idempotency.',
      icon: Lock,
    },
    {
      title: 'Persistence Store',
      subtitle: 'Normalized Telemetry DB',
      detail: 'Persists immutable observations, device keys, heartbeats, and audit logs.',
      icon: Database,
    },
    {
      title: 'Recon Engine',
      subtitle: 'Deterministic Intelligence',
      detail: 'Correlates CVEs, config policies, topology edges, and explainable risk scores.',
      icon: Cpu,
    },
    {
      title: 'Analyst Workstation',
      subtitle: 'Auto-Refresh (~3s Poll)',
      detail: 'Separates heartbeat freshness from last telemetry observation timestamp.',
      icon: Server,
    },
  ];

  const fleetColumns: Array<ColumnDef<EnrolledEndpointAgent, unknown>> = [
    {
      accessorKey: 'displayId',
      header: 'Enrolled Agent',
      cell: ({ row }) => (
        <Link
          to={`/agents/${row.original.id}`}
          className="font-mono-tech text-[13px] font-semibold text-[#FF6666] hover:underline"
        >
          {row.original.displayId}
        </Link>
      ),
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
          <span className="font-mono-tech text-[13px] text-[#F5F5F5]">{row.original.hostname}</span>
        ),
    },
    {
      accessorKey: 'livenessStatus',
      header: 'Liveness',
      cell: ({ row }) => <LivenessBadge status={row.original.livenessStatus} />,
    },
    {
      accessorKey: 'osName',
      header: 'OS / Version',
      cell: ({ row }) => (
        <div className="text-[13px] text-[#D4D4D4]">
          <div>{row.original.osName}</div>
          <div className="font-mono-tech text-[11px] text-[#858585]">agent v{row.original.agentVersion}</div>
        </div>
      ),
    },
    {
      accessorKey: 'lastHeartbeatAt',
      header: 'Last Heartbeat (UTC)',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[12px] text-[#A3A3A3]">
          {row.original.lastHeartbeatAt ? formatUtcTimestamp(row.original.lastHeartbeatAt) : 'Never'}
        </span>
      ),
    },
    {
      accessorKey: 'lastTelemetryAt',
      header: 'Last Telemetry (UTC)',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[12px] text-[#858585]">
          {row.original.lastTelemetryAt ? formatUtcTimestamp(row.original.lastTelemetryAt) : 'Awaiting Telemetry'}
        </span>
      ),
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

  const fleetAgents = useMemo(() => fleetQuery.data?.data ?? [], [fleetQuery.data]);
  const agents = useMemo(() => agentsQuery.data?.data ?? [], [agentsQuery.data]);

  const filteredFleet = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return fleetAgents;
    return fleetAgents.filter(
      (a) =>
        a.displayId.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        a.osName.toLowerCase().includes(q),
    );
  }, [fleetAgents, search]);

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

  if (agentsQuery.isLoading || fleetQuery.isLoading) return <LoadingSkeleton rows={6} />;

  if (agentsQuery.isError) {
    return (
      <ErrorState
        title="Backend Unavailable"
        description={
          (agentsQuery.error as Error | undefined)?.message ??
          'Unable to load agent fleet records from backend API.'
        }
        onRetry={() => void agentsQuery.refetch()}
      />
    );
  }

  const onlineCount = fleetAgents.filter((a) => a.livenessStatus === 'online').length;
  const staleOrOfflineCount = fleetAgents.filter((a) =>
    a.livenessStatus === 'stale' || a.livenessStatus === 'offline' || a.livenessStatus === 'unhealthy',
  ).length;
  const revokedCount = fleetAgents.filter((a) => a.livenessStatus === 'revoked').length;
  const totalSubmissions = agents.reduce((acc, a) => acc + a.submissionCount, 0);

  const handleIssueToken = async () => {
    setCopied(false);
    const res = await issueTokenMut.mutateAsync({
      assessmentId,
      ttlMinutes: Math.max(1, Number(ttlMinutes) || 30),
    });
    setIssuedToken(res.data);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Endpoint Fleet & Agent Management"
        meta={
          <DataSourceIndicator
            compact
            label={fleetAgents.length > 0 ? `${fleetAgents.length} Enrolled Fleet` : 'Fleet + Simulator'}
            variant={fleetAgents.length > 0 ? 'success' : 'info'}
          />
        }
        actions={
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              onClick={() => {
                setIssuedToken(null);
                setCopied(false);
                setTokenDialogOpen(true);
              }}
            >
              <Plus className="h-4 w-4" />
              Issue Enrollment Token
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                void fleetQuery.refetch();
                void agentsQuery.refetch();
              }}
              disabled={agentsQuery.isFetching || fleetQuery.isFetching}
            >
              <RefreshCw className={`h-4 w-4 ${agentsQuery.isFetching ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricPanel label="Enrolled Fleet Agents" value={fleetAgents.length} />
        <MetricPanel label="Online (Fresh Heartbeat)" value={onlineCount} accentColor="#22C55E" />
        <MetricPanel label="Stale / Offline / Unhealthy" value={staleOrOfflineCount} accentColor="#F59E0B" />
        <MetricPanel label="Revoked / Legacy Submissions" value={`${revokedCount} / ${totalSubmissions}`} />
      </div>

      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-[18px] font-semibold text-[#F5F5F5]">
            <ShieldCheck className="h-5 w-5 text-[#22C55E]" />
            Enrolled Endpoint Fleet (Per-Device Ed25519 Identity)
          </h2>
          <SearchInput
            value={search}
            onChange={setSearch}
            placeholder="Filter fleet or agents..."
          />
        </div>
        {fleetAgents.length === 0 ? (
          <div className="rounded-[10px] border border-[#303030] bg-[#151515] p-5 text-[14px] text-[#A3A3A3]">
            No real endpoint agents enrolled yet. Issue a one-time enrollment token above and run{' '}
            <code className="font-mono-tech text-[#F5F5F5]">rtr-agent enroll --token &lt;TOKEN&gt;</code>{' '}
            on an authorized Windows or Linux host.
          </div>
        ) : (
          <DataTable
            columns={fleetColumns}
            data={filteredFleet}
            onRowClick={(row) => navigate(`/agents/${row.id}`)}
          />
        )}
      </section>

      <CollapsibleSection
        title="Ingestion Communication Pipeline"
        summary="Signed v3 / Simulator → Auth → Schema → DB"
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
          Registered Telemetry Sources (Simulator & v2 Agents)
        </h2>
        {agents.length === 0 ? (
          <AwaitingIngestionPanel
            contextLabel="No Telemetry Sources Registered"
            onNavigateDataSources={() => navigate('/data-sources')}
          />
        ) : (
          <>
            <FilterToolbar>
              <div className="ml-auto text-[13px] text-[#858585]">
                Showing {filtered.length} of {agents.length} registered source(s)
              </div>
            </FilterToolbar>
            <DataTable columns={columns} data={filtered} />
          </>
        )}
      </section>

      <Dialog
        open={tokenDialogOpen}
        onOpenChange={(open) => {
          if (!open) {
            setIssuedToken(null);
            setCopied(false);
          }
          setTokenDialogOpen(open);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <KeyRound className="h-5 w-5 text-[#EF4444]" />
              Issue One-Time Agent Enrollment Token
            </DialogTitle>
            <DialogDescription>
              Generates a single-use, short-lived enrollment token scoped to assessment{' '}
              <span className="font-mono-tech text-[#F5F5F5]">{assessmentId}</span>. Only a SHA-256
              hash is stored server-side.
            </DialogDescription>
          </DialogHeader>
          {!issuedToken ? (
            <div className="space-y-4">
              <div>
                <label className="block text-[13px] font-medium text-[#A3A3A3]">
                  Token Expiry (minutes)
                </label>
                <Input
                  type="number"
                  min={1}
                  max={1440}
                  value={ttlMinutes}
                  onChange={(e) => setTtlMinutes(e.target.value)}
                  className="mt-1.5"
                />
              </div>
              <div className="flex justify-end gap-2">
                <Button variant="secondary" onClick={() => setTokenDialogOpen(false)}>
                  Cancel
                </Button>
                <Button onClick={() => void handleIssueToken()} disabled={issueTokenMut.isPending}>
                  {issueTokenMut.isPending ? 'Generating...' : 'Generate Token'}
                </Button>
              </div>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="rounded-[8px] border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-3 text-[13px] text-[#FCD34D]">
                Copy this token now. It is shown once and never persisted in plaintext.
              </div>
              <div className="flex items-center gap-2">
                <Input readOnly value={issuedToken.enrollmentToken} className="font-mono-tech text-[12px]" />
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    void navigator.clipboard.writeText(issuedToken.enrollmentToken);
                    setCopied(true);
                  }}
                >
                  <Copy className="h-4 w-4" />
                  {copied ? 'Copied' : 'Copy'}
                </Button>
              </div>
              <div className="text-[12px] text-[#858585]">
                Enrollment ID: <span className="font-mono-tech">{issuedToken.enrollmentId}</span> · Expires:{' '}
                {formatUtcTimestamp(issuedToken.expiresAt)}
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
