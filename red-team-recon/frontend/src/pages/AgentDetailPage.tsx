import { useState } from 'react';
import { ArrowLeft, KeyRound, ShieldOff, SlidersHorizontal } from 'lucide-react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  AssetLink,
  DataSourceIndicator,
} from '@/components/security/SecurityIndicators';
import {
  ErrorState,
  LoadingSkeleton,
  MetricPanel,
  PageHeader,
} from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  useEnrolledAgentDetailQuery,
  useRevokeAgentMutation,
  useUpdateAgentPolicyMutation,
} from '@/hooks/useReconQueries';
import { formatUtcTimestamp } from '@/utils/formatters';

function LivenessBadge({ status }: { status: string }) {
  const s = status.toLowerCase();
  const cls =
    s === 'online'
      ? 'border-[#C6F432]/45 bg-[#1D240B] text-[#C6F432]'
      : s === 'stale' || s === 'enrolled'
        ? 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]'
        : 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]';
  return (
    <span className={`inline-flex items-center rounded-[4px] border px-2 py-0.5 text-[12px] font-medium uppercase ${cls}`}>
      {status}
    </span>
  );
}

export function AgentDetailPage() {
  const { agentId = '' } = useParams();
  const navigate = useNavigate();
  const detailQuery = useEnrolledAgentDetailQuery(agentId);
  const policyMut = useUpdateAgentPolicyMutation();
  const revokeMut = useRevokeAgentMutation();

  const [intervalSec, setIntervalSec] = useState<string>('');
  const [revokeReason, setRevokeReason] = useState('Decommissioned or compromised host');

  if (detailQuery.isLoading) return <LoadingSkeleton rows={8} />;

  if (detailQuery.isError || !detailQuery.data?.data) {
    return (
      <ErrorState
        title="Enrolled Agent Not Found"
        description={(detailQuery.error as Error | undefined)?.message ?? `Agent ${agentId} was not found.`}
        onRetry={() => navigate('/agents')}
      />
    );
  }

  const ag = detailQuery.data.data;
  const effectiveInterval = intervalSec || String(ag.policy?.collectionIntervalSeconds ?? 300);

  return (
    <div className="space-y-6">
      <div>
        <Button size="sm" variant="ghost" onClick={() => navigate('/agents')}>
          <ArrowLeft className="h-4 w-4" />
          Back to Endpoint Fleet
        </Button>
      </div>

      <PageHeader
        title={`${ag.displayId} · ${ag.hostname}`}
        subtitle={`${ag.id} · ${ag.osName} · Agent v${ag.agentVersion} · Asset UID ${ag.assetUid}`}
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <LivenessBadge status={ag.livenessStatus} />
            <DataSourceIndicator compact label="Real Endpoint Agent" variant="success" />
            <span className="rounded-[6px] border border-[#2A2D33] bg-[#16171A] px-2.5 py-1 font-mono-tech text-[12px] text-[#FFFFFF]">
              Key: {ag.activeKeyId ?? 'None'} ({ag.keyStatus})
            </span>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricPanel label="Last Heartbeat (UTC)" value={ag.lastHeartbeatAt ? formatUtcTimestamp(ag.lastHeartbeatAt) : 'Never'} />
        <MetricPanel label="Last Telemetry (UTC)" value={ag.lastTelemetryAt ? formatUtcTimestamp(ag.lastTelemetryAt) : 'Never'} />
        <MetricPanel label="Sequence Number" value={ag.lastSequenceNumber} accentColor="#C6F432" />
        <MetricPanel label="Policy Version" value={`v${ag.policyVersion}`} />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-[10px] border border-[#2A2D33] bg-[#16171A] p-5 space-y-4">
          <div className="flex items-center gap-2 text-[16px] font-semibold text-[#FFFFFF]">
            <SlidersHorizontal className="h-4 w-4 text-[#C6F432]" />
            Collection Policy & Identity
          </div>
          <div className="grid grid-cols-2 gap-3 text-[13px]">
            <div>
              <span className="text-[#7C828E]">Enrolled At: </span>
              <span className="font-mono-tech text-[#FFFFFF]">{formatUtcTimestamp(ag.enrolledAt)}</span>
            </div>
            <div>
              <span className="text-[#7C828E]">Assessment: </span>
              <span className="font-mono-tech text-[#FFFFFF]">{ag.assessmentId}</span>
            </div>
            <div>
              <span className="text-[#7C828E]">Bound Asset: </span>
              {ag.assetId ? <AssetLink assetId={ag.assetId} hostname={ag.hostname} /> : <span className="text-[#7C828E]">Awaiting first telemetry</span>}
            </div>
            <div>
              <span className="text-[#7C828E]">Status: </span>
              <span className="text-[#FFFFFF]">{ag.status}</span>
            </div>
          </div>

          <div className="border-t border-[#2A2D33] pt-3">
            <label className="block text-[12px] font-medium text-[#A6ACB8]">
              Collection Interval (seconds, min 30)
            </label>
            <div className="mt-1.5 flex gap-2">
              <Input
                type="number"
                min={30}
                max={86400}
                value={effectiveInterval}
                onChange={(e) => setIntervalSec(e.target.value)}
                className="w-40"
              />
              <Button
                size="sm"
                variant="secondary"
                disabled={policyMut.isPending || ag.status === 'Revoked'}
                onClick={() =>
                  policyMut.mutate({
                    agentId: ag.id,
                    collectionIntervalSeconds: Math.max(30, Number(effectiveInterval) || 300),
                  })
                }
              >
                {policyMut.isPending ? 'Saving...' : 'Update Policy'}
              </Button>
            </div>
          </div>

          {ag.status !== 'Revoked' && (
            <div className="border-t border-[#2A2D33] pt-3 space-y-2">
              <label className="block text-[12px] font-medium text-[#FCA5A5]">
                Revoke Agent Identity (Immediate Effect)
              </label>
              <div className="flex gap-2">
                <Input
                  value={revokeReason}
                  onChange={(e) => setRevokeReason(e.target.value)}
                  placeholder="Revocation reason..."
                />
                <Button
                  size="sm"
                  variant="danger"
                  disabled={revokeMut.isPending}
                  onClick={() => revokeMut.mutate({ agentId: ag.id, reason: revokeReason })}
                >
                  <ShieldOff className="h-4 w-4" />
                  Revoke
                </Button>
              </div>
            </div>
          )}
        </section>

        <section className="rounded-[10px] border border-[#2A2D33] bg-[#16171A] p-5 space-y-3">
          <div className="flex items-center gap-2 text-[16px] font-semibold text-[#FFFFFF]">
            <KeyRound className="h-4 w-4 text-[#C6F432]" />
            Device Keys & Collection Categories
          </div>
          <div className="space-y-2 text-[13px]">
            {(ag.keys ?? []).map((k) => (
              <div key={k.id} className="flex items-center justify-between rounded-[6px] border border-[#2A2D33] bg-[#111214] px-3 py-2">
                <div>
                  <span className="font-mono-tech text-[#FFFFFF]">{k.keyId}</span>
                  <span className="ml-2 text-[#7C828E]">{k.algorithm}</span>
                </div>
                <span className="text-[12px] text-[#C6F432]">{k.status}</span>
              </div>
            ))}
          </div>
          <div className="border-t border-[#2A2D33] pt-3">
            <div className="text-[12px] font-semibold uppercase tracking-wider text-[#7C828E]">
              Latest Collector Category Statuses
            </div>
            <div className="mt-2 flex flex-wrap gap-2">
              {Object.entries(ag.collectorStatuses ?? {}).length === 0 ? (
                <span className="text-[13px] text-[#7C828E]">No collector telemetry reported yet.</span>
              ) : (
                Object.entries(ag.collectorStatuses).map(([cat, st]) => (
                  <span key={cat} className="rounded-[6px] border border-[#2A2D33] bg-[#111214] px-2.5 py-1 text-[12px] text-[#A6ACB8]">
                    {cat}: <strong className="text-[#FFFFFF]">{st}</strong>
                  </span>
                ))
              )}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
