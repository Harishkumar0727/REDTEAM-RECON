import { useState } from 'react';
import { RefreshCw, Rss, ShieldAlert } from 'lucide-react';
import { DataSourceIndicator, SeverityIndicator } from '@/components/security/SecurityIndicators';
import {
  ErrorState,
  LoadingSkeleton,
  MetricPanel,
  PageHeader,
  SearchInput,
} from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import {
  useAdvisoriesQuery,
  useSyncThreatFeedMutation,
  useThreatFeedsQuery,
} from '@/hooks/useReconQueries';
import { formatUtcTimestamp } from '@/utils/formatters';

function FeedHealthPill({ status }: { status: string }) {
  const cls =
    status === 'Healthy'
      ? 'border-[#22C55E]/40 bg-[#22C55E]/10 text-[#4ADE80]'
      : status === 'Stale' || status === 'NeverSynced' || status === 'Partial'
        ? 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]'
        : 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]';
  return (
    <span className={`inline-flex items-center rounded-[4px] border px-2 py-0.5 text-[12px] font-medium ${cls}`}>
      {status}
    </span>
  );
}

export function ThreatFeedsPage() {
  const feedsQuery = useThreatFeedsQuery();
  const syncMut = useSyncThreatFeedMutation();
  const [search, setSearch] = useState('');
  const [kevOnly, setKevOnly] = useState(false);
  const advQuery = useAdvisoriesQuery(search, kevOnly);

  if (feedsQuery.isLoading) return <LoadingSkeleton rows={6} />;
  if (feedsQuery.isError || !feedsQuery.data?.data) {
    return (
      <ErrorState
        title="Threat Feed Status Unavailable"
        description={(feedsQuery.error as Error | undefined)?.message ?? 'Unable to load threat feed health.'}
        onRetry={() => void feedsQuery.refetch()}
      />
    );
  }

  const { sources, totalAdvisories, kevCount } = feedsQuery.data.data;
  const staleOrError = sources.filter((s) => s.isStale || s.healthStatus === 'Error').length;
  const advisories = advQuery.data?.data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Feed Health & Advisories"
        subtitle="Provenance-tracked NVD, OSV, CISA KEV, FIRST EPSS, and vendor patch intelligence"
        meta={<DataSourceIndicator compact label="Official Advisory Feeds" variant="info" />}
        actions={
          <Button
            size="sm"
            variant="secondary"
            onClick={() => void feedsQuery.refetch()}
            disabled={feedsQuery.isFetching}
          >
            <RefreshCw className={`h-4 w-4 ${feedsQuery.isFetching ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <MetricPanel label="Configured Feeds" value={sources.length} />
        <MetricPanel label="Normalized Advisories (KEV)" value={`${totalAdvisories} (${kevCount})`} accentColor="#FF2E2E" />
        <MetricPanel
          label="Stale / Never Synced / Error"
          value={staleOrError}
          accentColor={staleOrError > 0 ? '#EF4444' : '#22C55E'}
        />
      </div>

      <section className="space-y-3">
        <h2 className="flex items-center gap-2 text-[18px] font-semibold text-[#FFFFFF]">
          <Rss className="h-5 w-5 text-[#FF2E2E]" />
          Upstream Advisory Sources
        </h2>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {sources.map((src) => (
            <div key={src.id} className="rounded-[10px] border border-[#2C2C30] bg-[#151515] p-4 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-[15px] font-semibold text-[#FFFFFF]">{src.name}</div>
                  <div className="font-mono-tech text-[12px] text-[#858585]">{src.id} · parser v{src.parserVersion}</div>
                </div>
                <FeedHealthPill status={src.healthStatus} />
              </div>
              <div className="grid grid-cols-2 gap-2 text-[12px] text-[#A3A3A3]">
                <div>Records: <strong className="text-[#FFFFFF]">{src.recordCount}</strong></div>
                <div>Stale Threshold: <strong className="text-[#FFFFFF]">{src.staleAfterHours}h</strong></div>
                <div>Last Success: <span className="font-mono-tech">{src.lastSuccessAt ? formatUtcTimestamp(src.lastSuccessAt) : 'Never'}</span></div>
                <div>Last Sync: <span className="font-mono-tech">{src.lastSyncAt ? formatUtcTimestamp(src.lastSyncAt) : 'Never'}</span></div>
              </div>
              {src.lastError && (
                <div className="rounded-[6px] border border-[#EF4444]/40 bg-[#7F1D1D]/40 px-3 py-2 text-[12px] text-[#FCA5A5]">
                  {src.lastError}
                </div>
              )}
              <div className="flex justify-end">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={syncMut.isPending}
                  onClick={() => syncMut.mutate(src.id)}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${syncMut.isPending ? 'animate-spin' : ''}`} />
                  Sync {src.id}
                </Button>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="flex items-center gap-2 text-[18px] font-semibold text-[#FFFFFF]">
            <ShieldAlert className="h-5 w-5 text-[#EF4444]" />
            Synchronized Advisories
          </h2>
          <div className="flex items-center gap-3">
            <label className="flex items-center gap-1.5 text-[13px] text-[#E5E7EB]">
              <input
                type="checkbox"
                checked={kevOnly}
                onChange={(e) => setKevOnly(e.target.checked)}
              />
              CISA KEV Only
            </label>
            <SearchInput value={search} onChange={setSearch} placeholder="Search CVE / advisory..." />
          </div>
        </div>
        {advisories.length === 0 ? (
          <div className="rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5 text-[14px] text-[#A3A3A3]">
            No feed-synchronized advisories stored yet. Trigger a feed sync above (the 4 baseline local CVE fixtures remain active for deterministic matching).
          </div>
        ) : (
          <div className="space-y-2">
            {advisories.map((adv) => (
              <div key={adv.id} className="rounded-[8px] border border-[#2C2C30] bg-[#151515] p-4 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono-tech text-[14px] font-semibold text-[#FF2E2E]">{adv.id}</span>
                    <SeverityIndicator severity={adv.severity} compact />
                    {adv.isKev && (
                      <span className="rounded-[4px] border border-[#EF4444]/50 bg-[#7F1D1D]/40 px-2 py-0.5 text-[11px] font-semibold text-[#FCA5A5]">
                        CISA KEV
                      </span>
                    )}
                    <span className="text-[12px] text-[#858585]">Source: {adv.sourceId}</span>
                  </div>
                  <div className="text-[13px] text-[#E5E7EB] truncate">{adv.title}</div>
                </div>
                <div className="flex items-center gap-4 font-mono-tech text-[12px] text-[#A3A3A3]">
                  {adv.cvssScore != null && <span>CVSS: {adv.cvssScore.toFixed(1)}</span>}
                  {adv.epssScore != null && <span>EPSS: {(adv.epssScore * 100).toFixed(1)}%</span>}
                  <span>Status: {adv.status}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
