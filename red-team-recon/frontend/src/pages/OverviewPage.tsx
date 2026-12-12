import { useMemo } from 'react';
import {
  AlertTriangle,
  Layers,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import type { EChartsOption } from 'echarts';
import { useWorkspace } from '@/app/useWorkspace';
import {
  useAttackSurfaceQuery,
  useCoverageQuery,
  useOverviewQuery,
} from '@/hooks/useReconQueries';
import {
  AssetLink,
  DataSourceIndicator,
  PriorityIndicator,
  SeverityIndicator,
} from '@/components/security/SecurityIndicators';
import {
  AwaitingIngestionPanel,
  ErrorState,
  InfoHint,
  LoadingSkeleton,
  MetricPanel,
  PageHeader,
} from '@/components/security/SharedPrimitives';
import { ChartPanel, EChartBox } from '@/components/charts/ChartPanel';
import { AttackSurfaceCanvas } from '@/components/graph/AttackSurfaceCanvas';
import { Button } from '@/components/ui/button';
import {
  CHART_AXIS_LABEL_BASE,
  CHART_COLORS,
  CHART_LEGEND_BASE,
  CHART_SPLIT_LINE,
  CHART_TOOLTIP_BASE,
} from '@/config/chartTheme';
import { formatChangeState, formatUtcTimestamp, getSeverityColor } from '@/utils/formatters';

export function OverviewPage() {
  const navigate = useNavigate();
  const { assessmentId, snapshotId } = useWorkspace();
  const overviewQuery = useOverviewQuery(assessmentId, snapshotId);
  const coverageQuery = useCoverageQuery(assessmentId, snapshotId);
  const graphQuery = useAttackSurfaceQuery(assessmentId, snapshotId);

  const data = overviewQuery.data?.data;

  const severityOption = useMemo<EChartsOption>(() => {
    if (!data) return {};
    return {
      tooltip: { ...CHART_TOOLTIP_BASE, trigger: 'axis' },
      grid: { left: 44, right: 16, top: 18, bottom: 28 },
      xAxis: {
        type: 'category',
        data: data.severityDistribution.map((d) => d.name),
        axisLine: { lineStyle: { color: CHART_COLORS.border } },
        axisLabel: CHART_AXIS_LABEL_BASE,
      },
      yAxis: {
        type: 'value',
        splitLine: CHART_SPLIT_LINE,
        axisLabel: CHART_AXIS_LABEL_BASE,
      },
      series: [
        {
          type: 'bar',
          barMaxWidth: 42,
          data: data.severityDistribution.map((d) => ({
            value: d.value,
            itemStyle: {
              color: getSeverityColor(d.name as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'),
              borderRadius: [4, 4, 0, 0],
            },
          })),
        },
      ],
    };
  }, [data]);

  const trendOption = useMemo<EChartsOption>(() => {
    if (!data) return {};
    return {
      tooltip: { ...CHART_TOOLTIP_BASE, trigger: 'axis' },
      legend: { ...CHART_LEGEND_BASE, top: 0, left: 'center' },
      grid: { left: 44, right: 20, top: 40, bottom: 28 },
      xAxis: {
        type: 'category',
        data: data.historicalTrend.map((t) => t.label),
        axisLine: { lineStyle: { color: CHART_COLORS.border } },
        axisLabel: CHART_AXIS_LABEL_BASE,
      },
      yAxis: {
        type: 'value',
        splitLine: CHART_SPLIT_LINE,
        axisLabel: CHART_AXIS_LABEL_BASE,
      },
      series: [
        {
          name: 'Assets',
          type: 'line',
          symbolSize: 7,
          itemStyle: { color: CHART_COLORS.neutralSilver },
          data: data.historicalTrend.map((t) => t.assets),
        },
        {
          name: 'CVE Matches',
          type: 'line',
          symbolSize: 7,
          itemStyle: { color: CHART_COLORS.primaryBright },
          data: data.historicalTrend.map((t) => t.vulnerabilities),
        },
        {
          name: 'Config Fails',
          type: 'line',
          symbolSize: 7,
          itemStyle: { color: CHART_COLORS.medium },
          data: data.historicalTrend.map((t) => t.configFailures),
        },
      ],
    };
  }, [data]);

  if (overviewQuery.isLoading) {
    return <LoadingSkeleton rows={8} />;
  }

  if (overviewQuery.isError || !data) {
    return (
      <ErrorState
        title="Backend Unavailable"
        description={
          (overviewQuery.error as Error | undefined)?.message ??
          'Unable to reach the RED TEAM RECON backend API.'
        }
        onRetry={() => void overviewQuery.refetch()}
      />
    );
  }

  const isEmpty = data.metrics.totalAssets === 0;
  const hasTrend = data.historicalTrend.length > 1;
  const coverage = coverageQuery.data?.data?.assessment;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Overview"
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-[4px] border border-[#C6F432]/45 bg-[#1D240B] px-2.5 py-0.5 text-[12px] font-medium text-[#C6F432]">
              {data.assessment.name}
            </span>
            <DataSourceIndicator
              compact
              label={snapshotId === 'current' ? 'Live State' : data.snapshot.label}
              variant={snapshotId === 'current' ? 'success' : 'warning'}
            />
            {data.snapshot.isSynthetic && (
              <DataSourceIndicator
                compact
                label="Synthetic Data"
                variant="info"
                title={data.snapshot.sourceLabel}
              />
            )}
            <InfoHint label="Assessment scope and ingestion details">
              <div className="space-y-1.5 text-[12px]">
                <div>
                  <span className="text-[#7C828E]">Organization: </span>
                  <span className="text-[#FFFFFF]">{data.organization.name}</span>
                </div>
                <div>
                  <span className="text-[#7C828E]">Boundary: </span>
                  <span className="font-mono-tech text-[#E5E7EB]">
                    {data.assessment.scope.authorizedBoundary}
                  </span>
                </div>
                <div>
                  <span className="text-[#7C828E]">Lead: </span>
                  <span className="text-[#FFFFFF]">{data.assessment.responsibleAnalyst}</span>
                </div>
                <div>
                  <span className="text-[#7C828E]">Submissions: </span>
                  <span className="font-mono-tech text-[#FFFFFF]">
                    {data.metrics.receivedSubmissions ?? 0}
                  </span>
                </div>
                <div>
                  <span className="text-[#7C828E]">Last Update: </span>
                  <span className="font-mono-tech text-[#E5E7EB]">
                    {formatUtcTimestamp(data.metrics.latestIngestionAt ?? data.snapshot.capturedAt)}
                  </span>
                </div>
              </div>
            </InfoHint>
          </div>
        }
        actions={
          <Button
            size="sm"
            variant="secondary"
            onClick={() => void overviewQuery.refetch()}
            disabled={overviewQuery.isFetching}
          >
            <RefreshCw className={`h-4 w-4 ${overviewQuery.isFetching ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        }
      />

      {/* Primary 4 KPI Summary */}
      <section aria-label="Key Metrics" className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricPanel
          label="Assets"
          value={data.metrics.totalAssets}
          accentColor="#C6F432"
          icon={<Server className="h-5 w-5 text-[#C6F432]" />}
          onClick={() => navigate('/assets')}
        />
        <MetricPanel
          label="Potential CVE Matches"
          value={data.metrics.potentialVulnerabilityMatches}
          accentColor="#EF4444"
          icon={<ShieldAlert className="h-5 w-5 text-[#EF4444]" />}
          onClick={() => navigate('/vulnerabilities')}
        />
        <MetricPanel
          label="Configuration Failures"
          value={data.metrics.failedConfigurationChecks}
          accentColor="#F59E0B"
          icon={<ShieldCheck className="h-5 w-5 text-[#F59E0B]" />}
          onClick={() => navigate('/configurations')}
        />
        <MetricPanel
          label="High-Priority Findings"
          value={data.metrics.highPriorityFindings}
          accentColor="#F97316"
          icon={<AlertTriangle className="h-5 w-5 text-[#F97316]" />}
          onClick={() => navigate('/risk')}
        />
      </section>

      {isEmpty ? (
        <AwaitingIngestionPanel
          contextLabel={data.assessment.name}
          onNavigateDataSources={() => navigate('/data-sources')}
        />
      ) : (
        <>
          {/* Attack Surface Preview + Priority Assets */}
          <section className="grid grid-cols-1 gap-5 lg:grid-cols-12">
            <div className="flex flex-col rounded-[10px] border border-[#2A2D33] bg-[#16171A] p-5 lg:col-span-8">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Layers className="h-5 w-5 text-[#C6F432]" />
                  <h2 className="text-[18px] font-semibold text-[#FFFFFF]">Attack Surface</h2>
                  <InfoHint label="Attack surface preview details">
                    Grouped network segments and representative nodes. Open the full map to inspect
                    interfaces, services, and findings.
                  </InfoHint>
                </div>
                <Button size="sm" variant="outline" onClick={() => navigate('/attack-surface')}>
                  View Map
                </Button>
              </div>
              {graphQuery.data ? (
                <AttackSurfaceCanvas
                  segments={graphQuery.data.data.segments}
                  assets={graphQuery.data.data.assets}
                  relationships={graphQuery.data.data.relationships}
                  vulnerabilities={graphQuery.data.data.vulnerabilities}
                  configurations={graphQuery.data.data.configurations}
                  expandedSegmentIds={new Set()}
                  expandedAssetIds={new Set()}
                  enabledRelTypes={new Set(['BELONGS_TO_SEGMENT'])}
                  previewMode
                  height={370}
                  showMinimap={false}
                  onSelectNode={(node) => {
                    if (node.data.kind === 'asset') {
                      navigate(`/assets/${node.id}`);
                    } else if (node.data.kind === 'segment') {
                      navigate('/attack-surface');
                    }
                  }}
                />
              ) : (
                <LoadingSkeleton rows={6} />
              )}
            </div>

            <div className="flex flex-col rounded-[10px] border border-[#2A2D33] bg-[#16171A] p-5 lg:col-span-4">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h2 className="text-[18px] font-semibold text-[#FFFFFF]">Priority Assets</h2>
                <Button size="sm" variant="ghost" onClick={() => navigate('/assets')}>
                  View All
                </Button>
              </div>
              <div className="flex-1 divide-y divide-[#1E2024]">
                {data.mostAffectedAssets.length === 0 ? (
                  <p className="py-8 text-center text-[14px] text-[#7C828E]">
                    No affected assets ranked.
                  </p>
                ) : (
                  data.mostAffectedAssets.slice(0, 5).map((asset) => (
                    <div
                      key={asset.id}
                      className="flex flex-wrap items-center justify-between gap-2 py-3 first:pt-1 last:pb-0"
                    >
                      <div className="min-w-0 flex-1">
                        <AssetLink
                          assetId={asset.id}
                          hostname={asset.hostname}
                          subtext={`${asset.primaryIp} · ${asset.department}`}
                        />
                      </div>
                      <div className="shrink-0 text-right">
                        <PriorityIndicator
                          priority={asset.investigationPriority}
                          score={asset.riskScore}
                        />
                        <div className="mt-1 text-[12px] text-[#7C828E]">
                          {asset.findingsCount} findings
                        </div>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </section>

          {/* Primary Chart Row + Compact Coverage */}
          <section className="grid grid-cols-1 gap-5 lg:grid-cols-12">
            <div className={hasTrend ? 'lg:col-span-6' : 'lg:col-span-7'}>
              <ChartPanel
                title="Finding Severity"
                rightSlot={
                  <Button size="sm" variant="ghost" onClick={() => navigate('/vulnerabilities')}>
                    View All
                  </Button>
                }
              >
                <EChartBox
                  option={severityOption}
                  height={260}
                  onChartClick={(p) => {
                    if (p.name) navigate(`/vulnerabilities?severity=${encodeURIComponent(p.name)}`);
                  }}
                />
              </ChartPanel>
            </div>

            {hasTrend ? (
              <div className="lg:col-span-6">
                <ChartPanel
                  title="Historical Trend"
                  rightSlot={
                    <Button size="sm" variant="ghost" onClick={() => navigate('/history')}>
                      History
                    </Button>
                  }
                >
                  <EChartBox
                    option={trendOption}
                    height={260}
                    onChartClick={() => navigate('/history')}
                  />
                </ChartPanel>
              </div>
            ) : (
              coverage && (
                <div className="flex flex-col justify-between rounded-[10px] border border-[#2A2D33] bg-[#16171A] p-5 lg:col-span-5">
                  <div className="flex items-center justify-between gap-2">
                    <h2 className="text-[18px] font-semibold text-[#FFFFFF]">Assessment Coverage</h2>
                    <Button size="sm" variant="ghost" onClick={() => navigate('/assets')}>
                      View Details
                    </Button>
                  </div>
                  <div className="my-4 grid grid-cols-2 gap-4">
                    <div className="rounded-[8px] border border-[#2A2D33] bg-[#111214] p-3.5">
                      <div className="text-[12px] text-[#7C828E]">Telemetry Collection</div>
                      <div className="mt-1 font-mono-tech text-[22px] font-semibold text-[#FFFFFF]">
                        {coverage.collectionCoveragePercent}%
                      </div>
                    </div>
                    <div className="rounded-[8px] border border-[#2A2D33] bg-[#111214] p-3.5">
                      <div className="text-[12px] text-[#7C828E]">Config Coverage</div>
                      <div className="mt-1 font-mono-tech text-[22px] font-semibold text-[#FFFFFF]">
                        {coverage.configurationCoveragePercent}%
                      </div>
                    </div>
                    <div className="rounded-[8px] border border-[#2A2D33] bg-[#111214] p-3.5">
                      <div className="text-[12px] text-[#7C828E]">Catalog Match</div>
                      <div className="mt-1 font-mono-tech text-[22px] font-semibold text-[#C6F432]">
                        {coverage.catalogProductCoveragePercent ?? 0}%
                      </div>
                    </div>
                    <div className="rounded-[8px] border border-[#2A2D33] bg-[#111214] p-3.5">
                      <div className="text-[12px] text-[#7C828E]">Coverage Gaps</div>
                      <div className="mt-1 font-mono-tech text-[22px] font-semibold text-[#F59E0B]">
                        {coverage.assetsWithCoverageGaps} assets
                      </div>
                    </div>
                  </div>
                  <div className="text-[12px] text-[#7C828E]">
                    {data.metrics.installedSoftwareRecords} software packages ·{' '}
                    {data.metrics.observedServices} services observed
                  </div>
                </div>
              )
            )}
          </section>

          {hasTrend && coverage && (
            <section
              aria-label="Assessment Coverage Summary"
              className="flex flex-wrap items-center justify-between gap-4 rounded-[10px] border border-[#2A2D33] bg-[#16171A] px-5 py-3.5"
            >
              <div className="flex flex-wrap items-center gap-6 text-[13px]">
                <span className="font-semibold text-[#FFFFFF]">Assessment Coverage</span>
                <span className="text-[#A6ACB8]">
                  Collection{' '}
                  <strong className="font-mono-tech text-[#FFFFFF]">
                    {coverage.collectionCoveragePercent}%
                  </strong>
                </span>
                <span className="text-[#A6ACB8]">
                  Config{' '}
                  <strong className="font-mono-tech text-[#FFFFFF]">
                    {coverage.configurationCoveragePercent}%
                  </strong>
                </span>
                <span className="text-[#A6ACB8]">
                  Catalog{' '}
                  <strong className="font-mono-tech text-[#C6F432]">
                    {coverage.catalogProductCoveragePercent ?? 0}%
                  </strong>
                </span>
                <span className="text-[#F59E0B]">
                  <strong className="font-mono-tech">{coverage.assetsWithCoverageGaps}</strong> assets
                  with gaps
                </span>
              </div>
              <Button size="sm" variant="ghost" onClick={() => navigate('/assets')}>
                View Details
              </Button>
            </section>
          )}

          {/* Priority Findings (Top 5) */}
          <section className="rounded-[10px] border border-[#2A2D33] bg-[#16171A] p-5">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <h2 className="text-[18px] font-semibold text-[#FFFFFF]">Priority Findings</h2>
                <InfoHint label="Risk prioritization model">
                  Ranked using weighted Impact, Exposure, Verification, and Asset Criticality
                  scoring. See Settings for policy details.
                </InfoHint>
              </div>
              <Button size="sm" variant="outline" onClick={() => navigate('/risk')}>
                View All
              </Button>
            </div>
            {data.priorityFindings.length === 0 ? (
              <p className="py-6 text-center text-[14px] text-[#7C828E]">
                No vulnerability or configuration findings detected.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead className="border-b border-[#2A2D33] bg-[#1D1F23] text-[13px] font-semibold text-[#A6ACB8]">
                    <tr>
                      <th className="px-4 py-3">Finding</th>
                      <th className="px-4 py-3">Asset</th>
                      <th className="px-4 py-3">Severity</th>
                      <th className="px-4 py-3 text-right">Priority</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E2024] text-[14px]">
                    {data.priorityFindings.slice(0, 5).map((item) => (
                      <tr key={item.id} className="transition-colors hover:bg-[#26292E]">
                        <td className="px-4 py-3 font-medium text-[#FFFFFF]">
                          {item.findingTitle}
                        </td>
                        <td className="px-4 py-3">
                          <AssetLink assetId={item.assetId} hostname={item.assetHostname} />
                        </td>
                        <td className="px-4 py-3">
                          <SeverityIndicator severity={item.severity} />
                        </td>
                        <td className="px-4 py-3 text-right">
                          <PriorityIndicator
                            priority={item.priorityBand}
                            score={item.compositeScore}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Recent Activity — rendered only when deltas exist */}
          {data.recentChanges.length > 0 && (
            <section className="rounded-[10px] border border-[#2A2D33] bg-[#16171A] p-5">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
                <h2 className="text-[18px] font-semibold text-[#FFFFFF]">Recent Activity</h2>
                <Button size="sm" variant="ghost" onClick={() => navigate('/history')}>
                  View History
                </Button>
              </div>
              <div className="divide-y divide-[#1E2024] text-[14px]">
                {data.recentChanges.slice(0, 5).map((chg) => (
                  <div
                    key={chg.id}
                    className="flex flex-wrap items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0"
                  >
                    <div className="flex min-w-0 flex-wrap items-center gap-3">
                      <AssetLink assetId={chg.assetId} hostname={chg.assetHostname} />
                      <span className="rounded-[4px] border border-[#C6F432]/45 bg-[#1D240B] px-2 py-0.5 text-[12px] text-[#C6F432]">
                        {formatChangeState(chg.changeState)}
                      </span>
                      <span className="text-[#E5E7EB]">{chg.attribute}</span>
                      <span className="font-mono-tech text-[13px] text-[#7C828E]">
                        {chg.beforeValue ?? '—'} → {chg.afterValue ?? 'Not Observed'}
                      </span>
                    </div>
                    <span className="font-mono-tech text-[12px] text-[#7C828E]">
                      {formatUtcTimestamp(chg.observedAt)}
                    </span>
                  </div>
                ))}
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}
