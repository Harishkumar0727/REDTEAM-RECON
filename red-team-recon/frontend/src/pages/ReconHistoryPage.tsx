import { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import type { EChartsOption } from 'echarts';
import { Camera, GitCompare } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useWorkspace } from '@/app/useWorkspace';
import { ChartPanel, EChartBox } from '@/components/charts/ChartPanel';
import { DataTable } from '@/components/tables/DataTable';
import { AiAssistPanel } from '@/components/security/AiAssistPanel';
import { AssetLink, DataSourceIndicator } from '@/components/security/SecurityIndicators';
import {
  DetailDrawer,
  ErrorState,
  FilterToolbar,
  LoadingSkeleton,
  MetricPanel,
  PageHeader,
  SearchInput,
} from '@/components/security/SharedPrimitives';
import { SnapshotSelector } from '@/components/layout/Selectors';
import { NativeSelect } from '@/components/ui/input';
import {
  CHART_AXIS_LABEL_BASE,
  CHART_COLORS,
  CHART_LEGEND_BASE,
  CHART_SPLIT_LINE,
  CHART_TOOLTIP_BASE,
} from '@/config/chartTheme';
import {
  useCreateSnapshotMutation,
  useDriftAlertsQuery,
  useDriftFeedbackMutation,
  useDriftPredictionsQuery,
  useOverviewQuery,
  useSnapshotComparisonQuery,
} from '@/hooks/useReconQueries';
import type { ChangeState, DepartmentName, HistoricalChange } from '@/types/domain';
import { formatChangeState, formatUtcTimestamp } from '@/utils/formatters';

export function ReconHistoryPage() {
  const { assessmentId, snapshotId, snapshots } = useWorkspace();
  const [fromSnapshotId, setFromSnapshotId] = useState('baseline');
  const [toSnapshotId, setToSnapshotId] = useState('current');
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [stateFilter, setStateFilter] = useState<'ALL' | ChangeState>('ALL');
  const overviewQuery = useOverviewQuery(assessmentId, snapshotId);
  const driftAlertsQuery = useDriftAlertsQuery(assessmentId);
  const driftPredictionsQuery = useDriftPredictionsQuery(assessmentId);
  const driftFeedbackMut = useDriftFeedbackMutation(assessmentId);

  const trend = useMemo(
    () => overviewQuery.data?.data?.historicalTrend ?? [],
    [overviewQuery.data],
  );
  const trendOption = useMemo<EChartsOption>(() => {
    return {
      tooltip: { ...CHART_TOOLTIP_BASE, trigger: 'axis' },
      legend: { ...CHART_LEGEND_BASE, top: 0, left: 'center' },
      grid: { left: 44, right: 20, top: 40, bottom: 28 },
      xAxis: {
        type: 'category',
        data: trend.map((t) => t.label),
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
          symbolSize: 8,
          itemStyle: { color: CHART_COLORS.neutralSilver },
          data: trend.map((t) => t.assets),
        },
        {
          name: 'CVE Matches',
          type: 'line',
          symbolSize: 8,
          itemStyle: { color: CHART_COLORS.primaryBright },
          data: trend.map((t) => t.vulnerabilities),
        },
        {
          name: 'Config Fails',
          type: 'line',
          symbolSize: 8,
          itemStyle: { color: CHART_COLORS.medium },
          data: trend.map((t) => t.configFailures),
        },
      ],
    };
  }, [trend]);
  const [deptFilter, setDeptFilter] = useState<'ALL' | DepartmentName>('ALL');
  const [selectedChange, setSelectedChange] = useState<HistoricalChange | null>(null);
  const createSnapMut = useCreateSnapshotMutation();

  const resolvedFrom =
    fromSnapshotId === 'baseline' ||
    snapshots.some((s) => s.id === fromSnapshotId) ||
    snapshots.length === 0
      ? fromSnapshotId
      : (snapshots[snapshots.length - 1]?.id ?? fromSnapshotId);
  const resolvedTo =
    snapshots.some((s) => s.id === toSnapshotId) || snapshots.length === 0
      ? toSnapshotId
      : (snapshots[0]?.id ?? toSnapshotId);

  const compQuery = useSnapshotComparisonQuery(assessmentId, resolvedFrom, resolvedTo);
  const data = compQuery.data?.data;

  const handleCaptureSnapshot = async () => {
    const res = await createSnapMut.mutateAsync({ assessmentId });
    setFromSnapshotId(res.data.id);
    setToSnapshotId('current');
  };

  const filtered = useMemo(() => {
    if (!data) return [];
    const q = search.trim().toLowerCase();
    return data.changes.filter((c) => {
      if (categoryFilter !== 'ALL' && c.changeCategory !== categoryFilter) return false;
      if (stateFilter !== 'ALL' && c.changeState !== stateFilter) return false;
      if (deptFilter !== 'ALL' && c.department !== deptFilter) return false;
      if (!q) return true;
      return (
        c.assetHostname.toLowerCase().includes(q) ||
        c.assetId.toLowerCase().includes(q) ||
        c.attribute.toLowerCase().includes(q) ||
        (c.beforeValue ?? '').toLowerCase().includes(q) ||
        (c.afterValue ?? '').toLowerCase().includes(q)
      );
    });
  }, [data, search, categoryFilter, stateFilter, deptFilter]);

  const columns: ColumnDef<HistoricalChange, unknown>[] = [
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
      accessorKey: 'changeCategory',
      header: 'Category',
      cell: ({ row }) => (
        <span className="rounded-[6px] border border-[#2C2C30] bg-[#090909] px-2 py-0.5 text-[12px] font-medium text-[#FFFFFF]">
          {row.original.changeCategory}
        </span>
      ),
    },
    {
      accessorKey: 'changeState',
      header: 'State',
      cell: ({ row }) => {
        const st = row.original.changeState;
        const color =
          st === 'NEWLY_OBSERVED'
            ? '#FF2E2E'
            : st === 'CHANGED'
              ? '#F97316'
              : st === 'NOT_OBSERVED'
                ? '#F59E0B'
                : '#A3A3A3';
        return (
          <span className="text-[13px] font-medium" style={{ color }}>
            {formatChangeState(st)}
          </span>
        );
      },
    },
    {
      accessorKey: 'attribute',
      header: 'Attribute',
      cell: ({ row }) => <span className="text-[14px] text-[#FFFFFF]">{row.original.attribute}</span>,
    },
    {
      accessorKey: 'beforeValue',
      header: 'Previous Value',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#858585]">
          {row.original.beforeValue ?? '—'}
        </span>
      ),
    },
    {
      accessorKey: 'afterValue',
      header: 'Current Value',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
          {row.original.afterValue ?? 'Not Observed'}
        </span>
      ),
    },
    {
      accessorKey: 'department',
      header: 'Department',
      cell: ({ row }) => <span className="text-[14px] text-[#A3A3A3]">{row.original.department}</span>,
    },
  ];

  const countDelta = data ? data.toSnapshot.assetCount - data.fromSnapshot.assetCount : 0;
  const newlyObserved = data
    ? data.changes.filter((c) => c.changeState === 'NEWLY_OBSERVED').length
    : 0;
  const softwareChanges = data
    ? data.changes.filter((c) => c.changeCategory === 'Software').length
    : 0;
  const configChanges = data
    ? data.changes.filter((c) => c.changeCategory === 'Configuration').length
    : 0;

  return (
    <div className="space-y-6">
      <PageHeader
        title="History"
        meta={<DataSourceIndicator compact label="Synthetic Data" />}
        actions={
          <Button
            variant="default"
            size="sm"
            onClick={() => void handleCaptureSnapshot()}
            disabled={createSnapMut.isPending}
          >
            <Camera className="h-4 w-4" />
            {createSnapMut.isPending ? 'Capturing...' : 'Capture Snapshot'}
          </Button>
        }
      />

      {trend.length > 0 && (
        <ChartPanel title="Historical Snapshot Trend">
          <EChartBox option={trendOption} height={240} />
        </ChartPanel>
      )}

      {/* Timeline & Snapshot Selectors */}
      <section className="space-y-4 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 text-[16px] font-semibold text-[#FFFFFF]">
            <GitCompare className="h-5 w-5 text-[#FF2E2E]" />
            Snapshot Comparison Window
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <SnapshotSelector
              label="Previous"
              value={resolvedFrom}
              onChange={setFromSnapshotId}
              includeBaseline
            />
            <span className="text-[16px] text-[#858585]">→</span>
            <SnapshotSelector label="Current" value={resolvedTo} onChange={setToSnapshotId} />
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          {snapshots
            .slice(0, 3)
            .reverse()
            .map((snap) => (
              <div
                key={snap.id}
                className="flex items-center justify-between rounded-[8px] border border-[#2C2C30] bg-[#111111] px-4 py-3 text-[14px]"
              >
                <div>
                  <div className="font-medium text-[#FFFFFF]">{snap.label}</div>
                  <div className="font-mono-tech text-[12px] text-[#858585]">
                    {formatUtcTimestamp(snap.capturedAt)}
                  </div>
                </div>
                <span className="font-mono-tech text-[15px] font-semibold text-[#FF2E2E]">
                  {snap.assetCount} assets
                </span>
              </div>
            ))}
        </div>
      </section>

      {compQuery.isLoading ? (
        <LoadingSkeleton rows={6} />
      ) : compQuery.isError || !data ? (
        <ErrorState
          title="Snapshot Comparison Unavailable"
          description={
            (compQuery.error as Error | undefined)?.message ??
            'Select a valid earlier Previous snapshot and later Current snapshot.'
          }
          onRetry={() => void compQuery.refetch()}
        />
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <MetricPanel
              label="Asset Count Delta"
              value={`${countDelta >= 0 ? '+' : ''}${countDelta}`}
              sublabel={`${data.fromSnapshot.assetCount} → ${data.toSnapshot.assetCount} assets`}
              accentColor="#FFFFFF"
            />
            <MetricPanel label="Newly Observed" value={newlyObserved} accentColor="#FF2E2E" />
            <MetricPanel label="Software Updates" value={softwareChanges} />
            <MetricPanel label="Configuration Deltas" value={configChanges} accentColor="#EF4444" />
          </div>

      <FilterToolbar>
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search asset, attribute, or value..."
          className="w-72"
        />
        <NativeSelect
          aria-label="Filter by change category"
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
        >
          <option value="ALL">All Categories</option>
          <option value="Asset">Asset</option>
          <option value="Software">Software</option>
          <option value="Service">Service</option>
          <option value="Configuration">Configuration</option>
          <option value="Priority">Priority</option>
        </NativeSelect>
        <NativeSelect
          aria-label="Filter by change state"
          value={stateFilter}
          onChange={(e) => setStateFilter(e.target.value as 'ALL' | ChangeState)}
        >
          <option value="ALL">All States</option>
          <option value="NEWLY_OBSERVED">Newly Observed</option>
          <option value="CHANGED">Changed</option>
          <option value="NOT_OBSERVED">Not Observed</option>
          <option value="UNKNOWN">Unknown</option>
          <option value="REMOVED">Removed (Confirmed)</option>
        </NativeSelect>
        <NativeSelect
          aria-label="Filter by department"
          value={deptFilter}
          onChange={(e) => setDeptFilter(e.target.value as 'ALL' | DepartmentName)}
        >
          <option value="ALL">All Departments</option>
          <option value="Software Development">Software Development</option>
          <option value="IT Infrastructure">IT Infrastructure</option>
          <option value="Security Operations">Security Operations</option>
          <option value="Human Resources">Human Resources</option>
          <option value="Finance">Finance</option>
          <option value="Administration">Administration</option>
        </NativeSelect>
      </FilterToolbar>

      <DataTable
        data={filtered}
        columns={columns}
        pageSize={12}
        initialColumnVisibility={{ department: false, changeCategory: false }}
        onRowClick={(c) => setSelectedChange(c)}
      />

          <AiAssistPanel
            contextTitle="Historical Snapshot Delta Summary"
            assessmentId={assessmentId}
            fromSnapshotId={resolvedFrom}
            toSnapshotId={resolvedTo}
            actionLabel="Compare Snapshots"
            deterministicSummary={`Comparing ${data.fromSnapshot.label} (${data.fromSnapshot.assetCount} assets) against ${data.toSnapshot.label} (${data.toSnapshot.assetCount} assets) surfaces ${data.changes.length} recorded changes: ${newlyObserved} newly observed assets, ${softwareChanges} package updates, and ${configChanges} configuration state transitions.`}
          />

          {/* Drift Anomaly Alerts & Predictive Risk Forecasts (Phase 7) */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <section className="space-y-3 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5">
              <div>
                <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
                  Drift & Anomaly Alerts ({driftAlertsQuery.data?.data?.length ?? 0})
                </h3>
                <p className="text-[12px] text-[#858585]">
                  Deduplicated 60-minute window alerts with immutable underlying telemetry and analyst feedback.
                </p>
              </div>
              {(driftAlertsQuery.data?.data ?? []).slice(0, 6).map((alert) => (
                <div
                  key={alert.id}
                  className="space-y-2 rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3 text-[13px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-[#FFFFFF]">{alert.title}</span>
                    <span className="font-mono-tech text-[11px] text-[#F59E0B]">
                      {alert.ruleCode} ×{alert.occurrenceCount}
                    </span>
                  </div>
                  <p className="text-[12px] text-[#A3A3A3]">{alert.explanation}</p>
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    {alert.analystFeedback ? (
                      <span className="rounded border border-[#FF2E2E]/45 bg-[#240B0D] px-2 py-0.5 text-[11px] text-[#FF2E2E]">
                        Feedback: {alert.analystFeedback}
                      </span>
                    ) : (
                      <>
                        <button
                          type="button"
                          onClick={() =>
                            driftFeedbackMut.mutate({ alertId: alert.id, feedback: 'true_positive' })
                          }
                          className="rounded border border-[#2C2C30] bg-[#1C1C1C] px-2.5 py-1 text-[11px] font-medium text-[#FFFFFF] hover:border-[#FF2E2E]/65 hover:bg-[#242424]"
                        >
                          Confirm True Positive
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            driftFeedbackMut.mutate({ alertId: alert.id, feedback: 'false_positive' })
                          }
                          className="rounded border border-[#2C2C30] bg-[#151515] px-2.5 py-1 text-[11px] text-[#A3A3A3] hover:bg-[#242424]"
                        >
                          Mark False Positive
                        </button>
                      </>
                    )}
                  </div>
                </div>
              ))}
              {(driftAlertsQuery.data?.data ?? []).length === 0 && (
                <div className="text-[13px] text-[#858585]">
                  No security control regressions or exposure spikes detected in current window.
                </div>
              )}
            </section>

            <section className="space-y-3 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5">
              <div>
                <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
                  Predictive Risk Forecasts (Coverage & History Gated)
                </h3>
                <p className="text-[12px] text-[#858585]">
                  Forecasts require &gt;=4 historical observations and &gt;=70% coverage and are strictly separated from observed facts.
                </p>
              </div>
              {(driftPredictionsQuery.data?.data?.assetForecasts ?? []).slice(0, 6).map((fc) => (
                <div
                  key={fc.assetId}
                  className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3 text-[13px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-[#FFFFFF]">{fc.label}</span>
                    {fc.forecastAvailable ? (
                      <span className="rounded border border-[#FF2E2E]/45 bg-[#240B0D] px-2 py-0.5 font-mono-tech text-[11px] text-[#FF2E2E]">
                        Predicted: {fc.predictedNextScore}/100 ({fc.trendDirection})
                      </span>
                    ) : (
                      <span className="rounded border border-[#2C2C30] bg-[#1C1C1C] px-2 py-0.5 text-[11px] text-[#A3A3A3]">
                        Gated ({fc.observationCount}/{fc.requiredObservations} obs)
                      </span>
                    )}
                  </div>
                  <div className="mt-1 text-[11px] text-[#858585]">
                    {fc.forecastAvailable
                      ? `${fc.estimateNotice} · Slope: ${fc.slopePerObservation}/obs`
                      : fc.gateReason}
                  </div>
                </div>
              ))}
            </section>
          </div>
        </>
      )}

      <DetailDrawer
        open={selectedChange !== null}
        onClose={() => setSelectedChange(null)}
        title={selectedChange ? `${selectedChange.assetHostname} — ${selectedChange.attribute}` : ''}
        subtitle={
          selectedChange ? `${selectedChange.fromSnapshotId} → ${selectedChange.toSnapshotId}` : ''
        }
        widthClass="max-w-[540px]"
      >
        {selectedChange && (
          <div className="space-y-5 text-[14px]">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
                <div className="text-[12px] font-semibold text-[#858585]">
                  Previous ({selectedChange.fromSnapshotId})
                </div>
                <div className="mt-2 font-mono-tech text-[13px] text-[#A3A3A3]">
                  {selectedChange.beforeValue ?? 'Not present in baseline'}
                </div>
              </div>
              <div className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
                <div className="text-[12px] font-semibold text-[#858585]">
                  Current ({selectedChange.toSnapshotId})
                </div>
                <div className="mt-2 font-mono-tech text-[13px] text-[#FFFFFF]">
                  {selectedChange.afterValue ?? 'Not Observed'}
                </div>
              </div>
            </div>
            <div className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
              <div className="font-semibold text-[#FFFFFF]">Observation Note</div>
              <p className="mt-1.5 text-[#A3A3A3]">{selectedChange.note}</p>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
