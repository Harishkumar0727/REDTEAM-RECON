import { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import type { EChartsOption } from 'echarts';
import { useNavigate } from 'react-router-dom';
import { useWorkspace } from '@/app/useWorkspace';
import { ChartPanel, EChartBox } from '@/components/charts/ChartPanel';
import { DataTable } from '@/components/tables/DataTable';
import { AiAssistPanel } from '@/components/security/AiAssistPanel';
import {
  AssetLink,
  DataSourceIndicator,
  PriorityIndicator,
  SeverityIndicator,
} from '@/components/security/SecurityIndicators';
import {
  AwaitingIngestionPanel,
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
  CHART_AXIS_LABEL_BASE,
  CHART_COLORS,
  CHART_LEGEND_BASE,
  CHART_SPLIT_LINE,
  CHART_TOOLTIP_BASE,
} from '@/config/chartTheme';
import { PRIORITY_BANDS } from '@/config/constants';
import { useAssetsQuery, useRisksQuery, useWhatIfSimulationMutation } from '@/hooks/useReconQueries';
import type {
  BusinessCriticality,
  DepartmentName,
  PriorityBand,
  RiskAssessment,
  SeverityLevel,
} from '@/types/domain';
import { getPriorityColor } from '@/utils/formatters';

export function RiskIntelligencePage() {
  const navigate = useNavigate();
  const { assessmentId, snapshotId } = useWorkspace();
  const risksQuery = useRisksQuery(assessmentId, snapshotId);
  const assetsQuery = useAssetsQuery(assessmentId, snapshotId);

  const [search, setSearch] = useState('');
  const [bandFilter, setBandFilter] = useState<'ALL' | PriorityBand>('ALL');
  const [deptFilter, setDeptFilter] = useState<'ALL' | DepartmentName>('ALL');
  const [selectedRisk, setSelectedRisk] = useState<RiskAssessment | null>(null);
  const [appetiteThreshold, setAppetiteThreshold] = useState(70);
  const [simCritOverride, setSimCritOverride] = useState<string>('NONE');
  const whatIfMutation = useWhatIfSimulationMutation();

  const risks = useMemo(() => risksQuery.data?.data ?? [], [risksQuery.data]);
  const assets = useMemo(() => assetsQuery.data?.data ?? [], [assetsQuery.data]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...risks]
      .sort((a, b) => (b.compositeScore ?? -1) - (a.compositeScore ?? -1))
      .filter((r) => {
        if (bandFilter !== 'ALL' && r.priorityBand !== bandFilter) return false;
        if (deptFilter !== 'ALL' && r.department !== deptFilter) return false;
        if (!q) return true;
        return (
          r.findingTitle.toLowerCase().includes(q) ||
          r.assetHostname.toLowerCase().includes(q) ||
          r.department.toLowerCase().includes(q)
        );
      });
  }, [risks, search, bandFilter, deptFilter]);

  const deptPriorityOption = useMemo<EChartsOption>(() => {
    const depts: DepartmentName[] = [
      'Software Development',
      'IT Infrastructure',
      'Security Operations',
      'Human Resources',
      'Finance',
      'Administration',
    ];
    return {
      tooltip: { ...CHART_TOOLTIP_BASE, trigger: 'axis' },
      legend: { ...CHART_LEGEND_BASE, top: 0, right: 0 },
      grid: { left: 168, right: 24, top: 36, bottom: 28 },
      xAxis: {
        type: 'value',
        splitLine: CHART_SPLIT_LINE,
        axisLabel: CHART_AXIS_LABEL_BASE,
      },
      yAxis: {
        type: 'category',
        data: depts,
        axisLine: { lineStyle: { color: CHART_COLORS.border } },
        axisLabel: CHART_AXIS_LABEL_BASE,
      },
      series: (['Critical', 'High', 'Medium', 'Low'] as PriorityBand[]).map((band) => ({
        name: band,
        type: 'bar',
        stack: 'prio',
        barMaxWidth: 20,
        itemStyle: { color: getPriorityColor(band) },
        data: depts.map(
          (d) => risks.filter((r) => r.department === d && r.priorityBand === band).length,
        ),
      })),
    };
  }, [risks]);

  const assetBands = useMemo(() => {
    const critical = assets.filter((a) => a.investigationPriority === 'Critical').length;
    const high = assets.filter((a) => a.investigationPriority === 'High').length;
    const medium = assets.filter((a) => a.investigationPriority === 'Medium').length;
    const low = assets.filter((a) => a.investigationPriority === 'Low').length;
    const insufficient = assets.length - critical - high - medium - low;
    return { critical, high, medium, low, insufficient };
  }, [assets]);

  const filteredAssets = useMemo(() => {
    const q = search.trim().toLowerCase();
    return [...assets]
      .sort((a, b) => (b.riskScore ?? -1) - (a.riskScore ?? -1) || b.findingsCount - a.findingsCount)
      .filter((a) => {
        if (bandFilter !== 'ALL' && a.investigationPriority !== bandFilter) return false;
        if (deptFilter !== 'ALL' && a.department !== deptFilter) return false;
        if (!q) return true;
        return (
          a.hostname.toLowerCase().includes(q) ||
          a.primaryIp.toLowerCase().includes(q) ||
          a.department.toLowerCase().includes(q)
        );
      });
  }, [assets, search, bandFilter, deptFilter]);

  const matrixCriticalities: BusinessCriticality[] = ['Critical', 'High', 'Medium', 'Low'];
  const matrixSeverities: SeverityLevel[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

  const columns: ColumnDef<RiskAssessment, unknown>[] = [
    {
      accessorKey: 'findingTitle',
      header: 'Finding / Rule',
      cell: ({ row }) => (
        <span
          className="block max-w-[220px] truncate font-medium text-[#FFFFFF]"
          title={row.original.findingTitle}
        >
          {row.original.findingTitle}
        </span>
      ),
    },
    {
      accessorKey: 'findingType',
      header: 'Category',
      cell: ({ row }) => <span className="text-[14px] text-[#A3A3A3]">{row.original.findingType}</span>,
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
      accessorKey: 'department',
      header: 'Department',
      cell: ({ row }) => <span className="text-[14px] text-[#A3A3A3]">{row.original.department}</span>,
    },
    {
      accessorKey: 'severity',
      header: 'Severity (40%)',
      cell: ({ row }) => <SeverityIndicator severity={row.original.severity} />,
    },
    {
      accessorKey: 'businessCriticality',
      header: 'Criticality (25%)',
      cell: ({ row }) => (
        <span className="text-[14px] text-[#FFFFFF]">{row.original.businessCriticality}</span>
      ),
    },
    {
      accessorKey: 'priorityBand',
      header: 'Priority',
      cell: ({ row }) => (
        <PriorityIndicator
          priority={row.original.priorityBand}
          score={row.original.compositeScore}
        />
      ),
    },
    {
      accessorKey: 'scoreCoveragePercent',
      header: 'Coverage',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#A3A3A3]">
          {row.original.scoreCoveragePercent}%
        </span>
      ),
    },
  ];

  if (risksQuery.isLoading) return <LoadingSkeleton rows={8} />;
  if (risksQuery.isError) {
    return (
      <ErrorState
        description={(risksQuery.error as Error).message}
        onRetry={() => void risksQuery.refetch()}
      />
    );
  }

  const criticalCount = risks.filter((r) => r.priorityBand === 'Critical').length;
  const highCount = risks.filter((r) => r.priorityBand === 'High').length;
  const mediumLowCount = risks.filter(
    (r) => r.priorityBand === 'Medium' || r.priorityBand === 'Low',
  ).length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Risk Intelligence"
        meta={
          <div className="flex items-center gap-2">
            <DataSourceIndicator compact label="Synthetic Data" />
            <InfoHint label="Risk scoring formula">
              Weighted model: Severity (40%), Criticality (25%), Exposure (20%), Threat Context
              (15%). Investigation prioritization score — not an official CVSS calculation.
            </InfoHint>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricPanel label="Assessed Assets" value={assets.length} accentColor="#FF2E2E" />
        <MetricPanel label="Scored Findings" value={risks.length} />
        <MetricPanel label="Critical / High Findings" value={criticalCount + highCount} accentColor="#EF4444" />
        <MetricPanel label="Medium / Low Findings" value={mediumLowCount} accentColor="#F59E0B" />
      </div>

      {assets.length === 0 ? (
        <AwaitingIngestionPanel
          contextLabel="Risk Intelligence"
          onNavigateDataSources={() => navigate('/data-sources')}
        />
      ) : (
        <>
          {/* Asset Priority Distribution Bar (Assets vs Findings kept distinct) */}
          <section className="flex flex-wrap items-center justify-between gap-4 rounded-[10px] border border-[#2C2C30] bg-[#151515] px-5 py-3.5 text-[13px]">
            <span className="font-semibold text-[#FFFFFF]">Asset Priority Distribution</span>
            <div className="flex flex-wrap items-center gap-5 tabular-nums">
              <span className="text-[#EF4444]">
                Critical: <strong>{assetBands.critical}</strong>
              </span>
              <span className="text-[#F97316]">
                High: <strong>{assetBands.high}</strong>
              </span>
              <span className="text-[#F59E0B]">
                Medium: <strong>{assetBands.medium}</strong>
              </span>
              <span className="text-[#FF2E2E]">
                Low: <strong>{assetBands.low}</strong>
              </span>
              {assetBands.insufficient > 0 && (
                <span className="text-[#A3A3A3]">
                  Insufficient Evidence: <strong>{assetBands.insufficient}</strong>
                </span>
              )}
            </div>
          </section>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <ChartPanel title="Department Finding Priority Breakdown">
              <EChartBox option={deptPriorityOption} height={280} />
            </ChartPanel>

            {/* Criticality vs Severity Matrix */}
            <section className="rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5">
              <h3 className="mb-3 text-[17px] font-semibold text-[#FFFFFF]">
                Criticality vs Severity Matrix
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-center text-[14px]">
                  <thead>
                    <tr className="border-b border-[#2C2C30] bg-[#1C1C1C] text-[13px] font-semibold text-[#A3A3A3]">
                      <th className="p-3 text-left">Criticality \ Severity</th>
                      {matrixSeverities.map((s) => (
                        <th key={s} className="p-3">
                          {s.charAt(0) + s.slice(1).toLowerCase()}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {matrixCriticalities.map((crit) => (
                      <tr key={crit} className="border-b border-[#1E1E22]">
                        <td className="p-3 text-left font-medium text-[#FFFFFF]">{crit}</td>
                        {matrixSeverities.map((sev) => {
                          const count = risks.filter(
                            (r) => r.businessCriticality === crit && r.severity === sev,
                          ).length;
                          const hot =
                            (crit === 'Critical' && (sev === 'CRITICAL' || sev === 'HIGH')) ||
                            (crit === 'High' && sev === 'CRITICAL');
                          return (
                            <td
                              key={sev}
                              className="border-l border-[#1E1E22] p-3 font-mono-tech text-[15px] font-medium tabular-nums"
                              style={{
                                backgroundColor:
                                  count === 0
                                    ? '#090909'
                                    : hot
                                      ? 'rgba(239, 68, 68, 0.22)'
                                      : '#1C1C1C',
                                color: count === 0 ? '#858585' : '#FFFFFF',
                              }}
                            >
                              {count}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>

          {/* Non-Mutating What-If Sensitivity Simulation */}
          <section className="rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
                  What-If Risk Sensitivity Explorer (Simulation Only)
                </h3>
                <p className="text-[12px] text-[#858585]">
                  Preview hypothetical appetite thresholds or criticality changes without modifying persisted finding scores.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2.5">
                <NativeSelect
                  aria-label="Simulate business criticality override"
                  value={simCritOverride}
                  onChange={(e) => setSimCritOverride(e.target.value)}
                >
                  <option value="NONE">Keep Observed Criticality</option>
                  <option value="Critical">Assume Critical Assets</option>
                  <option value="High">Assume High Criticality</option>
                  <option value="Medium">Assume Medium Criticality</option>
                </NativeSelect>
                <NativeSelect
                  aria-label="Risk appetite threshold"
                  value={String(appetiteThreshold)}
                  onChange={(e) => setAppetiteThreshold(Number(e.target.value))}
                >
                  <option value="50">Appetite Threshold: 50</option>
                  <option value="70">Appetite Threshold: 70</option>
                  <option value="85">Appetite Threshold: 85</option>
                </NativeSelect>
                <button
                  type="button"
                  onClick={() =>
                    whatIfMutation.mutate({
                      assessmentId,
                      snapshotId,
                      criticalityOverride: simCritOverride === 'NONE' ? null : simCritOverride,
                      riskAppetite: appetiteThreshold,
                    })
                  }
                  disabled={whatIfMutation.isPending}
                  className="h-10 rounded-[8px] bg-[#FF2E2E] px-4 text-[13px] font-semibold text-[#090909] transition-colors hover:bg-[#FF5252] disabled:opacity-50"
                >
                  {whatIfMutation.isPending ? 'Simulating...' : 'Run What-If Preview'}
                </button>
              </div>
            </div>
            {whatIfMutation.data?.data && (
              <div className="mt-4 grid grid-cols-1 gap-3 border-t border-[#1E1E22] pt-4 text-[13px] sm:grid-cols-3">
                <div className="rounded border border-[#2C2C30] bg-[#111111] p-3">
                  <span className="text-[#858585]">Avg Score (Before → After)</span>
                  <div className="mt-1 font-mono-tech text-[15px] text-[#FFFFFF]">
                    {whatIfMutation.data.data.summary.averageScoreBefore ?? 'N/A'} →{' '}
                    {whatIfMutation.data.data.summary.averageScoreAfter ?? 'N/A'}
                  </div>
                </div>
                <div className="rounded border border-[#2C2C30] bg-[#111111] p-3">
                  <span className="text-[#858585]">Above Appetite ({appetiteThreshold})</span>
                  <div className="mt-1 font-mono-tech text-[15px] text-[#F59E0B]">
                    {whatIfMutation.data.data.summary.aboveAppetiteBefore} →{' '}
                    {whatIfMutation.data.data.summary.aboveAppetiteAfter}
                  </div>
                </div>
                <div className="rounded border border-[#2C2C30] bg-[#111111] p-3">
                  <span className="text-[#858585]">Persisted Changes</span>
                  <div className="mt-1 font-mono-tech text-[15px] text-[#FF2E2E]">
                    None (Read-Only Simulation)
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* Assets by Priority */}
          <section className="rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5">
            <div className="mb-3 flex items-center justify-between gap-2">
              <h2 className="text-[18px] font-semibold text-[#FFFFFF]">
                Asset Investigation Priorities ({filteredAssets.length})
              </h2>
            </div>
            {filteredAssets.length === 0 ? (
              <p className="py-4 text-center text-[14px] text-[#858585]">
                No assets match the selected priority or department filter.
              </p>
            ) : (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {filteredAssets.slice(0, 12).map((a) => (
                  <div
                    key={a.id}
                    className="flex items-center justify-between gap-3 rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3.5"
                  >
                    <AssetLink assetId={a.id} hostname={a.hostname} subtext={a.primaryIp} />
                    <div className="text-right">
                      <PriorityIndicator priority={a.investigationPriority} score={a.riskScore} />
                      <div className="mt-1 text-[12px] text-[#858585]">
                        {a.businessCriticality} · {a.findingsCount} findings
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <FilterToolbar>
            <SearchInput
              value={search}
              onChange={setSearch}
              placeholder="Search finding, asset, or department..."
              className="w-72"
            />
            <NativeSelect
              aria-label="Filter by priority band"
              value={bandFilter}
              onChange={(e) => setBandFilter(e.target.value as 'ALL' | PriorityBand)}
            >
              <option value="ALL">All Priority Bands</option>
              {PRIORITY_BANDS.map((b) => (
                <option key={b.label} value={b.label}>
                  {b.label} ({b.min}–{b.max})
                </option>
              ))}
              <option value="Insufficient Evidence">Insufficient Evidence</option>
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
            initialColumnVisibility={{ department: false, findingType: false }}
            onRowClick={(r) => setSelectedRisk(r)}
            emptyMessage="No scored findings match the selected filter (zero-finding Low assets carry baseline score 0)."
          />
        </>
      )}

      <AiAssistPanel
        contextTitle="Investigation Priority Guidance"
        assessmentId={assessmentId}
        snapshotId={snapshotId}
        deterministicSummary={
          risks.length === 0
            ? 'No risk assessments scored yet.'
            : `Backend scoring identifies ${criticalCount} Critical (85–100) and ${highCount} High (70–84) items in snapshot ${snapshotId}. Scores reflect deterministic backend weighting over persisted findings.`
        }
      />

      <DetailDrawer
        open={selectedRisk !== null}
        onClose={() => setSelectedRisk(null)}
        title={selectedRisk?.findingTitle ?? ''}
        subtitle={selectedRisk ? `${selectedRisk.assetHostname} · Factor Breakdown` : ''}
        widthClass="max-w-[560px]"
      >
        {selectedRisk && (
          <div className="space-y-5 text-[14px]">
            <div className="flex items-center justify-between rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
              <div>
                <div className="text-[12px] font-medium text-[#858585]">Composite Score</div>
                <div className="font-mono-tech text-[28px] font-semibold text-[#FFFFFF]">
                  {selectedRisk.compositeScore} / 100
                </div>
              </div>
              <PriorityIndicator priority={selectedRisk.priorityBand} />
            </div>

            <div className="space-y-3.5 rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[15px] font-semibold text-[#FFFFFF]">
                  Weighted Factor Breakdown
                </span>
                {selectedRisk.policyVersion && (
                  <span className="font-mono-tech text-[11px] text-[#858585]">
                    {selectedRisk.policyVersion}
                  </span>
                )}
              </div>
              {(
                [
                  [
                    'Finding Severity',
                    '40%',
                    selectedRisk.effectiveWeights?.severity,
                    selectedRisk.severityScore,
                  ],
                  [
                    'Business Criticality',
                    '25%',
                    selectedRisk.effectiveWeights?.businessCriticality,
                    selectedRisk.businessCriticalityScore,
                  ],
                  [
                    'Observed Exposure',
                    '20%',
                    selectedRisk.effectiveWeights?.observedExposure,
                    selectedRisk.observedExposureScore,
                  ],
                  [
                    'Threat Context',
                    '15%',
                    selectedRisk.effectiveWeights?.threatContext,
                    selectedRisk.threatContextScore,
                  ],
                ] as const
              ).map(([title, origPct, effWeight, val]) => {
                const isKnown = typeof val === 'number';
                const effLabel =
                  typeof effWeight === 'number'
                    ? `base ${origPct} → eff ${(effWeight * 100).toFixed(1)}%`
                    : `${origPct} weight`;
                return (
                  <div key={title} className="space-y-1.5">
                    <div className="flex justify-between text-[13px]">
                      <span className="text-[#A3A3A3]">
                        {title}{' '}
                        <span className="font-mono-tech text-[11px] text-[#858585]">
                          ({effLabel})
                        </span>
                      </span>
                      <span
                        className={`font-mono-tech ${
                          isKnown ? 'text-[#FFFFFF]' : 'text-[#F59E0B]'
                        }`}
                      >
                        {isKnown ? `${val} / 100` : 'Unknown (Excluded)'}
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded bg-[#090909]">
                      <div
                        className={isKnown ? 'h-full bg-[#FF2E2E]' : 'h-full bg-[#F59E0B]/40'}
                        style={{ width: isKnown ? `${val}%` : '100%' }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="grid grid-cols-2 gap-4 text-[14px]">
              <div className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3.5">
                <span className="block text-[12px] text-[#858585]">Score Coverage</span>
                <span className="mt-1 block font-mono-tech text-[16px] font-semibold text-[#FFFFFF]">
                  {selectedRisk.scoreCoveragePercent}%
                </span>
              </div>
              <div className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3.5">
                <span className="block text-[12px] text-[#858585]">Evidence Confidence & Appetite</span>
                <span className="mt-1 block font-mono-tech text-[15px] font-semibold text-[#FFFFFF]">
                  {selectedRisk.evidenceConfidence} · {selectedRisk.appetiteStatus ?? 'Within Tolerance'}
                </span>
              </div>
            </div>
            {(selectedRisk.kevApplied || typeof selectedRisk.epssSignal === 'number') && (
              <div className="flex flex-wrap gap-2 text-[12px]">
                {selectedRisk.kevApplied && (
                  <span className="rounded border border-[#EF4444]/40 bg-[#EF4444]/15 px-2 py-1 font-medium text-[#FCA5A5]">
                    CISA KEV Confirmed Exploited
                  </span>
                )}
                {typeof selectedRisk.epssSignal === 'number' && (
                  <span className="rounded border border-[#F59E0B]/40 bg-[#F59E0B]/15 px-2 py-1 font-mono-tech text-[#FCD34D]">
                    EPSS Probability: {(selectedRisk.epssSignal * 100).toFixed(1)}%
                  </span>
                )}
              </div>
            )}

            {selectedRisk.insufficientEvidence && (
              <div className="rounded-[8px] border border-[#EF4444]/40 bg-[#7F1D1D]/40 p-3.5 text-[13px] text-[#FCA5A5]">
                <span className="font-semibold">Insufficient Evidence: </span>
                Telemetry coverage is below 70%. Treat this investigation score as provisional.
              </div>
            )}

            {selectedRisk.missingFactors.length > 0 && (
              <div className="rounded-[8px] border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-3.5 text-[13px] text-[#FCD34D]">
                <span className="font-semibold">Missing Factors: </span>
                {selectedRisk.missingFactors.join(', ')}
              </div>
            )}

            <div>
              <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">Explanation</h3>
              <p className="rounded-[8px] border border-[#2C2C30] bg-[#090909] p-4 leading-relaxed text-[#FFFFFF]">
                {selectedRisk.explanation}
              </p>
              <p className="mt-2.5 text-[12px] text-[#858585]">
                Notice: This custom investigation priority score (40/25/20/15 weights) is an internal
                backend triage heuristic and is not an official CVSS score.
              </p>
            </div>

            <AiAssistPanel
              contextTitle={selectedRisk.findingTitle}
              assessmentId={assessmentId}
              snapshotId={snapshotId}
              riskId={selectedRisk.id}
              actionLabel="Explain Risk Breakdown"
              deterministicSummary={selectedRisk.explanation}
            />
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
