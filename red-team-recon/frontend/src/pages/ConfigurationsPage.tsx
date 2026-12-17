import { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import type { EChartsOption } from 'echarts';
import { useNavigate } from 'react-router-dom';
import { useWorkspace } from '@/app/useWorkspace';
import { ChartPanel, EChartBox } from '@/components/charts/ChartPanel';
import { DataTable } from '@/components/tables/DataTable';
import {
  AssetLink,
  ConfigResultIndicator,
  DataSourceIndicator,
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
import {
  useConfigurationsQuery,
  useCreateRuleExceptionMutation,
  usePolicyPacksQuery,
  useRuleExceptionsQuery,
} from '@/hooks/useReconQueries';
import type {
  ConfigCheckResult,
  ConfigurationFinding,
  DepartmentName,
  SeverityLevel,
} from '@/types/domain';

export function ConfigurationsPage() {
  const navigate = useNavigate();
  const { assessmentId, snapshotId } = useWorkspace();
  const cfgQuery = useConfigurationsQuery(assessmentId, snapshotId);
  const packsQuery = usePolicyPacksQuery();
  const exceptionsQuery = useRuleExceptionsQuery(assessmentId);
  const createExceptionMutation = useCreateRuleExceptionMutation();

  const [search, setSearch] = useState('');
  const [resultFilter, setResultFilter] = useState<'ALL' | ConfigCheckResult>('ALL');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | SeverityLevel>('ALL');
  const [packFilter, setPackFilter] = useState('ALL');
  const [familyFilter, setFamilyFilter] = useState('ALL');
  const [exceptionFilter, setExceptionFilter] = useState<'ALL' | 'WITH_EXCEPTION' | 'NO_EXCEPTION'>('ALL');
  const [departmentFilter, setDepartmentFilter] = useState<'ALL' | DepartmentName>('ALL');
  const [ruleFilter, setRuleFilter] = useState('ALL');
  const [selectedRule, setSelectedRule] = useState<ConfigurationFinding | null>(null);
  const [excReason, setExcReason] = useState('');

  const items = useMemo(() => cfgQuery.data?.data ?? [], [cfgQuery.data]);
  const packs = useMemo(() => packsQuery.data?.data ?? [], [packsQuery.data]);
  const exceptions = useMemo(() => exceptionsQuery.data?.data ?? [], [exceptionsQuery.data]);

  const counts = useMemo(
    () => ({
      pass: items.filter((i) => i.result === 'PASS').length,
      fail: items.filter((i) => i.result === 'FAIL').length,
      unknown: items.filter((i) => i.result === 'UNKNOWN').length,
      na: items.filter((i) => i.result === 'NOT_APPLICABLE').length,
    }),
    [items],
  );

  const ruleIds = useMemo(() => Array.from(new Set(items.map((i) => i.ruleId))).sort(), [items]);
  const families = useMemo(
    () => Array.from(new Set(items.map((i) => i.ruleFamily ?? i.category))).sort(),
    [items],
  );
  const packIds = useMemo(
    () =>
      Array.from(
        new Set([...packs.map((p) => p.id), ...items.map((i) => i.policyPackId ?? 'baseline')]),
      ).sort(),
    [packs, items],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((c) => {
      if (resultFilter !== 'ALL' && c.result !== resultFilter) return false;
      if (severityFilter !== 'ALL' && c.severity !== severityFilter) return false;
      if (packFilter !== 'ALL' && (c.policyPackId ?? 'baseline') !== packFilter) return false;
      if (familyFilter !== 'ALL' && (c.ruleFamily ?? c.category) !== familyFilter) return false;
      if (exceptionFilter === 'WITH_EXCEPTION' && !c.exceptionStatus) return false;
      if (exceptionFilter === 'NO_EXCEPTION' && Boolean(c.exceptionStatus)) return false;
      if (departmentFilter !== 'ALL' && c.department !== departmentFilter) return false;
      if (ruleFilter !== 'ALL' && c.ruleId !== ruleFilter) return false;
      if (!q) return true;
      return (
        c.ruleId.toLowerCase().includes(q) ||
        c.ruleTitle.toLowerCase().includes(q) ||
        c.assetHostname.toLowerCase().includes(q) ||
        (c.observedValue ?? '').toLowerCase().includes(q)
      );
    });
  }, [
    items,
    search,
    resultFilter,
    severityFilter,
    packFilter,
    familyFilter,
    exceptionFilter,
    departmentFilter,
    ruleFilter,
  ]);

  const deptOption = useMemo<EChartsOption>(() => {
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
      series: [
        {
          name: 'Passed',
          type: 'bar',
          stack: 'cfg',
          barMaxWidth: 20,
          itemStyle: { color: CHART_COLORS.passed },
          data: depts.map((d) => items.filter((i) => i.department === d && i.result === 'PASS').length),
        },
        {
          name: 'Failed',
          type: 'bar',
          stack: 'cfg',
          barMaxWidth: 20,
          itemStyle: { color: CHART_COLORS.critical },
          data: depts.map((d) => items.filter((i) => i.department === d && i.result === 'FAIL').length),
        },
        {
          name: 'Unknown',
          type: 'bar',
          stack: 'cfg',
          barMaxWidth: 20,
          itemStyle: { color: CHART_COLORS.unknown },
          data: depts.map(
            (d) => items.filter((i) => i.department === d && i.result === 'UNKNOWN').length,
          ),
        },
      ],
    };
  }, [items]);

  const columns: ColumnDef<ConfigurationFinding, unknown>[] = [
    {
      accessorKey: 'ruleId',
      header: 'Rule ID',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#E5E7EB]">{row.original.ruleId}</span>
      ),
    },
    {
      accessorKey: 'ruleTitle',
      header: 'Rule Title',
      cell: ({ row }) => (
        <span className="text-[14px] font-medium text-[#FFFFFF]">{row.original.ruleTitle}</span>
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
      accessorKey: 'observedValue',
      header: 'Observed Value',
      cell: ({ row }) => (
        <span className="block max-w-[180px] font-mono-tech text-[13px] text-[#A3A3A3]">
          {row.original.observedValue ?? 'Unknown (Missing Telemetry)'}
        </span>
      ),
    },
    {
      accessorKey: 'expectedValue',
      header: 'Expected Value',
      cell: ({ row }) => (
        <span className="block max-w-[180px] font-mono-tech text-[13px] text-[#FFFFFF]">
          {row.original.expectedValue}
        </span>
      ),
    },
    {
      accessorKey: 'result',
      header: 'Result',
      cell: ({ row }) => (
        <div className="flex flex-col gap-1">
          <ConfigResultIndicator result={row.original.result} />
          {row.original.unknownReason && (
            <span className="font-mono-tech text-[11px] text-[#A3A3A3]">
              {row.original.unknownReason}
            </span>
          )}
          {row.original.exceptionStatus && (
            <span className="inline-block w-fit rounded border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-1.5 py-0.5 text-[10px] font-medium text-[#F59E0B]">
              Exc: {row.original.exceptionStatus}
            </span>
          )}
        </div>
      ),
    },
    {
      accessorKey: 'severity',
      header: 'Severity',
      cell: ({ row }) => <SeverityIndicator severity={row.original.severity} />,
    },
    {
      accessorKey: 'evidence',
      header: 'Evidence',
      cell: ({ row }) => (
        <span
          className="block max-w-[220px] truncate text-[13px] text-[#858585]"
          title={row.original.evidence}
        >
          {row.original.evidence}
        </span>
      ),
    },
  ];

  if (cfgQuery.isLoading) return <LoadingSkeleton rows={8} />;
  if (cfgQuery.isError) {
    return (
      <ErrorState
        description={(cfgQuery.error as Error).message}
        onRetry={() => void cfgQuery.refetch()}
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Configuration"
        meta={
          <div className="flex items-center gap-2">
            <DataSourceIndicator compact label="Synthetic Data" />
            <InfoHint label="Baseline evaluation rules">
              Evaluates collected host settings against security baseline rules. Missing telemetry is
              tracked as Unknown rather than Failed.
            </InfoHint>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricPanel label="Passed" value={counts.pass} accentColor="#22C55E" />
        <MetricPanel label="Failed" value={counts.fail} accentColor="#EF4444" />
        <MetricPanel label="Unknown" value={counts.unknown} accentColor="#A3A3A3" />
        <MetricPanel label="Not Applicable" value={counts.na} accentColor="#858585" />
      </div>

      {items.length === 0 ? (
        <AwaitingIngestionPanel
          contextLabel="Configuration"
          onNavigateDataSources={() => navigate('/data-sources')}
        />
      ) : (
        <>
          <ChartPanel title="Department Posture">
            <EChartBox option={deptOption} height={280} />
          </ChartPanel>

          <FilterToolbar>
            <SearchInput
              value={search}
              onChange={setSearch}
              placeholder="Search rule, asset, or observed value..."
              className="w-72"
            />
            <NativeSelect
              aria-label="Filter by policy pack"
              value={packFilter}
              onChange={(e) => setPackFilter(e.target.value)}
            >
              <option value="ALL">All Policy Packs</option>
              {packIds.map((p) => (
                <option key={p} value={p}>
                  Pack: {p}
                </option>
              ))}
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by rule family"
              value={familyFilter}
              onChange={(e) => setFamilyFilter(e.target.value)}
            >
              <option value="ALL">All Families</option>
              {families.map((f) => (
                <option key={f} value={f}>
                  {f}
                </option>
              ))}
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as 'ALL' | SeverityLevel)}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by exception state"
              value={exceptionFilter}
              onChange={(e) =>
                setExceptionFilter(e.target.value as 'ALL' | 'WITH_EXCEPTION' | 'NO_EXCEPTION')
              }
            >
              <option value="ALL">All Exceptions ({exceptions.length})</option>
              <option value="WITH_EXCEPTION">Has Approved Exception</option>
              <option value="NO_EXCEPTION">No Exception</option>
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by result"
              value={resultFilter}
              onChange={(e) => setResultFilter(e.target.value as 'ALL' | ConfigCheckResult)}
            >
              <option value="ALL">All Results</option>
              <option value="FAIL">Failed</option>
              <option value="PASS">Passed</option>
              <option value="UNKNOWN">Unknown</option>
              <option value="NOT_APPLICABLE">Not Applicable</option>
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by rule ID"
              value={ruleFilter}
              onChange={(e) => setRuleFilter(e.target.value)}
            >
              <option value="ALL">All Rules</option>
              {ruleIds.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by department"
              value={departmentFilter}
              onChange={(e) => setDepartmentFilter(e.target.value as 'ALL' | DepartmentName)}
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
            initialColumnVisibility={{ ruleId: false, evidence: false }}
            onRowClick={(c) => setSelectedRule(c)}
          />
        </>
      )}

      <DetailDrawer
        open={selectedRule !== null}
        onClose={() => setSelectedRule(null)}
        title={selectedRule ? `${selectedRule.ruleId} — ${selectedRule.ruleTitle}` : ''}
        subtitle={selectedRule ? `${selectedRule.assetHostname} (${selectedRule.department})` : ''}
        widthClass="max-w-[560px]"
      >
        {selectedRule && (
          <div className="space-y-5 text-[14px]">
            <div className="flex items-center gap-2.5">
              <ConfigResultIndicator result={selectedRule.result} />
              <SeverityIndicator severity={selectedRule.severity} />
            </div>
            <div>
              <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">Rule Description</h3>
              <p className="text-[#FFFFFF]">{selectedRule.ruleDescription}</p>
            </div>
            <div className="space-y-2.5 rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4 text-[14px]">
              <div className="flex justify-between gap-4">
                <span className="text-[#858585]">Policy Pack & Family</span>
                <span className="text-right font-mono-tech text-[13px] text-[#FFFFFF]">
                  {selectedRule.policyPackId ?? 'baseline'} v{selectedRule.policyVersion ?? '2.1.0'} ·{' '}
                  {selectedRule.ruleFamily ?? selectedRule.category}
                </span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-[#858585]">Rule Version & Benchmark Ref</span>
                <span className="text-right font-mono-tech text-[13px] text-[#FFFFFF]">
                  v{selectedRule.ruleVersion ?? '2.1'} ·{' '}
                  {selectedRule.benchmarkRef ?? selectedRule.referenceDoc ?? 'Project Baseline'}
                </span>
              </div>
              {selectedRule.unknownReason && (
                <div className="flex justify-between gap-4">
                  <span className="text-[#858585]">Unknown Telemetry Reason</span>
                  <span className="font-mono-tech text-[13px] text-[#F59E0B]">
                    {selectedRule.unknownReason}
                  </span>
                </div>
              )}
              {selectedRule.exceptionId && (
                <div className="flex justify-between gap-4">
                  <span className="text-[#858585]">Active Rule Exception</span>
                  <span className="font-mono-tech text-[13px] text-[#F59E0B]">
                    {selectedRule.exceptionId} ({selectedRule.exceptionStatus})
                  </span>
                </div>
              )}
              {selectedRule.evidenceId && (
                <div className="flex justify-between gap-4">
                  <span className="text-[#858585]">Evidence Record ID</span>
                  <span className="font-mono-tech text-[13px] text-[#FF2E2E]">
                    {selectedRule.evidenceId}
                  </span>
                </div>
              )}
              <div className="flex justify-between gap-4">
                <span className="text-[#858585]">Applicable Systems</span>
                <span className="text-right">{selectedRule.applicableSystems}</span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-[#858585]">Expected Configuration</span>
                <span className="font-mono-tech text-[13px] text-[#FF2E2E]">
                  {selectedRule.expectedValue}
                </span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-[#858585]">Observed Configuration</span>
                <span className="font-mono-tech text-[13px] text-[#F59E0B]">
                  {selectedRule.observedValue ?? 'Unknown (Telemetry Missing)'}
                </span>
              </div>
            </div>
            {selectedRule.rationale && (
              <div>
                <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">Security Rationale</h3>
                <p className="text-[13px] leading-relaxed text-[#A3A3A3]">{selectedRule.rationale}</p>
              </div>
            )}
            <div>
              <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">
                Supporting Evidence
              </h3>
              <p className="rounded-[8px] border border-[#2C2C30] bg-[#090909] p-4 font-mono-tech text-[13px] text-[#A3A3A3]">
                {selectedRule.evidence}
              </p>
            </div>
            <div>
              <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">Recommendation</h3>
              <p className="text-[#FFFFFF]">{selectedRule.recommendation}</p>
              <p className="mt-2.5 text-[12px] text-[#858585]">
                Advisory mapping only; passive baseline rule check does not represent formal CIS,
                NIST, or ISO compliance certification.
              </p>
            </div>
            {selectedRule.result === 'FAIL' && !selectedRule.exceptionId && snapshotId === 'current' && (
              <div className="space-y-2 rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
                <h3 className="text-[13px] font-semibold text-[#FFFFFF]">
                  Request Time-Bounded Rule Exception
                </h3>
                <input
                  type="text"
                  value={excReason}
                  onChange={(e) => setExcReason(e.target.value)}
                  placeholder="Justification (compensating control & expiry rationale)..."
                  className="w-full rounded border border-[#2C2C30] bg-[#090909] px-3 py-2 text-[13px] text-[#FFFFFF] placeholder:text-[#858585] focus:border-[#FF2E2E] focus:outline-none"
                />
                <button
                  type="button"
                  disabled={excReason.trim().length < 5 || createExceptionMutation.isPending}
                  onClick={() => {
                    createExceptionMutation.mutate(
                      {
                        assessmentId,
                        assetId: selectedRule.assetId,
                        ruleId: selectedRule.ruleId,
                        owner: 'Security Engineering',
                        reason: excReason.trim(),
                        expiresDays: 30,
                      },
                      { onSuccess: () => setExcReason('') },
                    );
                  }}
                  className="rounded-[8px] bg-[#FF2E2E] px-3.5 py-2 text-[12px] font-semibold text-[#090909] transition-colors hover:bg-[#FF5252] disabled:opacity-45"
                >
                  {createExceptionMutation.isPending ? 'Submitting...' : 'Submit 30-Day Exception Request'}
                </button>
              </div>
            )}
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
