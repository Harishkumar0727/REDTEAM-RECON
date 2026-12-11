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
import { useConfigurationsQuery } from '@/hooks/useReconQueries';
import type { ConfigCheckResult, ConfigurationFinding, DepartmentName } from '@/types/domain';

export function ConfigurationsPage() {
  const navigate = useNavigate();
  const { assessmentId, snapshotId } = useWorkspace();
  const cfgQuery = useConfigurationsQuery(assessmentId, snapshotId);

  const [search, setSearch] = useState('');
  const [resultFilter, setResultFilter] = useState<'ALL' | ConfigCheckResult>('ALL');
  const [departmentFilter, setDepartmentFilter] = useState<'ALL' | DepartmentName>('ALL');
  const [ruleFilter, setRuleFilter] = useState('ALL');
  const [selectedRule, setSelectedRule] = useState<ConfigurationFinding | null>(null);

  const items = useMemo(() => cfgQuery.data?.data ?? [], [cfgQuery.data]);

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

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((c) => {
      if (resultFilter !== 'ALL' && c.result !== resultFilter) return false;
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
  }, [items, search, resultFilter, departmentFilter, ruleFilter]);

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
        <span className="font-mono-tech text-[13px] text-[#D4D4D4]">{row.original.ruleId}</span>
      ),
    },
    {
      accessorKey: 'ruleTitle',
      header: 'Rule Title',
      cell: ({ row }) => (
        <span className="text-[14px] font-medium text-[#F5F5F5]">{row.original.ruleTitle}</span>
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
        <span className="block max-w-[180px] font-mono-tech text-[13px] text-[#F5F5F5]">
          {row.original.expectedValue}
        </span>
      ),
    },
    {
      accessorKey: 'result',
      header: 'Result',
      cell: ({ row }) => <ConfigResultIndicator result={row.original.result} />,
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
              <p className="text-[#F5F5F5]">{selectedRule.ruleDescription}</p>
            </div>
            <div className="space-y-2.5 rounded-[10px] border border-[#303030] bg-[#111111] p-4 text-[14px]">
              <div className="flex justify-between gap-4">
                <span className="text-[#858585]">Rule Version & Reference</span>
                <span className="text-right font-mono-tech text-[13px] text-[#F5F5F5]">
                  v{selectedRule.ruleVersion ?? '2.0'} · {selectedRule.referenceDoc ?? 'Project Baseline'}
                </span>
              </div>
              {selectedRule.evidenceId && (
                <div className="flex justify-between gap-4">
                  <span className="text-[#858585]">Evidence Record ID</span>
                  <span className="font-mono-tech text-[13px] text-[#FF6666]">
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
                <span className="font-mono-tech text-[13px] text-[#22C55E]">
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
              <p className="rounded-[8px] border border-[#303030] bg-[#090909] p-4 font-mono-tech text-[13px] text-[#A3A3A3]">
                {selectedRule.evidence}
              </p>
            </div>
            <div>
              <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">Recommendation</h3>
              <p className="text-[#F5F5F5]">{selectedRule.recommendation}</p>
              <p className="mt-2.5 text-[12px] text-[#858585]">
                Passive baseline rule check only; not a formal regulatory compliance certification.
              </p>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
