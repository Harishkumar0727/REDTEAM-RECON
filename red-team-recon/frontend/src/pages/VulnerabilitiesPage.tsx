import { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { ExternalLink, ShieldAlert } from 'lucide-react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import type { EChartsOption } from 'echarts';
import { useWorkspace } from '@/app/useWorkspace';
import { ChartPanel, EChartBox } from '@/components/charts/ChartPanel';
import { DataTable } from '@/components/tables/DataTable';
import { AiAssistPanel } from '@/components/security/AiAssistPanel';
import {
  AssetLink,
  DataSourceIndicator,
  PriorityIndicator,
  SeverityIndicator,
  VerificationIndicator,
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
import { useVulnerabilitiesQuery } from '@/hooks/useReconQueries';
import type { VulnerabilityFinding } from '@/types/domain';
import { formatApplicabilityStatus, getSeverityColor } from '@/utils/formatters';

export function VulnerabilitiesPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { assessmentId, snapshotId } = useWorkspace();
  const vulnQuery = useVulnerabilitiesQuery(assessmentId, snapshotId);

  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState(searchParams.get('severity') ?? 'ALL');
  const [productFilter, setProductFilter] = useState('ALL');
  const [departmentFilter, setDepartmentFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [selectedFinding, setSelectedFinding] = useState<VulnerabilityFinding | null>(null);

  const vulns = useMemo(() => vulnQuery.data?.data ?? [], [vulnQuery.data]);

  const products = useMemo(
    () => Array.from(new Set(vulns.map((v) => v.affectedProduct))).sort(),
    [vulns],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return vulns.filter((v) => {
      if (severityFilter !== 'ALL' && v.severity !== severityFilter) return false;
      if (productFilter !== 'ALL' && v.affectedProduct !== productFilter) return false;
      if (departmentFilter !== 'ALL' && v.department !== departmentFilter) return false;
      if (statusFilter !== 'ALL' && v.applicabilityStatus !== statusFilter) return false;
      if (!q) return true;
      return (
        v.id.toLowerCase().includes(q) ||
        v.referenceId.toLowerCase().includes(q) ||
        v.title.toLowerCase().includes(q) ||
        v.affectedProduct.toLowerCase().includes(q) ||
        v.assetHostname.toLowerCase().includes(q)
      );
    });
  }, [vulns, search, severityFilter, productFilter, departmentFilter, statusFilter]);

  const affectedAssetCount = useMemo(() => new Set(vulns.map((v) => v.assetId)).size, [vulns]);
  const criticalCount = vulns.filter((v) => v.severity === 'CRITICAL').length;
  const potentialMatchCount = vulns.filter((v) => v.applicabilityStatus === 'POTENTIAL_MATCH').length;

  const sevOption = useMemo<EChartsOption>(() => {
    const counts = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => ({
      name: sev,
      value: vulns.filter((v) => v.severity === sev).length,
    }));
    return {
      tooltip: { ...CHART_TOOLTIP_BASE, trigger: 'axis' },
      grid: { left: 48, right: 20, top: 20, bottom: 32 },
      xAxis: {
        type: 'category',
        data: counts.map((c) => c.name),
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
          barMaxWidth: 44,
          data: counts.map((c) => ({
            value: c.value,
            itemStyle: {
              color: getSeverityColor(c.name as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'),
              borderRadius: [4, 4, 0, 0],
            },
          })),
        },
      ],
    };
  }, [vulns]);

  const appOption = useMemo<EChartsOption>(() => {
    const statuses: VulnerabilityFinding['applicabilityStatus'][] = [
      'POTENTIAL_MATCH',
      'NEEDS_VERIFICATION',
      'PARTIAL_EVIDENCE',
      'MITIGATED_BY_CONFIG',
    ];
    const colors = [CHART_COLORS.high, CHART_COLORS.medium, CHART_COLORS.neutralSlate, CHART_COLORS.passed];
    return {
      tooltip: { ...CHART_TOOLTIP_BASE, trigger: 'item' },
      legend: { ...CHART_LEGEND_BASE, bottom: 0 },
      series: [
        {
          type: 'pie',
          radius: ['46%', '70%'],
          center: ['50%', '42%'],
          label: { show: false },
          itemStyle: { borderColor: CHART_COLORS.panel, borderWidth: 2 },
          data: statuses.map((s, idx) => ({
            name: formatApplicabilityStatus(s),
            value: vulns.filter((v) => v.applicabilityStatus === s).length,
            itemStyle: { color: colors[idx] },
          })),
        },
      ],
    };
  }, [vulns]);

  const columns: ColumnDef<VulnerabilityFinding, unknown>[] = [
    {
      accessorKey: 'id',
      header: 'Finding ID',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#E5E7EB]">{row.original.id}</span>
      ),
    },
    {
      accessorKey: 'referenceId',
      header: 'Advisory / CVE',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
          {row.original.referenceId}
        </span>
      ),
    },
    {
      accessorKey: 'title',
      header: 'Vulnerability Title',
      cell: ({ row }) => (
        <span
          className="block max-w-[210px] truncate text-[14px] font-medium text-[#FFFFFF]"
          title={row.original.title}
        >
          {row.original.title}
        </span>
      ),
    },
    {
      accessorKey: 'affectedProduct',
      header: 'Product',
      cell: ({ row }) => (
        <span className="text-[14px] text-[#FFFFFF]">{row.original.affectedProduct}</span>
      ),
    },
    {
      accessorKey: 'installedVersion',
      header: 'Version',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#F59E0B]">
          {row.original.installedVersion}
        </span>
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
      accessorKey: 'severity',
      header: 'Severity',
      cell: ({ row }) => <SeverityIndicator severity={row.original.severity} />,
    },
    {
      accessorKey: 'applicabilityStatus',
      header: 'Applicability',
      cell: ({ row }) => <VerificationIndicator status={row.original.applicabilityStatus} />,
    },
    {
      accessorKey: 'investigationPriority',
      header: 'Priority',
      cell: ({ row }) => (
        <PriorityIndicator
          priority={row.original.investigationPriority}
          score={row.original.riskScore}
        />
      ),
    },
    {
      accessorKey: 'referenceSource',
      header: 'Reference Source',
      cell: ({ row }) => (
        <span className="text-[13px] text-[#858585]">{row.original.referenceSource}</span>
      ),
    },
  ];

  if (vulnQuery.isLoading) return <LoadingSkeleton rows={8} />;
  if (vulnQuery.isError) {
    return (
      <ErrorState
        description={(vulnQuery.error as Error).message}
        onRetry={() => void vulnQuery.refetch()}
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Vulnerabilities"
        meta={
          <div className="flex items-center gap-2">
            <DataSourceIndicator compact label="Synthetic Data" />
            <InfoHint label="Vulnerability matching methodology">
              Matches observed software versions against advisory rules. Requires verification against
              OS vendor patch backports.
            </InfoHint>
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricPanel
          label="Potential Matches"
          value={vulns.length}
          icon={<ShieldAlert className="h-5 w-5" />}
        />
        <MetricPanel label="Critical Severity" value={criticalCount} accentColor="#EF4444" />
        <MetricPanel label="Affected Assets" value={affectedAssetCount} accentColor="#FF2E2E" />
        <MetricPanel label="Direct Version Matches" value={potentialMatchCount} accentColor="#F97316" />
      </div>

      {vulns.length === 0 ? (
        <AwaitingIngestionPanel
          contextLabel="Vulnerabilities"
          onNavigateDataSources={() => navigate('/data-sources')}
        />
      ) : (
        <>
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <ChartPanel title="Severity Distribution">
              <EChartBox option={sevOption} height={260} />
            </ChartPanel>
            <ChartPanel title="Applicability Breakdown">
              <EChartBox option={appOption} height={260} />
            </ChartPanel>
          </div>

          <FilterToolbar>
            <SearchInput
              value={search}
              onChange={setSearch}
              placeholder="Search advisory, product, or asset..."
              className="w-72"
            />
            <NativeSelect
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by product"
              value={productFilter}
              onChange={(e) => setProductFilter(e.target.value)}
            >
              <option value="ALL">All Products</option>
              {products.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by department"
              value={departmentFilter}
              onChange={(e) => setDepartmentFilter(e.target.value)}
            >
              <option value="ALL">All Departments</option>
              <option value="Software Development">Software Development</option>
              <option value="IT Infrastructure">IT Infrastructure</option>
              <option value="Security Operations">Security Operations</option>
              <option value="Human Resources">Human Resources</option>
              <option value="Finance">Finance</option>
              <option value="Administration">Administration</option>
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by applicability status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="ALL">All Applicability States</option>
              <option value="POTENTIAL_MATCH">Potential Match</option>
              <option value="NEEDS_VERIFICATION">Needs Verification</option>
              <option value="PARTIAL_EVIDENCE">Partial Evidence</option>
              <option value="MITIGATED_BY_CONFIG">Mitigated by Config</option>
            </NativeSelect>
          </FilterToolbar>

          <DataTable
            data={filtered}
            columns={columns}
            pageSize={12}
            initialColumnVisibility={{
              id: false,
              installedVersion: false,
              referenceSource: false,
            }}
            onRowClick={(item) => setSelectedFinding(item)}
          />
        </>
      )}

      <AiAssistPanel
        contextTitle="Vulnerability Triage Summary"
        assessmentId={assessmentId}
        snapshotId={snapshotId}
        deterministicSummary={
          vulns.length === 0
            ? 'No software vulnerability matches recorded yet.'
            : `Detected ${vulns.length} correlated software matches across ${affectedAssetCount} asset(s), impacting ${products.slice(0, 4).join(', ') || 'observed packages'}. Verify OS vendor backports before scheduling active validation.`
        }
      />

      <DetailDrawer
        open={selectedFinding !== null}
        onClose={() => setSelectedFinding(null)}
        title={selectedFinding?.referenceId ?? ''}
        subtitle={selectedFinding?.title}
        widthClass="max-w-[560px]"
      >
        {selectedFinding && (
          <div className="space-y-5 text-[14px]">
            <div className="flex flex-wrap items-center gap-2.5">
              <SeverityIndicator severity={selectedFinding.severity} />
              <VerificationIndicator status={selectedFinding.applicabilityStatus} />
              <PriorityIndicator
                priority={selectedFinding.investigationPriority}
                score={selectedFinding.riskScore}
              />
            </div>

            <div className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4 text-[13px] text-[#A3A3A3]">
              Version-correlated finding against verified reference metadata (
              <span className="font-mono-tech text-[#FFFFFF]">
                {selectedFinding.isVerifiedCve ? selectedFinding.referenceId : 'Catalog Reference'}
              </span>
              ). Confirm package patch backports before classifying as exploitable.
            </div>

            <div>
              <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">Description</h3>
              <p className="leading-relaxed text-[#FFFFFF]">{selectedFinding.description}</p>
            </div>

            <div className="space-y-2.5 rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4 text-[14px]">
              <div className="flex items-center justify-between gap-4">
                <span className="text-[#858585]">Affected Asset</span>
                <AssetLink
                  assetId={selectedFinding.assetId}
                  hostname={`${selectedFinding.assetHostname} (${selectedFinding.assetId})`}
                />
              </div>
              {selectedFinding.cvssScore != null && (
                <div className="flex items-center justify-between gap-4">
                  <span className="text-[#858585]">
                    Official CVSS {selectedFinding.cvssVersion ?? 'v3.1'}
                  </span>
                  <span className="font-mono-tech text-[13px] font-semibold text-[#FFFFFF]">
                    {selectedFinding.cvssScore.toFixed(1)}
                  </span>
                </div>
              )}
              {selectedFinding.epssScore != null && (
                <div className="flex items-center justify-between gap-4">
                  <span className="text-[#858585]">FIRST EPSS Probability</span>
                  <span className="font-mono-tech text-[13px] font-semibold text-[#FFFFFF]">
                    {(selectedFinding.epssScore * 100).toFixed(2)}%
                  </span>
                </div>
              )}
              <div className="flex items-center justify-between gap-4">
                <span className="text-[#858585]">CISA KEV Status</span>
                <span className={`font-mono-tech text-[13px] font-semibold ${selectedFinding.isKev ? 'text-[#EF4444]' : 'text-[#A3A3A3]'}`}>
                  {selectedFinding.isKev ? 'LISTED (Known Exploited)' : 'Not Listed'}
                </span>
              </div>
              {selectedFinding.vendorPatchStatus && (
                <div className="flex items-center justify-between gap-4">
                  <span className="text-[#858585]">Distro / Vendor Patch Status</span>
                  <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
                    {selectedFinding.vendorPatchStatus}
                    {selectedFinding.fixedVersionHint ? ` (fixed >= ${selectedFinding.fixedVersionHint})` : ''}
                  </span>
                </div>
              )}
              <div className="flex items-center justify-between gap-4">
                <span className="text-[#858585]">Software Evidence ID</span>
                <span className="font-mono-tech text-[13px]">{selectedFinding.softwareEvidenceId}</span>
              </div>
              {selectedFinding.evidenceId && (
                <div className="flex items-center justify-between gap-4">
                  <span className="text-[#858585]">Evidence Record ID</span>
                  <span className="font-mono-tech text-[13px] text-[#FF2E2E]">
                    {selectedFinding.evidenceId}
                  </span>
                </div>
              )}
              <div className="flex items-center justify-between gap-4">
                <span className="text-[#858585]">Product & Version</span>
                <span className="font-mono-tech text-[13px] text-[#F59E0B]">
                  {selectedFinding.affectedProduct} {selectedFinding.installedVersion}
                </span>
              </div>
              <div className="flex items-center justify-between gap-4">
                <span className="text-[#858585]">Reference Source</span>
                <span className="flex items-center gap-1.5 text-[13px] text-[#A3A3A3]">
                  {selectedFinding.referenceSource}
                  <ExternalLink className="h-3.5 w-3.5" />
                </span>
              </div>
            </div>

            {selectedFinding.matchingRationale && (
              <div>
                <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">
                  Deterministic Matching Rationale
                </h3>
                <p className="rounded-[8px] border border-[#2C2C30] bg-[#090909] p-3.5 text-[13px] leading-relaxed text-[#A3A3A3]">
                  {selectedFinding.matchingRationale}
                </p>
              </div>
            )}

            {selectedFinding.patchContext && (
              <div>
                <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">
                  Patch & Backport Context
                </h3>
                <p className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3.5 text-[13px] leading-relaxed text-[#E5E7EB]">
                  {selectedFinding.patchContext}
                </p>
              </div>
            )}

            <div>
              <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">
                Applicability Limitations
              </h3>
              <p className="text-[#A3A3A3]">{selectedFinding.applicabilityLimitation}</p>
            </div>

            <div>
              <h3 className="mb-1.5 text-[13px] font-semibold text-[#858585]">
                Defensive Recommendation
              </h3>
              <p className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-4 text-[#FFFFFF]">
                {selectedFinding.defensiveRecommendation}
              </p>
            </div>

            <AiAssistPanel
              contextTitle={selectedFinding.referenceId}
              assessmentId={assessmentId}
              snapshotId={snapshotId}
              findingId={selectedFinding.id}
              actionLabel="Explain Finding"
              deterministicSummary={selectedFinding.matchingRationale || selectedFinding.description}
            />
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
