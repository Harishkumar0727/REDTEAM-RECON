import { useEffect, useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import type { EChartsOption } from 'echarts';
import { Download, SlidersHorizontal } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useWorkspace } from '@/app/useWorkspace';
import { ChartPanel, EChartBox } from '@/components/charts/ChartPanel';
import { DataTable } from '@/components/tables/DataTable';
import {
  AssetLink,
  CollectionStatusIndicator,
  DataSourceIndicator,
  PriorityIndicator,
} from '@/components/security/SecurityIndicators';
import {
  AwaitingIngestionPanel,
  CollapsibleSection,
  ErrorState,
  FilterToolbar,
  LoadingSkeleton,
  PageHeader,
  SearchInput,
} from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import { NativeSelect } from '@/components/ui/input';
import {
  CHART_AXIS_LABEL_BASE,
  CHART_COLORS,
  CHART_LEGEND_BASE,
  CHART_SPLIT_LINE,
  CHART_TOOLTIP_BASE,
} from '@/config/chartTheme';
import { useAssetsQuery, useOverviewQuery, useSegmentsQuery } from '@/hooks/useReconQueries';
import { reconService } from '@/services/reconService';
import type { Asset } from '@/types/domain';
import { downloadCsv } from '@/utils/export';
import { formatDeviceType, formatShortDate } from '@/utils/formatters';

export function AssetInventoryPage() {
  const navigate = useNavigate();
  const { assessmentId, snapshotId, globalSearch } = useWorkspace();
  const assetsQuery = useAssetsQuery(assessmentId, snapshotId);
  const overviewQuery = useOverviewQuery(assessmentId, snapshotId);
  const segmentsQuery = useSegmentsQuery();

  const [search, setSearch] = useState(globalSearch);
  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false);
  const [deviceType, setDeviceType] = useState('ALL');
  const [osFamily, setOsFamily] = useState('ALL');
  const [department, setDepartment] = useState('ALL');
  const [segmentId, setSegmentId] = useState('ALL');
  const [criticality, setCriticality] = useState('ALL');
  const [priority, setPriority] = useState('ALL');
  const [collectionStatus, setCollectionStatus] = useState('ALL');

  useEffect(() => {
    if (globalSearch) setSearch(globalSearch);
  }, [globalSearch]);

  const assets = useMemo(() => assetsQuery.data?.data ?? [], [assetsQuery.data]);

  const counts = useMemo(
    () => ({
      total: assets.length,
      workstations: assets.filter((a) => a.deviceType === 'Workstation').length,
      servers: assets.filter((a) => a.deviceType === 'Server').length,
      network: assets.filter((a) => a.deviceType === 'NetworkDevice').length,
    }),
    [assets],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return assets.filter((a) => {
      if (deviceType !== 'ALL' && a.deviceType !== deviceType) return false;
      if (osFamily !== 'ALL' && a.operatingSystem.family !== osFamily) return false;
      if (department !== 'ALL' && a.department !== department) return false;
      if (segmentId !== 'ALL' && a.segmentId !== segmentId) return false;
      if (criticality !== 'ALL' && a.businessCriticality !== criticality) return false;
      if (priority !== 'ALL' && a.investigationPriority !== priority) return false;
      if (collectionStatus !== 'ALL' && a.collectionStatus !== collectionStatus) return false;
      if (!q) return true;
      return (
        a.id.toLowerCase().includes(q) ||
        a.hostname.toLowerCase().includes(q) ||
        a.primaryIp.toLowerCase().includes(q) ||
        a.operatingSystem.name.toLowerCase().includes(q) ||
        a.department.toLowerCase().includes(q)
      );
    });
  }, [
    assets,
    search,
    deviceType,
    osFamily,
    department,
    segmentId,
    criticality,
    priority,
    collectionStatus,
  ]);

  const handleExportCsv = (rowsToExport: Asset[]) => {
    const list = rowsToExport.length > 0 ? rowsToExport : filtered;
    downloadCsv(
      `red_team_recon_assets_${snapshotId}.csv`,
      [
        'Asset ID',
        'Hostname',
        'Device Type',
        'IP Address',
        'Operating System',
        'Department',
        'Segment',
        'Criticality',
        'Findings',
        'Priority',
        'Collection Status',
        'Last Observation',
      ],
      list.map((a) => [
        a.id,
        a.hostname,
        formatDeviceType(a.deviceType),
        a.primaryIp,
        `${a.operatingSystem.name} ${a.operatingSystem.version}`,
        a.department,
        a.segmentId,
        a.businessCriticality,
        a.findingsCount,
        a.investigationPriority,
        a.collectionStatus,
        a.lastObservedAt,
      ]),
    );
    reconService.recordAuditEvent(
      'EXPORT_DOWNLOADED',
      assessmentId,
      `Exported ${list.length} synthetic asset inventory rows to CSV.`,
    );
  };

  const columns: ColumnDef<Asset, unknown>[] = [
    {
      id: 'select',
      header: ({ table }) => (
        <input
          type="checkbox"
          aria-label="Select all visible rows"
          checked={table.getIsAllPageRowsSelected()}
          onChange={table.getToggleAllPageRowsSelectedHandler()}
        />
      ),
      cell: ({ row }) => (
        <input
          type="checkbox"
          aria-label={`Select ${row.original.hostname}`}
          checked={row.getIsSelected()}
          onChange={row.getToggleSelectedHandler()}
          onClick={(e) => e.stopPropagation()}
        />
      ),
      enableSorting: false,
      enableHiding: false,
    },
    {
      accessorKey: 'hostname',
      header: 'Hostname',
      cell: ({ row }) => (
        <div onClick={(e) => e.stopPropagation()}>
          <AssetLink assetId={row.original.id} hostname={row.original.hostname} />
        </div>
      ),
    },
    {
      accessorKey: 'id',
      header: 'Asset ID',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#A6ACB8]">{row.original.id}</span>
      ),
    },
    {
      accessorKey: 'deviceType',
      header: 'Asset Type',
      cell: ({ row }) => (
        <span className="text-[14px] text-[#FFFFFF]">{formatDeviceType(row.original.deviceType)}</span>
      ),
    },
    {
      accessorKey: 'primaryIp',
      header: 'IP Address',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#FFFFFF]">{row.original.primaryIp}</span>
      ),
    },
    {
      id: 'os',
      accessorFn: (row) => row.operatingSystem.name,
      header: 'Operating System',
      cell: ({ row }) => (
        <span
          className="block max-w-[145px] text-[13px] leading-snug text-[#A6ACB8]"
          title={`${row.original.operatingSystem.name} ${row.original.operatingSystem.version}`}
        >
          {row.original.operatingSystem.name}
        </span>
      ),
    },
    {
      accessorKey: 'department',
      header: 'Department',
      cell: ({ row }) => (
        <span className="block max-w-[125px] text-[13px] leading-snug text-[#FFFFFF]">
          {row.original.department}
        </span>
      ),
    },
    {
      accessorKey: 'segmentId',
      header: 'Segment',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#A6ACB8]">{row.original.segmentId}</span>
      ),
    },
    {
      accessorKey: 'businessCriticality',
      header: 'Criticality',
      cell: ({ row }) => (
        <span className="text-[14px] font-medium text-[#FFFFFF]">
          {row.original.businessCriticality}
        </span>
      ),
    },
    {
      accessorKey: 'findingsCount',
      header: 'Findings',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[14px] text-[#FFFFFF] tabular-nums">
          {row.original.findingsCount}
        </span>
      ),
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
      accessorKey: 'collectionStatus',
      header: 'Collection',
      cell: ({ row }) => <CollectionStatusIndicator status={row.original.collectionStatus} />,
    },
    {
      accessorKey: 'lastObservedAt',
      header: 'Last Observation',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#7C828E]">
          {formatShortDate(row.original.lastObservedAt)}
        </span>
      ),
    },
    {
      accessorKey: 'dataSource',
      header: 'Data Source',
      cell: ({ row }) => {
        const isSynth = row.original.isSynthetic !== false;
        return (
          <div className="flex flex-col gap-1">
            <DataSourceIndicator
              compact
              label={isSynth ? 'Synthetic' : 'Real Agent'}
              variant={isSynth ? 'info' : 'success'}
            />
            <span className="text-[12px] text-[#7C828E]">{row.original.dataSource}</span>
          </div>
        );
      },
    },
  ];

  const overviewData = overviewQuery.data?.data;

  const assetTypeOption = useMemo<EChartsOption>(() => {
    if (!overviewData) return {};
    return {
      tooltip: { ...CHART_TOOLTIP_BASE, trigger: 'item' },
      legend: { ...CHART_LEGEND_BASE, bottom: 0 },
      series: [
        {
          type: 'pie',
          radius: ['46%', '70%'],
          center: ['50%', '43%'],
          itemStyle: { borderColor: CHART_COLORS.panel, borderWidth: 2 },
          label: { show: false },
          data: overviewData.assetTypeDistribution.map((item, idx) => ({
            ...item,
            itemStyle: {
              color: [CHART_COLORS.neutralSilver, CHART_COLORS.primary, CHART_COLORS.neutralSlate][
                idx % 3
              ],
            },
          })),
        },
      ],
    };
  }, [overviewData]);

  const deptOption = useMemo<EChartsOption>(() => {
    if (!overviewData) return {};
    return {
      tooltip: { ...CHART_TOOLTIP_BASE, trigger: 'axis' },
      legend: { ...CHART_LEGEND_BASE, top: 0, left: 'center' },
      grid: { left: 150, right: 20, top: 38, bottom: 26 },
      xAxis: {
        type: 'value',
        splitLine: CHART_SPLIT_LINE,
        axisLabel: CHART_AXIS_LABEL_BASE,
      },
      yAxis: {
        type: 'category',
        data: overviewData.departmentDistribution.map((d) => d.name),
        axisLine: { lineStyle: { color: CHART_COLORS.border } },
        axisLabel: CHART_AXIS_LABEL_BASE,
      },
      series: [
        {
          name: 'Assets',
          type: 'bar',
          barMaxWidth: 14,
          itemStyle: { color: CHART_COLORS.neutralSilver, borderRadius: [0, 3, 3, 0] },
          data: overviewData.departmentDistribution.map((d) => d.assets),
        },
        {
          name: 'Findings',
          type: 'bar',
          barMaxWidth: 14,
          itemStyle: { color: CHART_COLORS.primary, borderRadius: [0, 3, 3, 0] },
          data: overviewData.departmentDistribution.map((d) => d.findings),
        },
      ],
    };
  }, [overviewData]);

  if (assetsQuery.isLoading) return <LoadingSkeleton rows={10} />;
  if (assetsQuery.isError) {
    return (
      <ErrorState
        description={(assetsQuery.error as Error).message}
        onRetry={() => void assetsQuery.refetch()}
      />
    );
  }

  const activeFilterCount = [
    deviceType !== 'ALL',
    osFamily !== 'ALL',
    department !== 'ALL',
    segmentId !== 'ALL',
    criticality !== 'ALL',
    priority !== 'ALL',
    collectionStatus !== 'ALL',
  ].filter(Boolean).length;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Assets"
        meta={
          <DataSourceIndicator
            compact
            variant={assets.some((a) => a.isSynthetic === false) ? 'success' : 'info'}
            label={assets.some((a) => a.isSynthetic === false) ? 'Live Endpoint Fleet' : 'Synthetic Data'}
          />
        }
        actions={
          <Button variant="secondary" size="sm" onClick={() => handleExportCsv([])}>
            <Download className="h-4 w-4" />
            Export CSV
          </Button>
        }
      />

      {/* Compact Inventory Summary Strip */}
      <div className="flex flex-wrap items-center gap-x-7 gap-y-2 rounded-[10px] border border-[#2A2D33] bg-[#16171A] px-5 py-3 text-[14px]">
        <div>
          <span className="text-[#7C828E]">Total: </span>
          <span className="font-semibold text-[#C6F432] tabular-nums">{counts.total}</span>
        </div>
        <div>
          <span className="text-[#7C828E]">Workstations: </span>
          <span className="font-semibold text-[#FFFFFF] tabular-nums">{counts.workstations}</span>
        </div>
        <div>
          <span className="text-[#7C828E]">Servers: </span>
          <span className="font-semibold text-[#FFFFFF] tabular-nums">{counts.servers}</span>
        </div>
        <div>
          <span className="text-[#7C828E]">Network Devices: </span>
          <span className="font-semibold text-[#FFFFFF] tabular-nums">{counts.network}</span>
        </div>
      </div>

      {assets.length > 0 && overviewData && (
        <CollapsibleSection
          title="Asset Classification & Department Breakdown"
          summary={`${overviewData.assetTypeDistribution.length} classes · ${overviewData.departmentDistribution.length} departments`}
        >
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <ChartPanel title="Asset Classification">
              <EChartBox option={assetTypeOption} height={240} />
            </ChartPanel>
            <ChartPanel title="Department Breakdown">
              <EChartBox option={deptOption} height={240} />
            </ChartPanel>
          </div>
        </CollapsibleSection>
      )}

      <FilterToolbar
        right={
          <div className="flex items-center gap-2.5">
            <Button
              size="sm"
              variant="outline"
              onClick={() => setShowAdvancedFilters((v) => !v)}
            >
              <SlidersHorizontal className="h-4 w-4" />
              More Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ''}
            </Button>
            {(activeFilterCount > 0 || search) && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setSearch('');
                  setDeviceType('ALL');
                  setOsFamily('ALL');
                  setDepartment('ALL');
                  setSegmentId('ALL');
                  setCriticality('ALL');
                  setPriority('ALL');
                  setCollectionStatus('ALL');
                }}
              >
                Reset
              </Button>
            )}
          </div>
        }
      >
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search hostname, IP, OS, or department..."
          className="w-72"
        />
        <NativeSelect
          aria-label="Filter by asset type"
          value={deviceType}
          onChange={(e) => setDeviceType(e.target.value)}
        >
          <option value="ALL">All Types</option>
          <option value="Workstation">Workstation</option>
          <option value="Server">Server</option>
          <option value="NetworkDevice">Network Device</option>
        </NativeSelect>
        <NativeSelect
          aria-label="Filter by department"
          value={department}
          onChange={(e) => setDepartment(e.target.value)}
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
          aria-label="Filter by investigation priority"
          value={priority}
          onChange={(e) => setPriority(e.target.value)}
        >
          <option value="ALL">All Priorities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </NativeSelect>

        {showAdvancedFilters && (
          <div className="flex w-full flex-wrap items-center gap-3 border-t border-[#2A2D33] pt-3">
            <NativeSelect
              aria-label="Filter by OS family"
              value={osFamily}
              onChange={(e) => setOsFamily(e.target.value)}
            >
              <option value="ALL">All OS Families</option>
              <option value="Windows">Windows</option>
              <option value="Linux">Linux</option>
              <option value="macOS">macOS</option>
              <option value="NetworkOS">NetworkOS</option>
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by network segment"
              value={segmentId}
              onChange={(e) => setSegmentId(e.target.value)}
            >
              <option value="ALL">All Segments</option>
              {(segmentsQuery.data?.data ?? []).map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} · {s.cidr}
                </option>
              ))}
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by criticality"
              value={criticality}
              onChange={(e) => setCriticality(e.target.value)}
            >
              <option value="ALL">All Criticality</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </NativeSelect>
            <NativeSelect
              aria-label="Filter by collection status"
              value={collectionStatus}
              onChange={(e) => setCollectionStatus(e.target.value)}
            >
              <option value="ALL">All Collection States</option>
              <option value="Complete">Complete</option>
              <option value="Partial">Partial</option>
              <option value="Stale">Stale</option>
              <option value="Unavailable">Unavailable</option>
            </NativeSelect>
          </div>
        )}
      </FilterToolbar>

      {assets.length === 0 ? (
        <AwaitingIngestionPanel
          contextLabel="Asset Inventory"
          onNavigateDataSources={() => navigate('/data-sources')}
        />
      ) : (
        <DataTable
          data={filtered}
          columns={columns}
          pageSize={12}
          enableRowSelection
          initialColumnVisibility={{
            id: false,
            segmentId: false,
            collectionStatus: false,
            dataSource: false,
            lastObservedAt: false,
          }}
          getRowId={(r) => r.id}
          onRowClick={(asset) => navigate(`/assets/${asset.id}`)}
          toolbarExtra={(selectedRows) =>
            selectedRows.length > 0 ? (
              <Button size="sm" variant="secondary" onClick={() => handleExportCsv(selectedRows)}>
                Export Selected ({selectedRows.length})
              </Button>
            ) : null
          }
        />
      )}
    </div>
  );
}
