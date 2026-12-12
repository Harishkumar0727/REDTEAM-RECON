import { useMemo, useState } from 'react';
import { Expand, Filter, Focus, Minimize2, RotateCcw } from 'lucide-react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useWorkspace } from '@/app/useWorkspace';
import {
  AttackSurfaceCanvas,
  type GraphNodePayload,
} from '@/components/graph/AttackSurfaceCanvas';
import { GraphLegend } from '@/components/graph/GraphLegend';
import {
  AssetLink,
  DataSourceIndicator,
  PriorityIndicator,
} from '@/components/security/SecurityIndicators';
import {
  AwaitingIngestionPanel,
  DetailDrawer,
  ErrorState,
  LoadingSkeleton,
  PageHeader,
  SearchInput,
} from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import { NativeSelect } from '@/components/ui/input';
import {
  useAttackPathsQuery,
  useAttackSurfaceQuery,
  useToggleCrownJewelMutation,
} from '@/hooks/useReconQueries';
import type {
  Asset,
  ConfigurationFinding,
  DeviceType,
  NetworkRelationship,
  NetworkSegment,
  PriorityBand,
  VulnerabilityFinding,
} from '@/types/domain';
import { formatUtcTimestamp } from '@/utils/formatters';

const ALL_REL_TYPES: Array<{ type: NetworkRelationship['relationshipType']; label: string }> = [
  { type: 'BELONGS_TO_SEGMENT', label: 'Belongs to segment' },
  { type: 'INTERFACE_BELONGS_TO_ASSET', label: 'Interface belongs to asset' },
  { type: 'INSTALLED_ON_ASSET', label: 'Installed on asset' },
  { type: 'RUNS_ON_ASSET', label: 'Runs on asset' },
  { type: 'SERVICE_BOUND_TO_INTERFACE', label: 'Service bound to interface' },
  { type: 'VULNERABILITY_AFFECTS_SOFTWARE', label: 'Vulnerability affects software' },
  { type: 'ASSOCIATED_WITH_FINDING', label: 'Associated with finding' },
];

export function AttackSurfaceMapPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { assessmentId, snapshotId } = useWorkspace();
  const graphQuery = useAttackSurfaceQuery(assessmentId, snapshotId);
  const [includeInferredPaths, setIncludeInferredPaths] = useState(true);
  const pathsQuery = useAttackPathsQuery(assessmentId, includeInferredPaths);
  const crownMutation = useToggleCrownJewelMutation();

  const [filtersOpen, setFiltersOpen] = useState(true);
  const [search, setSearch] = useState('');
  const [assetTypeFilter, setAssetTypeFilter] = useState<'ALL' | DeviceType>('ALL');
  const [priorityFilter, setPriorityFilter] = useState<'ALL' | PriorityBand>('ALL');
  const [centerAssetId, setCenterAssetId] = useState<string | undefined>(
    searchParams.get('focus') ?? undefined,
  );
  // Start with only 1 segment expanded so nodes render cleanly without microscopic zoom-out
  const [expandedSegmentIds, setExpandedSegmentIds] = useState<Set<string>>(
    () => new Set(['SEG-INFRA-CORE']),
  );
  const [expandedAssetIds, setExpandedAssetIds] = useState<Set<string>>(() => new Set());
  const [enabledRelTypes, setEnabledRelTypes] = useState<
    Set<NetworkRelationship['relationshipType']>
  >(
    () =>
      new Set([
        'BELONGS_TO_SEGMENT',
        'INTERFACE_BELONGS_TO_ASSET',
        'INSTALLED_ON_ASSET',
        'RUNS_ON_ASSET',
        'SERVICE_BOUND_TO_INTERFACE',
        'VULNERABILITY_AFFECTS_SOFTWARE',
        'ASSOCIATED_WITH_FINDING',
      ]),
  );

  const [selectedNode, setSelectedNode] = useState<{ id: string; data: GraphNodePayload } | null>(
    null,
  );
  const [selectedEdge, setSelectedEdge] = useState<NetworkRelationship | null>(null);

  const payload = graphQuery.data?.data;

  const filteredAssets = useMemo(() => {
    if (!payload) return [];
    const q = search.trim().toLowerCase();
    return payload.assets.filter((a) => {
      if (assetTypeFilter !== 'ALL' && a.deviceType !== assetTypeFilter) return false;
      if (priorityFilter !== 'ALL' && a.investigationPriority !== priorityFilter) return false;
      if (!q) return true;
      return (
        a.hostname.toLowerCase().includes(q) ||
        a.primaryIp.toLowerCase().includes(q) ||
        a.id.toLowerCase().includes(q)
      );
    });
  }, [payload, search, assetTypeFilter, priorityFilter]);

  const toggleSegment = (segId: string) => {
    setExpandedSegmentIds((prev) => {
      const next = new Set(prev);
      if (next.has(segId)) next.delete(segId);
      else next.add(segId);
      return next;
    });
  };

  const toggleAsset = (assetId: string) => {
    setExpandedAssetIds((prev) => {
      const next = new Set(prev);
      if (next.has(assetId)) next.delete(assetId);
      else next.add(assetId);
      return next;
    });
  };

  const toggleRelType = (relType: NetworkRelationship['relationshipType']) => {
    setEnabledRelTypes((prev) => {
      const next = new Set(prev);
      if (next.has(relType)) next.delete(relType);
      else next.add(relType);
      return next;
    });
  };

  if (graphQuery.isLoading) return <LoadingSkeleton rows={10} />;
  if (graphQuery.isError || !payload) {
    return (
      <ErrorState
        description={(graphQuery.error as Error | undefined)?.message ?? 'Failed to load graph'}
        onRetry={() => void graphQuery.refetch()}
      />
    );
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Attack Surface"
        meta={
          <DataSourceIndicator
            compact
            variant={
              payload.assets.some((a) => !a.dataSource?.toLowerCase().includes('synthetic'))
                ? 'success'
                : 'info'
            }
            label={
              payload.assets.some((a) => !a.dataSource?.toLowerCase().includes('synthetic'))
                ? 'Live Topology'
                : 'Synthetic Data'
            }
          />
        }
        actions={
          <>
            <Button
              size="sm"
              variant="outline"
              onClick={() => setFiltersOpen((v) => !v)}
            >
              <Filter className="h-4 w-4" />
              {filtersOpen ? 'Hide Filters' : 'Show Filters'}
            </Button>
            {centerAssetId && (
              <Button size="sm" variant="default" onClick={() => setCenterAssetId(undefined)}>
                <RotateCcw className="h-4 w-4" />
                Exit Focus ({centerAssetId})
              </Button>
            )}
            <Button
              size="sm"
              variant="secondary"
              onClick={() => setExpandedSegmentIds(new Set(payload.segments.map((s) => s.id)))}
            >
              <Expand className="h-4 w-4" />
              Expand Segments
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                setExpandedSegmentIds(new Set());
                setExpandedAssetIds(new Set());
                setCenterAssetId(undefined);
              }}
            >
              <Minimize2 className="h-4 w-4" />
              Collapse All
            </Button>
          </>
        }
      />

      <div className="flex flex-col gap-4 lg:flex-row">
        {payload.assets.length === 0 ? (
          <div className="w-full">
            <AwaitingIngestionPanel
              contextLabel="Attack Surface Map"
              onNavigateDataSources={() => navigate('/data-sources')}
            />
          </div>
        ) : (
          <>
            {/* Collapsible Left Filter Panel */}
        {filtersOpen && (
          <aside className="w-full shrink-0 space-y-4 rounded-[10px] border border-[#2A2D33] bg-[#16171A] p-4 lg:w-[270px]">
            <div>
              <label className="mb-1.5 block text-[13px] font-semibold text-[#FFFFFF]">
                Search Nodes
              </label>
              <SearchInput
                value={search}
                onChange={setSearch}
                placeholder="Hostname, asset ID, IP..."
              />
            </div>

            <div className="space-y-3">
              <label className="block text-[13px] text-[#A6ACB8]">
                <span className="mb-1 block font-medium">Asset Type</span>
                <NativeSelect
                  value={assetTypeFilter}
                  onChange={(e) => setAssetTypeFilter(e.target.value as 'ALL' | DeviceType)}
                  className="w-full"
                >
                  <option value="ALL">All Types ({payload.assets.length})</option>
                  <option value="Workstation">Workstations</option>
                  <option value="Server">Servers</option>
                  <option value="NetworkDevice">Network Devices</option>
                </NativeSelect>
              </label>

              <label className="block text-[13px] text-[#A6ACB8]">
                <span className="mb-1 block font-medium">Priority Filter</span>
                <NativeSelect
                  value={priorityFilter}
                  onChange={(e) => setPriorityFilter(e.target.value as 'ALL' | PriorityBand)}
                  className="w-full"
                >
                  <option value="ALL">All Priorities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </NativeSelect>
              </label>
            </div>

            <div>
              <div className="mb-2 text-[13px] font-semibold text-[#FFFFFF]">
                Relationship Layers
              </div>
              <div className="space-y-2">
                {ALL_REL_TYPES.map((item) => (
                  <label
                    key={item.type}
                    className="flex cursor-pointer items-center gap-2.5 text-[13px] text-[#A6ACB8]"
                  >
                    <input
                      type="checkbox"
                      checked={enabledRelTypes.has(item.type)}
                      onChange={() => toggleRelType(item.type)}
                    />
                    <span>{item.label}</span>
                  </label>
                ))}
              </div>
            </div>

            <div>
              <div className="mb-2 text-[13px] font-semibold text-[#FFFFFF]">
                Segment Expansion
              </div>
              <div className="space-y-1.5">
                {payload.segments.map((seg) => {
                  const isExp = expandedSegmentIds.has(seg.id);
                  return (
                    <button
                      key={seg.id}
                      type="button"
                      onClick={() => toggleSegment(seg.id)}
                      className={
                        isExp
                          ? 'flex w-full items-center justify-between rounded-[8px] border border-[#C6F432] bg-[#1F2610] px-3 py-2 text-left text-[13px]'
                          : 'flex w-full items-center justify-between rounded-[8px] border border-[#2A2D33] bg-[#111214] px-3 py-2 text-left text-[13px] hover:bg-[#26292E]'
                      }
                    >
                      <span className="font-mono-tech text-[#FFFFFF]">{seg.id}</span>
                      <span className={isExp ? 'text-[12px] font-medium text-[#C6F432]' : 'text-[12px] font-medium text-[#7C828E]'}>
                        {isExp ? 'Expanded' : 'Summary'}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </aside>
        )}

        {/* Full-Width Central Graph Canvas */}
        <div className="min-w-0 flex-1 space-y-3">
          <AttackSurfaceCanvas
            segments={payload.segments}
            assets={filteredAssets}
            relationships={payload.relationships}
            vulnerabilities={payload.vulnerabilities}
            configurations={payload.configurations}
            expandedSegmentIds={expandedSegmentIds}
            expandedAssetIds={expandedAssetIds}
            enabledRelTypes={enabledRelTypes}
            centerAssetId={centerAssetId}
            height={580}
            onSelectNode={(node) => {
              setSelectedEdge(null);
              setSelectedNode(node);
            }}
            onSelectEdge={(rel) => {
              setSelectedNode(null);
              setSelectedEdge(rel);
            }}
          />
          <GraphLegend />

          {/* Bounded Multi-Asset Attack Paths & Remediation Breakpoints (Phase 6) */}
          {pathsQuery.data?.data && (
            <section className="space-y-4 rounded-[10px] border border-[#2A2D33] bg-[#16171A] p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
                    Bounded Multi-Asset Attack Paths ({pathsQuery.data.data.summary.attackPathCount})
                  </h3>
                  <p className="text-[12px] text-[#7C828E]">
                    Observed edges: {pathsQuery.data.data.summary.observedEdges} · Inferred candidate edges:{' '}
                    {pathsQuery.data.data.summary.inferredEdges} · Unknown upstream controls:{' '}
                    {pathsQuery.data.data.summary.unknownControlNodes} · Crown jewels:{' '}
                    {pathsQuery.data.data.summary.crownJewelCount}
                  </p>
                </div>
                <label className="flex cursor-pointer items-center gap-2 text-[12px] text-[#A6ACB8]">
                  <input
                    type="checkbox"
                    checked={includeInferredPaths}
                    onChange={(e) => setIncludeInferredPaths(e.target.checked)}
                  />
                  Include Inferred Segment Candidates
                </label>
              </div>

              {pathsQuery.data.data.unknownControlCaveats.length > 0 && (
                <div className="rounded-[8px] border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-3.5 py-2.5 text-[12px] text-[#FCD34D]">
                  Unknown Upstream Network Controls ({pathsQuery.data.data.unknownControlCaveats.length}):{' '}
                  Firewall/ACL/VPN posture between host segments is uncollected and modeled explicitly as
                  UNKNOWN rather than verified reachable or blocked.
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <div className="space-y-2">
                  <div className="text-[13px] font-semibold text-[#A6ACB8]">Top Paths to Targets</div>
                  {pathsQuery.data.data.paths.slice(0, 6).map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => setCenterAssetId(p.targetAssetId)}
                      className="w-full rounded-[8px] border border-[#2A2D33] bg-[#111214] p-3 text-left hover:border-[#C6F432]/65"
                    >
                      <div className="flex items-center justify-between gap-2 text-[13px]">
                        <span className="font-mono-tech font-medium text-[#FFFFFF]">
                          {p.id} → {p.targetHostname} {p.isCrownJewel ? '★ Crown Jewel' : ''}
                        </span>
                        <span className="font-mono-tech text-[12px] text-[#F59E0B]">
                          {p.hopCount} hops · conf {Math.round(p.confidence * 100)}%
                        </span>
                      </div>
                      <div className="mt-1 text-[12px] text-[#A6ACB8]">
                        {p.steps.map((s) => s.label).join(' → ')}
                      </div>
                      <div className="mt-1 text-[11px] text-[#7C828E]">{p.caveat}</div>
                    </button>
                  ))}
                  {pathsQuery.data.data.paths.length === 0 && (
                    <div className="text-[13px] text-[#7C828E]">
                      No bounded paths reach critical or crown-jewel targets under current edge filters.
                    </div>
                  )}
                </div>
                <div className="space-y-2">
                  <div className="text-[13px] font-semibold text-[#A6ACB8]">
                    Highest-Impact Remediation Breakpoints
                  </div>
                  {pathsQuery.data.data.remediationBreakpoints.slice(0, 5).map((bp) => (
                    <div
                      key={bp.nodeId}
                      className="rounded-[8px] border border-[#2A2D33] bg-[#111214] p-3 text-[12px]"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-[#FFFFFF]">{bp.label}</span>
                        <span className="font-mono-tech text-[#C6F432]">
                          Breaks {bp.pathsImpacted} path(s)
                        </span>
                      </div>
                      <div className="mt-1 text-[#7C828E]">{bp.recommendation}</div>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          )}
        </div>
          </>
        )}
      </div>

      {/* Contextual Selection Drawer (Preserves Full Canvas Width) */}
      <DetailDrawer
        open={selectedNode !== null || selectedEdge !== null}
        onClose={() => {
          setSelectedNode(null);
          setSelectedEdge(null);
        }}
        title={
          selectedNode
            ? selectedNode.data.label
            : selectedEdge
              ? selectedEdge.relationshipType
              : ''
        }
        subtitle={
          selectedNode
            ? `${selectedNode.data.kind.toUpperCase()} · ${selectedNode.data.sublabel}`
            : selectedEdge
              ? `${selectedEdge.sourceId} → ${selectedEdge.targetId}`
              : ''
        }
      >
        {selectedNode && (
          <div className="space-y-5 text-[14px]">
            {selectedNode.data.kind === 'segment' && (
              <div className="space-y-4">
                <p className="text-[#A6ACB8]">
                  {(selectedNode.data.raw as NetworkSegment).purpose}
                </p>
                <Button
                  variant="secondary"
                  className="w-full"
                  onClick={() => toggleSegment(selectedNode.id)}
                >
                  {expandedSegmentIds.has(selectedNode.id)
                    ? 'Collapse Segment Assets'
                    : 'Expand Segment Assets'}
                </Button>
              </div>
            )}

            {selectedNode.data.kind === 'asset' && (() => {
              const asset = selectedNode.data.raw as Asset;
              return (
                <div className="space-y-4">
                  <div className="space-y-2.5 rounded-[10px] border border-[#2A2D33] bg-[#111214] p-4">
                    <div className="flex items-center justify-between">
                      <span className="text-[#7C828E]">Priority</span>
                      <PriorityIndicator
                        priority={asset.investigationPriority}
                        score={asset.riskScore}
                      />
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-[#7C828E]">Crown Jewel Target</span>
                      <button
                        type="button"
                        onClick={() =>
                          crownMutation.mutate({
                            assetId: asset.id,
                            isCrownJewel: !asset.isCrownJewel,
                          })
                        }
                        className="rounded border border-[#2A2D33] bg-[#1D1F23] px-2 py-0.5 text-[12px] text-[#FFFFFF] hover:border-[#C6F432]"
                      >
                        {asset.isCrownJewel ? '★ Tagged (Click to Untag)' : 'Tag as Crown Jewel'}
                      </button>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-[#7C828E]">Department</span>
                      <span className="text-[#FFFFFF]">{asset.department}</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-[#7C828E]">Operating System</span>
                      <span className="text-[#FFFFFF]">{asset.operatingSystem.name}</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-[#7C828E]">Primary IP</span>
                      <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
                        {asset.primaryIp}
                      </span>
                    </div>
                  </div>
                  <div className="flex flex-col gap-2.5">
                    <Button variant="secondary" onClick={() => toggleAsset(asset.id)}>
                      {expandedAssetIds.has(asset.id)
                        ? 'Collapse Software / Services'
                        : 'Expand Software / Services / Findings'}
                    </Button>
                    <Button
                      variant="outline"
                      onClick={() => {
                        setCenterAssetId(asset.id);
                        setSelectedNode(null);
                      }}
                    >
                      <Focus className="h-4 w-4" />
                      Center Graph on Asset
                    </Button>
                    <Button variant="default" onClick={() => navigate(`/assets/${asset.id}`)}>
                      Open Asset Detail Workspace
                    </Button>
                  </div>
                </div>
              );
            })()}

            {selectedNode.data.kind === 'vulnerability' && (() => {
              const v = selectedNode.data.raw as VulnerabilityFinding;
              return (
                <div className="space-y-3">
                  <p className="text-[#A6ACB8]">{v.description}</p>
                  <div className="rounded-[8px] border border-[#2A2D33] bg-[#111214] p-3 text-[13px] text-[#7C828E]">
                    Limitation: <span className="text-[#FFFFFF]">{v.applicabilityLimitation}</span>
                  </div>
                  <AssetLink assetId={v.assetId} hostname={`Inspect ${v.assetHostname}`} />
                </div>
              );
            })()}

            {selectedNode.data.kind === 'configuration' && (() => {
              const c = selectedNode.data.raw as ConfigurationFinding;
              return (
                <div className="space-y-3">
                  <p className="text-[#A6ACB8]">{c.ruleDescription}</p>
                  <div className="space-y-2 rounded-[8px] border border-[#2A2D33] bg-[#111214] p-4 text-[13px]">
                    <div>
                      <span className="text-[#7C828E]">Observed: </span>
                      <span className="font-mono-tech text-[#F59E0B]">
                        {c.observedValue ?? 'Unknown'}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#7C828E]">Expected: </span>
                      <span className="font-mono-tech text-[#C6F432]">{c.expectedValue}</span>
                    </div>
                  </div>
                </div>
              );
            })()}
          </div>
        )}

        {selectedEdge && (
          <div className="space-y-4 text-[14px]">
            <div className="space-y-2 rounded-[10px] border border-[#2A2D33] bg-[#111214] p-4">
              <div className="flex justify-between">
                <span className="text-[#7C828E]">Source</span>
                <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
                  {selectedEdge.sourceId}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#7C828E]">Target</span>
                <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
                  {selectedEdge.targetId}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#7C828E]">Observed</span>
                <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
                  {formatUtcTimestamp(selectedEdge.observedAt)}
                </span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-[#7C828E]">Evidence Ref</span>
                <span className="font-mono-tech text-[13px] text-right text-[#C6F432]">
                  {selectedEdge.evidenceRef}
                </span>
              </div>
            </div>
            <p className="rounded-[8px] border border-[#2A2D33] bg-[#0B0B0C] p-4 text-[#A6ACB8]">
              {selectedEdge.note}
            </p>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
