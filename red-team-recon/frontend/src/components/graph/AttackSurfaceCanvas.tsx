import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Panel,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
  type ReactFlowInstance,
  useEdgesState,
  useNodesState,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Activity,
  Crosshair,
  Layers,
  Monitor,
  Package,
  Router,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type {
  Asset,
  ConfigurationFinding,
  NetworkRelationship,
  NetworkSegment,
  VulnerabilityFinding,
} from '@/types/domain';
import { cn, getPriorityColor } from '@/utils/formatters';

export interface GraphNodePayload {
  [key: string]: unknown;
  kind: 'segment' | 'asset' | 'interface' | 'software' | 'service' | 'vulnerability' | 'configuration';
  label: string;
  sublabel: string;
  badge?: string;
  accent?: string;
  expanded?: boolean;
  dimmed?: boolean;
  highlighted?: boolean;
  raw?: unknown;
}

const KIND_TAG: Record<GraphNodePayload['kind'], string> = {
  segment: 'SEGMENT',
  asset: 'ENDPOINT',
  interface: 'INTERFACE',
  software: 'SOFTWARE',
  service: 'SERVICE',
  vulnerability: 'VULN',
  configuration: 'CONFIG',
};

const ROW_STEP = 108;
const COL_SEGMENT = 36;
const COL_ASSET = 390;
const COL_SURFACE = 756;

function ReconNode({ data, selected }: NodeProps) {
  const payload = data as GraphNodePayload;
  const Icon =
    payload.kind === 'segment'
      ? Layers
      : payload.kind === 'asset'
        ? payload.sublabel.includes('Server')
          ? Server
          : payload.sublabel.includes('Network')
            ? Router
            : Monitor
        : payload.kind === 'interface'
          ? Router
          : payload.kind === 'software'
            ? Package
            : payload.kind === 'service'
              ? Terminal
              : payload.kind === 'vulnerability'
                ? ShieldAlert
                : ShieldCheck;

  const accent = payload.accent ?? '#A3A3A3';
  const isCritical =
    payload.kind === 'vulnerability' ||
    payload.badge === 'Critical' ||
    payload.badge === 'Failed';
  const activeBorder = selected || payload.highlighted;

  return (
    <div
      className={cn(
        'group min-w-[244px] max-w-[276px] rounded-[10px] border px-3.5 py-2.5 text-left transition-all duration-200',
        activeBorder
          ? 'border-[#FF2E2E] bg-gradient-to-br from-[#2D0E10] via-[#1C0B0D] to-[#12090B] shadow-[0_0_0_1px_rgba(255,46,46,0.5),0_10px_28px_rgba(255,46,46,0.22)]'
          : 'border-[#2C2C30] bg-gradient-to-br from-[#1A1A1F] to-[#121216] shadow-[0_8px_22px_rgba(0,0,0,0.55),inset_0_1px_0_rgba(255,255,255,0.05)] hover:scale-[1.015] hover:border-[#FF2E2E]/70 hover:from-[#212128] hover:to-[#16161B]',
        payload.dimmed && 'opacity-30',
      )}
      style={{ borderLeftWidth: '4px', borderLeftColor: accent }}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-[#090909] !bg-[#A3A3A3] transition-colors group-hover:!bg-[#FF2E2E]"
      />
      <div className="mb-1.5 flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 font-mono-tech text-[10px] font-semibold uppercase tracking-wider text-[#858585]">
          <span
            className={cn('h-1.5 w-1.5 rounded-full', isCritical && 'animate-pulse')}
            style={{ backgroundColor: accent }}
          />
          {KIND_TAG[payload.kind]}
        </span>
        {payload.badge && (
          <span
            className={cn(
              'shrink-0 rounded-[5px] border px-1.5 py-0.5 text-[11px] font-semibold',
              payload.badge === 'Critical' || payload.badge === 'Failed'
                ? 'border-[#EF4444]/45 bg-[#EF4444]/15 text-[#FCA5A5]'
                : payload.badge === 'High'
                  ? 'border-[#F97316]/45 bg-[#F97316]/15 text-[#FDBA74]'
                  : 'border-[#2C2C30] bg-[#090909]/90 text-[#E5E5E5]',
            )}
          >
            {payload.badge}
          </span>
        )}
      </div>
      <div className="flex items-center gap-2">
        <div
          className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] border border-[#2C2C30] bg-[#090909]/80"
          style={{ boxShadow: `0 0 12px ${accent}22` }}
        >
          <Icon className="h-3.5 w-3.5 shrink-0" style={{ color: accent }} />
        </div>
        <span className="truncate text-[14px] font-semibold tracking-tight text-[#FFFFFF]">
          {payload.label}
        </span>
      </div>
      <div className="mt-1.5 line-clamp-2 text-[12px] leading-snug text-[#A3A3A3]">
        {payload.sublabel}
      </div>
      <Handle
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-[#090909] !bg-[#A3A3A3] transition-colors group-hover:!bg-[#FF2E2E]"
      />
    </div>
  );
}

const nodeTypes = { reconNode: ReconNode };

function deduplicateGraph(builtNodes: Node[], builtEdges: Edge[]) {
  const uniqueNodes: Node[] = [];
  const seenNodeIds = new Set<string>();
  for (const n of builtNodes) {
    if (!seenNodeIds.has(n.id)) {
      seenNodeIds.add(n.id);
      uniqueNodes.push(n);
    }
  }
  const uniqueEdges: Edge[] = [];
  const seenEdgeIds = new Set<string>();
  for (const e of builtEdges) {
    if (!seenEdgeIds.has(e.id) && seenNodeIds.has(e.source) && seenNodeIds.has(e.target)) {
      seenEdgeIds.add(e.id);
      uniqueEdges.push(e);
    }
  }
  return { nodes: uniqueNodes, edges: uniqueEdges };
}

function makeEdge(
  id: string,
  source: string,
  target: string,
  color: string,
  options?: {
    dashed?: boolean;
    animated?: boolean;
    strokeWidth?: number;
    label?: string;
    rel?: NetworkRelationship;
  },
): Edge {
  return {
    id,
    source,
    target,
    type: 'smoothstep',
    animated: options?.animated ?? false,
    label: options?.label,
    labelStyle: options?.label ? { fill: '#FFFFFF', fontSize: 11, fontWeight: 600 } : undefined,
    labelBgStyle: options?.label ? { fill: '#151518', fillOpacity: 0.92 } : undefined,
    labelBgPadding: options?.label ? [6, 3] : undefined,
    labelBgBorderRadius: options?.label ? 5 : undefined,
    markerEnd: {
      type: MarkerType.ArrowClosed,
      width: 15,
      height: 15,
      color,
    },
    style: {
      stroke: color,
      strokeWidth: options?.strokeWidth ?? 1.75,
      strokeDasharray: options?.dashed ? '6 4' : undefined,
    },
    data: options?.rel ? { rel: options.rel } : undefined,
  };
}

export function AttackSurfaceCanvas({
  segments,
  assets,
  relationships,
  vulnerabilities,
  configurations,
  expandedSegmentIds,
  expandedAssetIds,
  enabledRelTypes,
  centerAssetId,
  previewMode = false,
  height = 540,
  showMinimap = true,
  onSelectNode,
  onSelectEdge,
}: {
  segments: NetworkSegment[];
  assets: Asset[];
  relationships: NetworkRelationship[];
  vulnerabilities: VulnerabilityFinding[];
  configurations: ConfigurationFinding[];
  expandedSegmentIds: Set<string>;
  expandedAssetIds: Set<string>;
  enabledRelTypes: Set<NetworkRelationship['relationshipType']>;
  centerAssetId?: string;
  previewMode?: boolean;
  height?: number;
  showMinimap?: boolean;
  onSelectNode?: (payload: { id: string; data: GraphNodePayload }) => void;
  onSelectEdge?: (rel: NetworkRelationship) => void;
}) {
  const rfRef = useRef<ReactFlowInstance | null>(null);
  const [animateFlow, setAnimateFlow] = useState(true);
  const [focusedNodeId, setFocusedNodeId] = useState<string | null>(null);

  const layoutGraph = useMemo(() => {
    const builtNodes: Node[] = [];
    const builtEdges: Edge[] = [];
    const assetMap = new Map(assets.map((a) => [a.id, a]));
    const vulnMap = new Map(vulnerabilities.map((v) => [v.id, v]));
    const cfgMap = new Map(configurations.map((c) => [c.id, c]));

    // Overview compact grouped infrastructure view: balanced 2-column grid
    if (previewMode) {
      segments.forEach((seg, idx) => {
        const segAssets = assets.filter((a) => a.segmentId === seg.id);
        const topAsset = [...segAssets].sort(
          (a, b) => (b.riskScore ?? -1) - (a.riskScore ?? -1) || b.findingsCount - a.findingsCount,
        )[0];

        const col = idx < 3 ? 0 : 1;
        const row = idx % 3;
        const segX = col * 690 + 32;
        const segY = row * 134 + 32;

        builtNodes.push({
          id: seg.id,
          type: 'reconNode',
          position: { x: segX, y: segY },
          data: {
            kind: 'segment',
            label: seg.id,
            sublabel: `${seg.cidr} · VLAN ${seg.vlan}`,
            badge: `${segAssets.length} assets`,
            accent: '#FFFFFF',
            raw: seg,
          } satisfies GraphNodePayload,
        });

        if (topAsset) {
          builtNodes.push({
            id: topAsset.id,
            type: 'reconNode',
            position: { x: segX + 336, y: segY },
            data: {
              kind: 'asset',
              label: topAsset.hostname,
              sublabel: `${topAsset.deviceType === 'NetworkDevice' ? 'Network' : topAsset.deviceType} · ${topAsset.primaryIp}`,
              badge: topAsset.investigationPriority,
              accent: getPriorityColor(topAsset.investigationPriority),
              raw: topAsset,
            } satisfies GraphNodePayload,
          });

          const segRel = relationships.find(
            (r) =>
              r.sourceId === topAsset.id &&
              r.targetId === seg.id &&
              r.relationshipType === 'BELONGS_TO_SEGMENT',
          );
          if (segRel) {
            builtEdges.push(
              makeEdge(segRel.id, seg.id, topAsset.id, '#6B7280', {
                dashed: true,
                strokeWidth: 1.6,
                rel: segRel,
              }),
            );
          }
        }
      });

      return deduplicateGraph(builtNodes, builtEdges);
    }

    // Asset-centered exploration mode: clean 3-column symmetrical alignment
    if (centerAssetId && assetMap.has(centerAssetId)) {
      const center = assetMap.get(centerAssetId)!;
      const seg = segments.find((s) => s.id === center.segmentId);
      const rels = relationships.filter(
        (r) =>
          (r.sourceId === center.id || r.targetId === center.id) &&
          enabledRelTypes.has(r.relationshipType),
      );
      const childRels = rels.filter((r) => r.relationshipType !== 'BELONGS_TO_SEGMENT');
      const totalSpan = Math.max(1, childRels.length) * ROW_STEP;
      const centerY = Math.max(60, Math.floor(totalSpan / 2) - 44);

      if (seg) {
        builtNodes.push({
          id: seg.id,
          type: 'reconNode',
          position: { x: COL_SEGMENT, y: centerY },
          data: {
            kind: 'segment',
            label: seg.id,
            sublabel: `${seg.name} (${seg.cidr})`,
            badge: `VLAN ${seg.vlan}`,
            accent: '#FFFFFF',
            raw: seg,
          } satisfies GraphNodePayload,
        });
      }

      builtNodes.push({
        id: center.id,
        type: 'reconNode',
        position: { x: COL_ASSET, y: centerY },
        data: {
          kind: 'asset',
          label: center.hostname,
          sublabel: `${center.deviceType === 'NetworkDevice' ? 'Network' : center.deviceType} · ${center.primaryIp}`,
          badge: center.investigationPriority,
          accent: getPriorityColor(center.investigationPriority),
          raw: center,
        } satisfies GraphNodePayload,
      });

      let childIdx = 0;
      for (const rel of rels) {
        if (rel.relationshipType === 'BELONGS_TO_SEGMENT' && seg) {
          builtEdges.push(
            makeEdge(rel.id, seg.id, center.id, '#6B7280', {
              dashed: true,
              strokeWidth: 1.7,
              rel,
            }),
          );
          continue;
        }

        const otherId = rel.sourceId === center.id ? rel.targetId : rel.sourceId;
        const yPos = 32 + childIdx * ROW_STEP;
        childIdx++;

        if (rel.relationshipType === 'OBSERVED_COMMUNICATION') {
          const peer = assetMap.get(otherId);
          if (!peer) continue;
          builtNodes.push({
            id: peer.id,
            type: 'reconNode',
            position: { x: COL_SURFACE, y: yPos },
            data: {
              kind: 'asset',
              label: peer.hostname,
              sublabel: `${peer.deviceType === 'NetworkDevice' ? 'Network' : peer.deviceType} · ${peer.primaryIp}`,
              badge: 'Peer',
              accent: '#E5E7EB',
              raw: peer,
            } satisfies GraphNodePayload,
          });
          builtEdges.push(
            makeEdge(rel.id, center.id, peer.id, '#FF2E2E', {
              animated: animateFlow,
              strokeWidth: 2.2,
              label: 'Observed Comm',
              rel,
            }),
          );
          continue;
        }

        if (rel.sourceType === 'software') {
          const sw = center.software.find((s) => s.id === rel.sourceId);
          if (!sw) continue;
          builtNodes.push({
            id: sw.id,
            type: 'reconNode',
            position: { x: COL_SURFACE, y: yPos },
            data: {
              kind: 'software',
              label: sw.name,
              sublabel: `v${sw.version} · ${sw.ecosystem}`,
              accent: '#858585',
              raw: sw,
            } satisfies GraphNodePayload,
          });
        } else if (rel.sourceType === 'service') {
          const svc = center.services.find((s) => s.id === rel.sourceId);
          if (!svc) continue;
          builtNodes.push({
            id: svc.id,
            type: 'reconNode',
            position: { x: COL_SURFACE, y: yPos },
            data: {
              kind: 'service',
              label: svc.name,
              sublabel: `${svc.protocol ?? 'LOCAL'}:${svc.boundPort ?? '-'} (${svc.listenScope})`,
              accent: '#FF2E2E',
              raw: svc,
            } satisfies GraphNodePayload,
          });
        } else if (rel.sourceType === 'vulnerability') {
          const v = vulnMap.get(rel.sourceId);
          if (!v) continue;
          builtNodes.push({
            id: v.id,
            type: 'reconNode',
            position: { x: COL_SURFACE, y: yPos },
            data: {
              kind: 'vulnerability',
              label: v.referenceId,
              sublabel: `${v.affectedProduct} · ${v.severity}`,
              badge: v.severity,
              accent: '#EF4444',
              raw: v,
            } satisfies GraphNodePayload,
          });
        } else if (rel.sourceType === 'interface') {
          const nic = center.interfaces.find((n) => n.id === rel.sourceId);
          if (!nic) continue;
          builtNodes.push({
            id: nic.id,
            type: 'reconNode',
            position: { x: COL_SURFACE, y: yPos },
            data: {
              kind: 'interface',
              label: nic.name,
              sublabel: `${nic.ipAddress} · VLAN ${nic.vlanId}`,
              accent: '#A3A3A3',
              raw: nic,
            } satisfies GraphNodePayload,
          });
        } else if (rel.sourceType === 'configuration') {
          const c = cfgMap.get(rel.sourceId);
          if (!c) continue;
          builtNodes.push({
            id: c.id,
            type: 'reconNode',
            position: { x: COL_SURFACE, y: yPos },
            data: {
              kind: 'configuration',
              label: c.ruleId,
              sublabel: c.ruleTitle,
              badge: 'Failed',
              accent: '#F59E0B',
              raw: c,
            } satisfies GraphNodePayload,
          });
        } else {
          continue;
        }

        const edgeSource =
          rel.relationshipType === 'SERVICE_BOUND_TO_INTERFACE' ||
          rel.relationshipType === 'VULNERABILITY_AFFECTS_SOFTWARE'
            ? rel.sourceId
            : center.id;
        const edgeTarget =
          rel.relationshipType === 'SERVICE_BOUND_TO_INTERFACE' ||
          rel.relationshipType === 'VULNERABILITY_AFFECTS_SOFTWARE'
            ? rel.targetId
            : otherId;

        const edgeColor =
          rel.sourceType === 'vulnerability'
            ? '#EF4444'
            : rel.sourceType === 'configuration'
              ? '#F59E0B'
              : rel.sourceType === 'service'
                ? '#FF2E2E'
                : '#6B7280';

        builtEdges.push(
          makeEdge(rel.id, edgeSource, edgeTarget, edgeColor, {
            animated:
              animateFlow && (rel.sourceType === 'vulnerability' || rel.sourceType === 'service'),
            strokeWidth: 1.75,
            rel,
          }),
        );
      }

      return deduplicateGraph(builtNodes, builtEdges);
    }

    // Full Attack Surface Workspace: clean balanced 2-column / 3-column hierarchical tiers
    const shownAssetIds = new Set<string>();
    if (expandedAssetIds.size === 0 && expandedSegmentIds.size <= 1) {
      const expandedSegId = Array.from(expandedSegmentIds)[0];
      const expandedSeg = segments.find((s) => s.id === expandedSegId);
      const collapsedSegs = segments.filter((s) => s.id !== expandedSegId);

      collapsedSegs.forEach((seg, idx) => {
        const segAssets = assets.filter((a) => a.segmentId === seg.id);
        builtNodes.push({
          id: seg.id,
          type: 'reconNode',
          position: { x: COL_SEGMENT, y: 32 + idx * 116 },
          data: {
            kind: 'segment',
            label: seg.id,
            sublabel: `${seg.name} · ${seg.cidr}`,
            badge: `${segAssets.length}`,
            accent: '#FFFFFF',
            expanded: false,
            raw: seg,
          } satisfies GraphNodePayload,
        });
      });

      if (expandedSeg) {
        const segAssets = assets.filter((a) => a.segmentId === expandedSeg.id);
        const visibleAssets = segAssets.slice(0, 24);
        const segMidY = Math.max(32, Math.floor((visibleAssets.length * 114) / 2) - 44);

        builtNodes.push({
          id: expandedSeg.id,
          type: 'reconNode',
          position: { x: COL_ASSET, y: segMidY },
          data: {
            kind: 'segment',
            label: expandedSeg.id,
            sublabel: `${expandedSeg.name} · ${expandedSeg.cidr}`,
            badge: `${segAssets.length}`,
            accent: '#FF2E2E',
            expanded: true,
            raw: expandedSeg,
          } satisfies GraphNodePayload,
        });

        visibleAssets.forEach((asset, aIdx) => {
          shownAssetIds.add(asset.id);
          builtNodes.push({
            id: asset.id,
            type: 'reconNode',
            position: { x: COL_SURFACE, y: 32 + aIdx * 114 },
            data: {
              kind: 'asset',
              label: asset.hostname,
              sublabel: `${asset.deviceType === 'NetworkDevice' ? 'Network' : asset.deviceType} · ${asset.primaryIp}`,
              badge: `${asset.findingsCount} fnd`,
              accent: getPriorityColor(asset.investigationPriority),
              expanded: false,
              raw: asset,
            } satisfies GraphNodePayload,
          });
          const segRel = relationships.find(
            (r) =>
              r.sourceId === asset.id &&
              r.targetId === expandedSeg.id &&
              r.relationshipType === 'BELONGS_TO_SEGMENT',
          );
          if (segRel && enabledRelTypes.has('BELONGS_TO_SEGMENT')) {
            builtEdges.push(
              makeEdge(segRel.id, expandedSeg.id, asset.id, '#6B7280', {
                dashed: true,
                strokeWidth: 1.7,
                rel: segRel,
              }),
            );
          }
        });
      }

      return deduplicateGraph(builtNodes, builtEdges);
    }

    // Multi-segment / expanded-asset hierarchical tree with symmetrical parent centering
    let segY = 32;

    for (const seg of segments) {
      const segAssets = assets.filter((a) => a.segmentId === seg.id);
      const isSegExpanded = expandedSegmentIds.has(seg.id);
      const visibleSegAssets = isSegExpanded ? segAssets.slice(0, 24) : segAssets.slice(0, 1);

      const segStartY = segY;
      let assetY = segY;
      const placedAssetYs: number[] = [];

      for (const asset of visibleSegAssets) {
        shownAssetIds.add(asset.id);
        const isAssetExpanded = expandedAssetIds.has(asset.id);
        const childRels = isAssetExpanded
          ? relationships
              .filter(
                (r) =>
                  r.targetId === asset.id &&
                  r.relationshipType !== 'BELONGS_TO_SEGMENT' &&
                  enabledRelTypes.has(r.relationshipType),
              )
              .slice(0, 5)
          : [];

        const childSpan = Math.max(1, childRels.length) * ROW_STEP;
        const centeredAssetY =
          isAssetExpanded && childRels.length > 1
            ? assetY + Math.floor((childSpan - ROW_STEP) / 2)
            : assetY;
        placedAssetYs.push(centeredAssetY);

        builtNodes.push({
          id: asset.id,
          type: 'reconNode',
          position: { x: COL_ASSET, y: centeredAssetY },
          data: {
            kind: 'asset',
            label: asset.hostname,
            sublabel: `${asset.deviceType === 'NetworkDevice' ? 'Network' : asset.deviceType} · ${asset.primaryIp}`,
            badge: `${asset.findingsCount} fnd`,
            accent: getPriorityColor(asset.investigationPriority),
            expanded: isAssetExpanded,
            raw: asset,
          } satisfies GraphNodePayload,
        });

        const segRel = relationships.find(
          (r) =>
            r.sourceId === asset.id &&
            r.targetId === seg.id &&
            r.relationshipType === 'BELONGS_TO_SEGMENT',
        );
        if (segRel && enabledRelTypes.has('BELONGS_TO_SEGMENT')) {
          builtEdges.push(
            makeEdge(segRel.id, seg.id, asset.id, '#6B7280', {
              dashed: true,
              strokeWidth: 1.7,
              rel: segRel,
            }),
          );
        }

        if (isAssetExpanded) {
          childRels.forEach((rel, cIdx) => {
            const cy = assetY + cIdx * ROW_STEP;
            let payload: GraphNodePayload | null = null;
            if (rel.sourceType === 'software') {
              const sw = asset.software.find((s) => s.id === rel.sourceId);
              if (sw) {
                payload = {
                  kind: 'software',
                  label: sw.name,
                  sublabel: `v${sw.version} · ${sw.ecosystem}`,
                  accent: '#858585',
                  raw: sw,
                };
              }
            } else if (rel.sourceType === 'service') {
              const svc = asset.services.find((s) => s.id === rel.sourceId);
              if (svc) {
                payload = {
                  kind: 'service',
                  label: svc.name,
                  sublabel: `${svc.protocol ?? 'LOCAL'}:${svc.boundPort ?? '-'}`,
                  accent: '#FF2E2E',
                  raw: svc,
                };
              }
            } else if (rel.sourceType === 'vulnerability') {
              const v = vulnMap.get(rel.sourceId);
              if (v) {
                payload = {
                  kind: 'vulnerability',
                  label: v.referenceId,
                  sublabel: `${v.severity} · ${v.affectedProduct}`,
                  badge: v.severity,
                  accent: '#EF4444',
                  raw: v,
                };
              }
            } else if (rel.sourceType === 'interface') {
              const nic = asset.interfaces.find((n) => n.id === rel.sourceId);
              if (nic) {
                payload = {
                  kind: 'interface',
                  label: nic.name,
                  sublabel: `${nic.ipAddress} · VLAN ${nic.vlanId}`,
                  accent: '#A3A3A3',
                  raw: nic,
                };
              }
            } else if (rel.sourceType === 'configuration') {
              const c = cfgMap.get(rel.sourceId);
              if (c) {
                payload = {
                  kind: 'configuration',
                  label: c.ruleId,
                  sublabel: c.ruleTitle,
                  badge: 'Failed',
                  accent: '#F59E0B',
                  raw: c,
                };
              }
            }
            if (payload) {
              builtNodes.push({
                id: rel.sourceId,
                type: 'reconNode',
                position: { x: COL_SURFACE, y: cy },
                data: payload,
              });
              builtEdges.push(
                makeEdge(rel.id, asset.id, rel.sourceId, payload.accent ?? '#6B7280', {
                  animated:
                    animateFlow && (payload.kind === 'vulnerability' || payload.kind === 'service'),
                  strokeWidth: 1.75,
                  rel,
                }),
              );
            }
          });
          assetY += Math.max(ROW_STEP, childSpan + 16);
        } else {
          assetY += ROW_STEP;
        }
      }

      const segCenterY =
        placedAssetYs.length > 0
          ? Math.floor((placedAssetYs[0]! + placedAssetYs[placedAssetYs.length - 1]!) / 2)
          : segStartY;

      builtNodes.push({
        id: seg.id,
        type: 'reconNode',
        position: { x: COL_SEGMENT, y: segCenterY },
        data: {
          kind: 'segment',
          label: seg.id,
          sublabel: `${seg.name} · ${seg.cidr}`,
          badge: `${segAssets.length}`,
          accent: isSegExpanded ? '#FF2E2E' : '#FFFFFF',
          expanded: isSegExpanded,
          raw: seg,
        } satisfies GraphNodePayload,
      });

      segY = Math.max(segStartY + ROW_STEP + 16, assetY + 28);
    }

    if (enabledRelTypes.has('OBSERVED_COMMUNICATION')) {
      for (const rel of relationships) {
        if (
          rel.relationshipType === 'OBSERVED_COMMUNICATION' &&
          shownAssetIds.has(rel.sourceId) &&
          shownAssetIds.has(rel.targetId)
        ) {
          builtEdges.push(
            makeEdge(rel.id, rel.sourceId, rel.targetId, '#FF2E2E', {
              animated: animateFlow,
              strokeWidth: 2.2,
              label: 'Observed Comm',
              rel,
            }),
          );
        }
      }
    }

    return deduplicateGraph(builtNodes, builtEdges);
  }, [
    segments,
    assets,
    relationships,
    vulnerabilities,
    configurations,
    expandedSegmentIds,
    expandedAssetIds,
    enabledRelTypes,
    centerAssetId,
    previewMode,
    animateFlow,
  ]);

  const [nodes, setNodes, onNodesChange] = useNodesState(layoutGraph.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(layoutGraph.edges);

  useEffect(() => {
    setNodes(layoutGraph.nodes);
    setEdges(layoutGraph.edges);
    const t = window.setTimeout(() => {
      rfRef.current?.fitView({ padding: 0.14, maxZoom: 1, duration: 380 });
    }, 40);
    return () => window.clearTimeout(t);
  }, [layoutGraph, setNodes, setEdges]);

  const handleResetLayout = useCallback(() => {
    setFocusedNodeId(null);
    setNodes(layoutGraph.nodes);
    setEdges(layoutGraph.edges);
    window.setTimeout(() => {
      rfRef.current?.fitView({ padding: 0.14, maxZoom: 1, duration: 450 });
    }, 30);
  }, [layoutGraph, setNodes, setEdges]);

  // Interactive neighborhood focus dimming when hovering or selecting a node
  const connectedIds = useMemo(() => {
    if (!focusedNodeId) return null;
    const neighborNodes = new Set<string>([focusedNodeId]);
    const neighborEdges = new Set<string>();
    for (const e of edges) {
      if (e.source === focusedNodeId || e.target === focusedNodeId) {
        neighborEdges.add(e.id);
        neighborNodes.add(e.source);
        neighborNodes.add(e.target);
      }
    }
    return { neighborNodes, neighborEdges };
  }, [focusedNodeId, edges]);

  const displayNodes = useMemo(() => {
    if (!connectedIds) return nodes;
    return nodes.map((n) => ({
      ...n,
      data: {
        ...(n.data as GraphNodePayload),
        highlighted: n.id === focusedNodeId,
        dimmed: !connectedIds.neighborNodes.has(n.id),
      } satisfies GraphNodePayload,
    }));
  }, [nodes, connectedIds, focusedNodeId]);

  const displayEdges = useMemo(() => {
    if (!connectedIds) return edges;
    return edges.map((e) => {
      const active = connectedIds.neighborEdges.has(e.id);
      return {
        ...e,
        style: {
          ...e.style,
          opacity: active ? 1 : 0.16,
          strokeWidth: active ? 2.5 : (e.style?.strokeWidth ?? 1.5),
        },
      };
    });
  }, [edges, connectedIds]);

  if (assets.length === 0) {
    return (
      <div
        style={{ height }}
        className="flex w-full flex-col items-center justify-center rounded-[10px] border border-dashed border-[#2C2C30] bg-[#090909] px-6 text-center"
      >
        <Layers className="mb-2.5 h-8 w-8 text-[#858585]" />
        <p className="text-[15px] font-medium text-[#FFFFFF]">No topology nodes available.</p>
        <p className="mt-1 text-[13px] text-[#858585]">
          Waiting for infrastructure observations.
        </p>
      </div>
    );
  }

  return (
    <div
      style={{
        height,
        backgroundImage: 'radial-gradient(circle at 50% 42%, #170B0D 0%, #090909 72%)',
      }}
      className="w-full overflow-hidden rounded-[12px] border border-[#2C2C30] shadow-[0_12px_36px_rgba(0,0,0,0.6),inset_0_1px_0_rgba(255,255,255,0.04)]"
    >
      <ReactFlow
        nodes={displayNodes}
        edges={displayEdges}
        nodeTypes={nodeTypes}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onInit={(inst) => {
          rfRef.current = inst;
        }}
        nodesDraggable
        fitView
        fitViewOptions={{ padding: 0.14, maxZoom: 1 }}
        minZoom={0.3}
        maxZoom={1.85}
        onNodeMouseEnter={(_, node) => setFocusedNodeId(node.id)}
        onNodeMouseLeave={() => setFocusedNodeId(null)}
        onPaneClick={() => setFocusedNodeId(null)}
        onNodeClick={(_, node) => {
          setFocusedNodeId(node.id);
          onSelectNode?.({ id: node.id, data: node.data as GraphNodePayload });
        }}
        onEdgeClick={(_, edge) => {
          const rel = (edge.data as { rel?: NetworkRelationship } | undefined)?.rel;
          if (rel) onSelectEdge?.(rel);
        }}
      >
        <Background variant={BackgroundVariant.Dots} color="#26262E" gap={22} size={1.2} />
        <Controls showInteractive={false} />
        <Panel position="top-left" className="m-3">
          <div className="flex items-center gap-2.5 rounded-[8px] border border-[#2C2C30] bg-[#111114]/90 px-3 py-1.5 text-[12px] text-[#A3A3A3] shadow-lg backdrop-blur-md">
            <span className="inline-flex items-center gap-1.5 font-semibold text-[#FFFFFF]">
              <span className="h-2 w-2 rounded-full bg-[#FF2E2E]" />
              Topology Map
            </span>
            <span className="text-[#404040]">|</span>
            <span className="font-mono-tech">{displayNodes.length} nodes</span>
            <span className="text-[#404040]">·</span>
            <span className="font-mono-tech">{displayEdges.length} edges</span>
          </div>
        </Panel>
        <Panel position="top-right" className="m-3 flex items-center gap-2">
          <button
            type="button"
            onClick={() => setAnimateFlow((v) => !v)}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[12px] font-medium backdrop-blur-md transition-colors',
              animateFlow
                ? 'border-[#FF2E2E]/60 bg-[#240B0D]/90 text-[#FFFFFF]'
                : 'border-[#2C2C30] bg-[#111114]/90 text-[#A3A3A3] hover:text-[#FFFFFF]',
            )}
            title="Toggle animated active edge flow"
          >
            <Activity className={cn('h-3.5 w-3.5', animateFlow ? 'text-[#FF2E2E]' : 'text-[#858585]')} />
            Flow {animateFlow ? 'On' : 'Off'}
          </button>
          <button
            type="button"
            onClick={handleResetLayout}
            className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#2C2C30] bg-[#111114]/90 px-2.5 py-1.5 text-[12px] font-medium text-[#FFFFFF] backdrop-blur-md transition-colors hover:border-[#FF2E2E]/65 hover:bg-[#1C1C22]"
            title="Re-align nodes into hierarchical tiers and fit view"
          >
            <Crosshair className="h-3.5 w-3.5 text-[#FF2E2E]" />
            Auto-Align
          </button>
        </Panel>
        {showMinimap && (
          <MiniMap
            style={{ width: 156, height: 104 }}
            nodeColor={(n) => ((n.data as GraphNodePayload).accent as string) ?? '#A3A3A3'}
            maskColor="rgba(9, 9, 9, 0.82)"
          />
        )}
      </ReactFlow>
    </div>
  );
}
