import { useMemo } from 'react';
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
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
  raw?: unknown;
}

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

  const accent = payload.accent ?? '#A6ACB8';

  return (
    <div
      className={cn(
        'min-w-[215px] max-w-[260px] rounded-[8px] border px-3.5 py-2.5 text-left transition-colors',
        selected
          ? 'border-[#C6F432] bg-[#1F2610] shadow-[0_0_0_1px_rgba(198,244,50,0.45)]'
          : 'border-[#2A2D33] bg-[#16171A] hover:border-[#C6F432]/65 hover:bg-[#1D1F23]',
      )}
      style={{ borderLeftWidth: '4px', borderLeftColor: accent }}
    >
      <Handle type="target" position={Position.Left} className="!h-2.5 !w-2.5 !bg-[#7C828E]" />
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <Icon className="h-4 w-4 shrink-0" style={{ color: accent }} />
          <span className="truncate text-[14px] font-semibold text-[#FFFFFF]">
            {payload.label}
          </span>
        </div>
        {payload.badge && (
          <span className="shrink-0 rounded-[6px] border border-[#2A2D33] bg-[#0B0B0C] px-1.5 py-0.5 text-[12px] font-medium text-[#A6ACB8]">
            {payload.badge}
          </span>
        )}
      </div>
      <div className="mt-1 line-clamp-2 text-[12px] leading-snug text-[#A6ACB8]">
        {payload.sublabel}
      </div>
      <Handle type="source" position={Position.Right} className="!h-2.5 !w-2.5 !bg-[#7C828E]" />
    </div>
  );
}

const nodeTypes = { reconNode: ReconNode };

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
  const { nodes, edges } = useMemo(() => {
    const builtNodes: Node[] = [];
    const builtEdges: Edge[] = [];
    const assetMap = new Map(assets.map((a) => [a.id, a]));
    const vulnMap = new Map(vulnerabilities.map((v) => [v.id, v]));
    const cfgMap = new Map(configurations.map((c) => [c.id, c]));

    // Overview compact grouped infrastructure view: 6 segments -> top representative asset per segment
    if (previewMode) {
      segments.forEach((seg, idx) => {
        const segAssets = assets.filter((a) => a.segmentId === seg.id);
        const topAsset = [...segAssets].sort(
          (a, b) => (b.riskScore ?? -1) - (a.riskScore ?? -1) || b.findingsCount - a.findingsCount,
        )[0];

        const col = idx < 3 ? 0 : 1;
        const row = idx % 3;
        const segX = col * 620 + 20;
        const segY = row * 120 + 20;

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
            position: { x: segX + 300, y: segY },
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
            builtEdges.push({
              id: segRel.id,
              source: seg.id,
              target: topAsset.id,
              style: { stroke: '#6B7280', strokeDasharray: '5 4', strokeWidth: 1.5 },
              data: { rel: segRel },
            });
          }
        }
      });

      // Deduplicate nodes and drop edges targeting missing nodes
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

    // Asset-centered exploration mode
    if (centerAssetId && assetMap.has(centerAssetId)) {
      const center = assetMap.get(centerAssetId)!;
      const seg = segments.find((s) => s.id === center.segmentId);
      const rels = relationships.filter(
        (r) =>
          (r.sourceId === center.id || r.targetId === center.id) &&
          enabledRelTypes.has(r.relationshipType),
      );
      const childRels = rels.filter((r) => r.relationshipType !== 'BELONGS_TO_SEGMENT');
      const centerY = Math.max(120, Math.floor((childRels.length * 88) / 2) - 40);

      if (seg) {
        builtNodes.push({
          id: seg.id,
          type: 'reconNode',
          position: { x: 20, y: centerY },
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
        position: { x: 340, y: centerY },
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
          builtEdges.push({
            id: rel.id,
            source: seg.id,
            target: center.id,
            style: { stroke: '#6B7280', strokeDasharray: '5 4', strokeWidth: 1.6 },
            data: { rel },
          });
          continue;
        }

        const otherId = rel.sourceId === center.id ? rel.targetId : rel.sourceId;
        const yPos = 20 + childIdx * 92;
        childIdx++;

        if (rel.relationshipType === 'OBSERVED_COMMUNICATION') {
          const peer = assetMap.get(otherId);
          if (!peer) continue;
          builtNodes.push({
            id: peer.id,
            type: 'reconNode',
            position: { x: 680, y: yPos },
            data: {
              kind: 'asset',
              label: peer.hostname,
              sublabel: `${peer.deviceType === 'NetworkDevice' ? 'Network' : peer.deviceType} · ${peer.primaryIp}`,
              badge: 'Peer',
              accent: '#E5E7EB',
              raw: peer,
            } satisfies GraphNodePayload,
          });
          builtEdges.push({
            id: rel.id,
            source: center.id,
            target: peer.id,
            label: 'Observed Comm',
            labelStyle: { fill: '#FFFFFF', fontSize: 12 },
            labelBgStyle: { fill: '#111214' },
            style: { stroke: '#C6F432', strokeWidth: 1.8 },
            data: { rel },
          });
          continue;
        }

        if (rel.sourceType === 'software') {
          const sw = center.software.find((s) => s.id === rel.sourceId);
          if (!sw) continue;
          builtNodes.push({
            id: sw.id,
            type: 'reconNode',
            position: { x: 680, y: yPos },
            data: {
              kind: 'software',
              label: sw.name,
              sublabel: `v${sw.version} · ${sw.ecosystem}`,
              accent: '#7C828E',
              raw: sw,
            } satisfies GraphNodePayload,
          });
        } else if (rel.sourceType === 'service') {
          const svc = center.services.find((s) => s.id === rel.sourceId);
          if (!svc) continue;
          builtNodes.push({
            id: svc.id,
            type: 'reconNode',
            position: { x: 680, y: yPos },
            data: {
              kind: 'service',
              label: svc.name,
              sublabel: `${svc.protocol ?? 'LOCAL'}:${svc.boundPort ?? '-'} (${svc.listenScope})`,
              accent: '#C6F432',
              raw: svc,
            } satisfies GraphNodePayload,
          });
        } else if (rel.sourceType === 'vulnerability') {
          const v = vulnMap.get(rel.sourceId);
          if (!v) continue;
          builtNodes.push({
            id: v.id,
            type: 'reconNode',
            position: { x: 680, y: yPos },
            data: {
              kind: 'vulnerability',
              label: v.referenceId,
              sublabel: `${v.affectedProduct} · ${v.severity}`,
              badge: 'Sim',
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
            position: { x: 680, y: yPos },
            data: {
              kind: 'interface',
              label: nic.name,
              sublabel: `${nic.ipAddress} · VLAN ${nic.vlanId}`,
              accent: '#A6ACB8',
              raw: nic,
            } satisfies GraphNodePayload,
          });
        } else if (rel.sourceType === 'configuration') {
          const c = cfgMap.get(rel.sourceId);
          if (!c) continue;
          builtNodes.push({
            id: c.id,
            type: 'reconNode',
            position: { x: 680, y: yPos },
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

        builtEdges.push({
          id: rel.id,
          source: edgeSource,
          target: edgeTarget,
          style: {
            stroke:
              rel.sourceType === 'vulnerability'
                ? '#EF4444'
                : rel.sourceType === 'configuration'
                  ? '#F59E0B'
                  : '#6B7280',
            strokeWidth: 1.5,
          },
          data: { rel },
        });
      }

      // Deduplicate nodes and drop edges targeting missing nodes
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

    // Full Attack Surface Workspace: compact 2-column grouped layout when no asset is expanded,
    // switching smoothly to 3-column tree when assets are expanded
    const shownAssetIds = new Set<string>();
    if (expandedAssetIds.size === 0 && expandedSegmentIds.size <= 1) {
      const expandedSegId = Array.from(expandedSegmentIds)[0];
      const expandedSeg = segments.find((s) => s.id === expandedSegId);
      const collapsedSegs = segments.filter((s) => s.id !== expandedSegId);

      // Left column: compact list of collapsed segments (1 card per segment)
      collapsedSegs.forEach((seg, idx) => {
        const segAssets = assets.filter((a) => a.segmentId === seg.id);
        builtNodes.push({
          id: seg.id,
          type: 'reconNode',
          position: { x: 20, y: 20 + idx * 102 },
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

      // Right area: focused/expanded segment + up to 5 assets
      if (expandedSeg) {
        const segAssets = assets.filter((a) => a.segmentId === expandedSeg.id);
        const visibleAssets = segAssets.slice(0, 24);
        const segMidY = Math.max(20, Math.floor((visibleAssets.length * 98) / 2) - 40);

        builtNodes.push({
          id: expandedSeg.id,
          type: 'reconNode',
          position: { x: 340, y: segMidY },
          data: {
            kind: 'segment',
            label: expandedSeg.id,
            sublabel: `${expandedSeg.name} · ${expandedSeg.cidr}`,
            badge: `${segAssets.length}`,
            accent: '#C6F432',
            expanded: true,
            raw: expandedSeg,
          } satisfies GraphNodePayload,
        });

        visibleAssets.forEach((asset, aIdx) => {
          shownAssetIds.add(asset.id);
          builtNodes.push({
            id: asset.id,
            type: 'reconNode',
            position: { x: 660, y: 20 + aIdx * 98 },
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
            builtEdges.push({
              id: segRel.id,
              source: expandedSeg.id,
              target: asset.id,
              style: { stroke: '#6B7280', strokeDasharray: '5 4', strokeWidth: 1.5 },
              data: { rel: segRel },
            });
          }
        });
      }

      // Deduplicate nodes and drop edges targeting missing nodes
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

    let segY = 24;

    for (const seg of segments) {
      const segAssets = assets.filter((a) => a.segmentId === seg.id);
      const isSegExpanded = expandedSegmentIds.has(seg.id);
      const visibleSegAssets = isSegExpanded ? segAssets.slice(0, 24) : segAssets.slice(0, 1);

      builtNodes.push({
        id: seg.id,
        type: 'reconNode',
        position: { x: 24, y: segY },
        data: {
          kind: 'segment',
          label: seg.id,
          sublabel: `${seg.name} · ${seg.cidr}`,
          badge: `${segAssets.length}`,
          accent: isSegExpanded ? '#C6F432' : '#FFFFFF',
          expanded: isSegExpanded,
          raw: seg,
        } satisfies GraphNodePayload,
      });

      let assetY = segY;
      for (const asset of visibleSegAssets) {
        shownAssetIds.add(asset.id);
        const isAssetExpanded = expandedAssetIds.has(asset.id);
        builtNodes.push({
          id: asset.id,
          type: 'reconNode',
          position: { x: 340, y: assetY },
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
          builtEdges.push({
            id: segRel.id,
            source: seg.id,
            target: asset.id,
            style: { stroke: '#6B7280', strokeDasharray: '5 4', strokeWidth: 1.5 },
            data: { rel: segRel },
          });
        }

        if (isAssetExpanded) {
          const childRels = relationships
            .filter(
              (r) =>
                r.targetId === asset.id &&
                r.relationshipType !== 'BELONGS_TO_SEGMENT' &&
                enabledRelTypes.has(r.relationshipType),
            )
            .slice(0, 5);

          childRels.forEach((rel, cIdx) => {
            const cy = assetY + cIdx * 84;
            let payload: GraphNodePayload | null = null;
            if (rel.sourceType === 'software') {
              const sw = asset.software.find((s) => s.id === rel.sourceId);
              if (sw) {
                payload = {
                  kind: 'software',
                  label: sw.name,
                  sublabel: `v${sw.version} · ${sw.ecosystem}`,
                  accent: '#7C828E',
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
                  accent: '#C6F432',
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
                  badge: 'Sim',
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
                  accent: '#A6ACB8',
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
                position: { x: 670, y: cy },
                data: payload,
              });
              builtEdges.push({
                id: rel.id,
                source: asset.id,
                target: rel.sourceId,
                style: { stroke: payload.accent ?? '#6B7280', strokeWidth: 1.5 },
                data: { rel },
              });
            }
          });
          assetY += Math.max(100, childRels.length * 84 + 16);
        } else {
          assetY += 94;
        }
      }

      segY = Math.max(segY + 106, assetY + 28);
    }

    if (enabledRelTypes.has('OBSERVED_COMMUNICATION')) {
      for (const rel of relationships) {
        if (
          rel.relationshipType === 'OBSERVED_COMMUNICATION' &&
          shownAssetIds.has(rel.sourceId) &&
          shownAssetIds.has(rel.targetId)
        ) {
          builtEdges.push({
            id: rel.id,
            source: rel.sourceId,
            target: rel.targetId,
            label: 'Observed Comm',
            labelStyle: { fill: '#FFFFFF', fontSize: 12 },
            labelBgStyle: { fill: '#111214' },
            style: { stroke: '#C6F432', strokeWidth: 2 },
            data: { rel },
          });
        }
      }
    }

    // Deduplicate nodes and drop edges targeting missing nodes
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
  ]);

  if (assets.length === 0) {
    return (
      <div
        style={{ height }}
        className="flex w-full flex-col items-center justify-center rounded-[10px] border border-dashed border-[#2A2D33] bg-[#0B0B0C] px-6 text-center"
      >
        <Layers className="mb-2.5 h-8 w-8 text-[#7C828E]" />
        <p className="text-[15px] font-medium text-[#FFFFFF]">No topology nodes available.</p>
        <p className="mt-1 text-[13px] text-[#7C828E]">
          Waiting for infrastructure observations.
        </p>
      </div>
    );
  }

  return (
    <div
      style={{ height }}
      className="w-full overflow-hidden rounded-[10px] border border-[#2A2D33] bg-[#0B0B0C]"
    >
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.14, maxZoom: 1 }}
        minZoom={0.35}
        maxZoom={1.75}
        onNodeClick={(_, node) => {
          onSelectNode?.({ id: node.id, data: node.data as GraphNodePayload });
        }}
        onEdgeClick={(_, edge) => {
          const rel = (edge.data as { rel?: NetworkRelationship } | undefined)?.rel;
          if (rel) onSelectEdge?.(rel);
        }}
      >
        <Background color="#1E2024" gap={24} size={1} />
        <Controls showInteractive={false} />
        {showMinimap && (
          <MiniMap
            style={{ width: 150, height: 100 }}
            nodeColor={(n) => ((n.data as GraphNodePayload).accent as string) ?? '#A6ACB8'}
            maskColor="rgba(11, 11, 12, 0.80)"
          />
        )}
      </ReactFlow>
    </div>
  );
}
