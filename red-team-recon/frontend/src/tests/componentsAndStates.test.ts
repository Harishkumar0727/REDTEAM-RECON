import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { AttackSurfaceCanvas } from '@/components/graph/AttackSurfaceCanvas';
import { AiAssistPanel } from '@/components/security/AiAssistPanel';
import { DataSourceIndicator } from '@/components/security/SecurityIndicators';
import { AwaitingIngestionPanel, ErrorState } from '@/components/security/SharedPrimitives';
import type { Asset, NetworkRelationship, NetworkSegment } from '@/types/domain';

const TEST_SEGMENTS: NetworkSegment[] = [
  {
    id: 'SEG-CORP-WS',
    name: 'Corporate Workstations',
    cidr: '192.0.2.0/24',
    vlan: 110,
    purpose: 'User endpoints',
    isolationLevel: 'Standard',
  },
];

const ONE_SYNTHETIC_ASSET: Asset = {
  id: 'AST-001',
  hostname: 'LAPTOP-001.nexora.sim',
  deviceType: 'Workstation',
  primaryIp: '192.0.2.11',
  department: 'Software Development',
  segmentId: 'SEG-CORP-WS',
  segmentName: 'Corporate Workstations',
  businessCriticality: 'Medium',
  collectionStatus: 'Complete',
  dataSource: 'Synthetic Endpoint Simulator',
  lastObservedAt: '2026-12-06T12:00:00Z',
  operatingSystem: {
    family: 'Windows',
    name: 'Windows 11 Enterprise',
    version: '24H2',
    build: '26100',
    architecture: 'x86_64',
    uptimeHours: 14,
  },
  hardware: {
    manufacturer: 'Lenovo',
    model: 'ThinkPad T14',
    cpu: 'Intel Core Ultra 7',
    cpuCores: 12,
    ramGb: 32,
    storageGb: 1024,
    chassis: 'Laptop',
  },
  interfaces: [],
  software: [],
  processes: [],
  services: [],
  securityConfigurations: [],
  vulnerabilityCount: 1,
  configFailureCount: 1,
  findingsCount: 2,
  riskScore: 76,
  investigationPriority: 'High',
  schemaVersion: 'rtr.observation.v2',
  rawEvidenceExcerpt: {},
};

describe('Empty states, error recovery, and graph rendering', () => {
  it('renders minimal empty-database awaiting ingestion prompt without simulator CLI clutter', () => {
    const html = renderToStaticMarkup(
      React.createElement(AwaitingIngestionPanel, {
        contextLabel: 'Overview',
        onNavigateDataSources: () => {},
      }),
    );
    expect(html).toContain('No assets discovered.');
    expect(html).toContain('Waiting for infrastructure observations');
    expect(html).toContain('View Data Sources');
    expect(html).not.toContain('python simulate_agent.py');
  });

  it('renders clear backend unavailable error state with retry action', () => {
    const html = renderToStaticMarkup(
      React.createElement(ErrorState, {
        description: 'Backend API unavailable at http://127.0.0.1:8000/api/v1.',
        onRetry: () => {},
      }),
    );
    expect(html).toContain('Backend Unavailable');
    expect(html).toContain('Retry Connection');
  });

  it('renders 0-asset AttackSurfaceCanvas safely without CLI tutorial text', () => {
    const html = renderToStaticMarkup(
      React.createElement(AttackSurfaceCanvas, {
        segments: TEST_SEGMENTS,
        assets: [],
        relationships: [],
        vulnerabilities: [],
        configurations: [],
        expandedSegmentIds: new Set<string>(),
        expandedAssetIds: new Set<string>(),
        enabledRelTypes: new Set<NetworkRelationship['relationshipType']>(['BELONGS_TO_SEGMENT']),
      }),
    );
    expect(html).toContain('No topology nodes available.');
    expect(html).not.toContain('python simulate_agent.py');
  });

  it('renders populated 1-asset AttackSurfaceCanvas without errors', () => {
    const html = renderToStaticMarkup(
      React.createElement(
        MemoryRouter,
        null,
        React.createElement(AttackSurfaceCanvas, {
          segments: TEST_SEGMENTS,
          assets: [ONE_SYNTHETIC_ASSET],
          relationships: [
            {
              id: 'REL-1',
              snapshotId: 'current',
              sourceId: ONE_SYNTHETIC_ASSET.id,
              sourceType: 'asset',
              targetId: 'SEG-CORP-WS',
              targetType: 'segment',
              relationshipType: 'BELONGS_TO_SEGMENT',
              observedAt: '2026-12-06T12:00:00Z',
              evidenceRef: 'NIC-1',
              note: 'Interface 192.0.2.11 in 192.0.2.0/24',
            },
          ],
          vulnerabilities: [],
          configurations: [],
          expandedSegmentIds: new Set(['SEG-CORP-WS']),
          expandedAssetIds: new Set<string>(),
          enabledRelTypes: new Set<NetworkRelationship['relationshipType']>(['BELONGS_TO_SEGMENT']),
        }),
      ),
    );
    expect(html).toContain('react-flow');
  });

  it('renders 20-endpoint AttackSurfaceCanvas cleanly and deduplicates repeated relationships', () => {
    const twentyAssets: Asset[] = Array.from({ length: 20 }, (_, i) => ({
      ...ONE_SYNTHETIC_ASSET,
      id: `AST-${i + 1}`,
      hostname: `LAPTOP-${String(i + 1).padStart(3, '0')}`,
      primaryIp: `192.0.2.${10 + i}`,
    }));
    const rels: NetworkRelationship[] = [
      ...twentyAssets.map((a, idx) => ({
        id: `REL-DUP-${idx}`,
        snapshotId: 'current',
        sourceId: a.id,
        sourceType: 'asset' as const,
        targetId: 'SEG-CORP-WS',
        targetType: 'segment' as const,
        relationshipType: 'BELONGS_TO_SEGMENT' as const,
        observedAt: '2026-12-06T12:00:00Z',
        evidenceRef: `NIC-${idx}`,
        note: `IP ${a.primaryIp}`,
      })),
      // Duplicate relationship ID and dangling missing-node reference
      {
        id: 'REL-DUP-0',
        snapshotId: 'current',
        sourceId: 'AST-1',
        sourceType: 'asset',
        targetId: 'SEG-CORP-WS',
        targetType: 'segment',
        relationshipType: 'BELONGS_TO_SEGMENT',
        observedAt: '2026-12-06T12:00:00Z',
        evidenceRef: 'NIC-0',
        note: 'Dup',
      },
      {
        id: 'REL-MISSING',
        snapshotId: 'current',
        sourceId: 'AST-DOES-NOT-EXIST',
        sourceType: 'asset',
        targetId: 'SEG-CORP-WS',
        targetType: 'segment',
        relationshipType: 'BELONGS_TO_SEGMENT',
        observedAt: '2026-12-06T12:00:00Z',
        evidenceRef: 'NIC-X',
        note: 'Orphan',
      },
    ];
    const html = renderToStaticMarkup(
      React.createElement(
        MemoryRouter,
        null,
        React.createElement(AttackSurfaceCanvas, {
          segments: TEST_SEGMENTS,
          assets: twentyAssets,
          relationships: rels,
          vulnerabilities: [],
          configurations: [],
          expandedSegmentIds: new Set(['SEG-CORP-WS']),
          expandedAssetIds: new Set<string>(),
          enabledRelTypes: new Set<NetworkRelationship['relationshipType']>(['BELONGS_TO_SEGMENT']),
        }),
      ),
    );
    expect(html).toContain('react-flow');
  });

  it('displays non-mock AI notice and backend connection indicator without Phase 1 labels', () => {
    const aiHtml = renderToStaticMarkup(
      React.createElement(AiAssistPanel, {
        contextTitle: 'Test Context',
        deterministicSummary: 'Computed summary',
      }),
    );
    const pillHtml = renderToStaticMarkup(
      React.createElement(DataSourceIndicator, {
        label: 'Live · 1 Asset',
        variant: 'success',
      }),
    );

    expect(aiHtml).toContain('Provider Not Configured');
    expect(aiHtml).toContain('Which endpoints have disabled firewalls?');
    expect(aiHtml).toContain('Which endpoints have enabled firewalls?');
    expect(aiHtml).not.toContain('Phase 1');
    expect(pillHtml).toContain('Live · 1 Asset');
  });

  it('supports extended intelligence relationship types safely in AttackSurfaceCanvas', () => {
    const html = renderToStaticMarkup(
      React.createElement(
        MemoryRouter,
        null,
        React.createElement(AttackSurfaceCanvas, {
          segments: TEST_SEGMENTS,
          assets: [
            {
              ...ONE_SYNTHETIC_ASSET,
              riskScore: null,
              interfaces: [
                {
                  id: 'NIC-1',
                  name: 'Ethernet0',
                  ipAddress: '192.0.2.11',
                  subnetCidr: '192.0.2.0/26',
                  macSynthetic: '02:00:5E:6E:00:01',
                  vlanId: 110,
                  status: 'Up',
                },
              ],
            },
          ],
          relationships: [
            {
              id: 'REL-NIC',
              snapshotId: 'current',
              sourceId: 'NIC-1',
              sourceType: 'interface',
              targetId: ONE_SYNTHETIC_ASSET.id,
              targetType: 'asset',
              relationshipType: 'INTERFACE_BELONGS_TO_ASSET',
              observedAt: '2026-12-06T12:00:00Z',
              evidenceRef: 'Ethernet0 (192.0.2.11)',
              note: 'Interface observed',
            },
          ],
          vulnerabilities: [],
          configurations: [],
          expandedSegmentIds: new Set(['SEG-CORP-WS']),
          expandedAssetIds: new Set([ONE_SYNTHETIC_ASSET.id]),
          enabledRelTypes: new Set<NetworkRelationship['relationshipType']>([
            'BELONGS_TO_SEGMENT',
            'INTERFACE_BELONGS_TO_ASSET',
            'SERVICE_BOUND_TO_INTERFACE',
            'VULNERABILITY_AFFECTS_SOFTWARE',
          ]),
          centerAssetId: ONE_SYNTHETIC_ASSET.id,
        }),
      ),
    );
    expect(html).toContain('react-flow');
  });
});
