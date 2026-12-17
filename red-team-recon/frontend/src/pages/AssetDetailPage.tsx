import { useState } from 'react';
import { ArrowLeft, Network } from 'lucide-react';
import { useNavigate, useParams } from 'react-router-dom';
import { useWorkspace } from '@/app/useWorkspace';
import {
  useAssetDetailQuery,
  useAttackSurfaceQuery,
  useUpdateLifecycleMutation,
} from '@/hooks/useReconQueries';
import { AiAssistPanel } from '@/components/security/AiAssistPanel';
import { Input, NativeSelect } from '@/components/ui/input';
import type { FindingLifecycle } from '@/types/domain';
import {
  CollectionStatusIndicator,
  ConfigResultIndicator,
  DataSourceIndicator,
  EvidencePanel,
  PriorityIndicator,
  SeverityIndicator,
  VerificationIndicator,
} from '@/components/security/SecurityIndicators';
import { EmptyState, ErrorState, LoadingSkeleton, PageHeader } from '@/components/security/SharedPrimitives';
import { AttackSurfaceCanvas } from '@/components/graph/AttackSurfaceCanvas';
import { GraphLegend } from '@/components/graph/GraphLegend';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { formatChangeState, formatDeviceType, formatUtcTimestamp } from '@/utils/formatters';

const ANALYST_STATUS_OPTIONS = [
  'Open',
  'Under review',
  'Resolved based on evidence',
  'Accepted risk',
  'Not applicable',
  'No longer assessed',
];

function LifecycleRow({
  lifecycle,
  saving,
  onSave,
}: {
  lifecycle: FindingLifecycle;
  saving: boolean;
  onSave: (id: string, analystStatus: string, analystNotes: string) => void;
}) {
  const [status, setStatus] = useState(lifecycle.analystStatus);
  const [notes, setNotes] = useState(lifecycle.analystNotes || '');

  return (
    <div className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4 text-[13px]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <span className="font-mono-tech font-semibold text-[#FF2E2E]">
            {lifecycle.referenceOrRuleId}
          </span>
          <span className="ml-2 text-[#858585]">· {lifecycle.findingCategory}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[12px]">
          <span className="rounded-[6px] border border-[#2C2C30] bg-[#151515] px-2 py-0.5 text-[#A3A3A3]">
            Auto: {lifecycle.autoStatus}
          </span>
          <span className="rounded-[6px] border border-[#FF2E2E]/45 bg-[#240B0D] px-2 py-0.5 text-[#FF2E2E]">
            Analyst: {lifecycle.analystStatus}
          </span>
        </div>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2.5">
        <NativeSelect
          aria-label={`Analyst status for ${lifecycle.referenceOrRuleId}`}
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="h-9 min-w-[210px]"
        >
          {ANALYST_STATUS_OPTIONS.map((opt) => (
            <option key={opt} value={opt}>
              {opt}
            </option>
          ))}
        </NativeSelect>
        <Input
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          placeholder="Analyst triage note..."
          className="h-9 min-w-[200px] flex-1"
        />
        <Button
          size="sm"
          variant="secondary"
          disabled={saving}
          onClick={() => onSave(lifecycle.id, status, notes)}
        >
          {saving ? 'Saving...' : 'Update Status'}
        </Button>
      </div>
    </div>
  );
}

export function AssetDetailPage() {
  const { assetId = '' } = useParams();
  const navigate = useNavigate();
  const { assessmentId, snapshotId } = useWorkspace();

  const detailQuery = useAssetDetailQuery(assessmentId, snapshotId, assetId);
  const graphQuery = useAttackSurfaceQuery(assessmentId, snapshotId);
  const updateLifecycleMut = useUpdateLifecycleMutation();

  if (detailQuery.isLoading) return <LoadingSkeleton rows={10} />;

  if (detailQuery.isError || !detailQuery.data) {
    return (
      <ErrorState
        title="Asset Not Found in Selected Snapshot"
        description={
          (detailQuery.error as Error | undefined)?.message ??
          `Asset ${assetId} was not observed in snapshot ${snapshotId}.`
        }
        onRetry={() => navigate('/assets')}
      />
    );
  }

  const {
    asset,
    vulnerabilities,
    configurations,
    risks,
    relationships,
    exposures = [],
    evidence = [],
    correlations = [],
    lifecycles = [],
    remediation,
    history,
  } = detailQuery.data.data;
  void relationships;
  void exposures;

  return (
    <div className="space-y-6">
      <div>
        <Button size="sm" variant="ghost" onClick={() => navigate('/assets')}>
          <ArrowLeft className="h-4 w-4" />
          Back to Asset Inventory
        </Button>
      </div>

      <PageHeader
        title={asset.hostname}
        subtitle={`${asset.id} · ${formatDeviceType(asset.deviceType)} · ${asset.operatingSystem.name} ${asset.operatingSystem.version} · ${asset.department}`}
        meta={
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="rounded-[6px] border border-[#2C2C30] bg-[#111111] px-2.5 py-1 font-mono-tech text-[13px] text-[#FFFFFF]">
              {asset.primaryIp}
            </span>
            <PriorityIndicator priority={asset.investigationPriority} score={asset.riskScore} />
            {asset.insufficientCoverage && (
              <span className="rounded-[6px] border border-[#F59E0B]/50 bg-[#F59E0B]/10 px-2.5 py-1 text-[12px] font-medium text-[#FCD34D]">
                Insufficient Coverage ({asset.unknownConfigCount ?? 0} Unknown)
              </span>
            )}
            <CollectionStatusIndicator status={asset.collectionStatus} />
            <DataSourceIndicator
              compact
              label={asset.isSynthetic === false ? 'Real Endpoint Agent' : 'Synthetic Data'}
              variant={asset.isSynthetic === false ? 'success' : 'info'}
            />
          </div>
        }
        actions={
          <Button
            size="md"
            variant="secondary"
            onClick={() => navigate(`/attack-surface?focus=${asset.id}`)}
          >
            <Network className="h-4 w-4 text-[#FF2E2E]" />
            Center in Map
          </Button>
        }
      />

      {/* Structured Key Metadata Strip */}
      <div className="flex flex-wrap items-center gap-x-8 gap-y-2 rounded-[10px] border border-[#2C2C30] bg-[#151515] px-5 py-3.5 text-[14px]">
        <div>
          <span className="text-[#858585]">Segment: </span>
          <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
            {asset.segmentId} ({asset.segmentName})
          </span>
        </div>
        <div>
          <span className="text-[#858585]">Criticality: </span>
          <span className="font-medium text-[#FFFFFF]">{asset.businessCriticality}</span>
        </div>
        <div>
          <span className="text-[#858585]">Findings: </span>
          <span className="font-mono-tech text-[13px] text-[#FFFFFF]">{asset.findingsCount}</span>
        </div>
        <div>
          <span className="text-[#858585]">Last Observation: </span>
          <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
            {formatUtcTimestamp(asset.lastObservedAt)}
          </span>
        </div>
      </div>

      {/* 6 Cohesive Asset Investigation Tabs */}
      <Tabs defaultValue="overview" className="overflow-hidden rounded-[10px] border border-[#2C2C30] bg-[#151515]">
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="system-network">
            System &amp; Network ({asset.interfaces.length + exposures.length})
          </TabsTrigger>
          <TabsTrigger value="software-services">
            Software &amp; Services (
            {asset.software.length + asset.processes.length + asset.services.length})
          </TabsTrigger>
          <TabsTrigger value="findings">
            Security Findings ({vulnerabilities.length + configurations.length})
          </TabsTrigger>
          <TabsTrigger value="risk-coverage">
            Risk &amp; Coverage ({risks.length + correlations.length})
          </TabsTrigger>
          <TabsTrigger value="evidence-history">
            Evidence &amp; History ({history.length + evidence.length})
          </TabsTrigger>
        </TabsList>

        <div className="p-6">
          <TabsContent value="overview" className="pt-0 space-y-6">
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
              <section className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-5">
                <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">Asset Identity</h3>
                <dl className="space-y-2.5 text-[14px]">
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#858585]">Hostname</dt>
                    <dd className="font-mono-tech text-[13px]">{asset.hostname}</dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#858585]">Segment</dt>
                    <dd className="text-right">{asset.segmentName}</dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#858585]">Department</dt>
                    <dd>{asset.department}</dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#858585]">Collection</dt>
                    <dd>{asset.collectionStatus}</dd>
                  </div>
                </dl>
              </section>

              <section className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-5">
                <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                  Posture Summary
                </h3>
                <dl className="space-y-2.5 text-[14px]">
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#858585]">Potential Vulnerability Matches</dt>
                    <dd className="font-mono-tech text-[14px] font-semibold text-[#EF4444]">
                      {vulnerabilities.length}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#858585]">Failed Configuration Rules</dt>
                    <dd className="font-mono-tech text-[14px] font-semibold text-[#F59E0B]">
                      {asset.configFailureCount}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#858585]">Composite Risk Score</dt>
                    <dd className="font-mono-tech text-[14px]">
                      {asset.riskScore !== null && asset.riskScore !== undefined
                        ? `${asset.riskScore} / 100`
                        : 'Insufficient Evidence'}
                    </dd>
                  </div>
                  <div className="flex justify-between gap-4">
                    <dt className="text-[#858585]">Observed Services</dt>
                    <dd className="font-mono-tech text-[14px]">{asset.services.length}</dd>
                  </div>
                </dl>
              </section>

              <section className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-5">
                <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                  Topology &amp; Provenance
                </h3>
                <p className="text-[14px] leading-relaxed text-[#A3A3A3]">
                  {relationships.length} observation edges linked to{' '}
                  <span className="font-mono-tech text-[13px] text-[#FFFFFF]">
                    {asset.hostname}
                  </span>{' '}
                  ({snapshotId}). Inspect the Evidence &amp; History tab for graph relationships and
                  raw provenance.
                </p>
              </section>
            </div>

            {(asset.coverage || asset.aggregationRationale || asset.assessmentPosture) && (
              <section className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
                    Assessment Coverage & Posture Summary
                  </h3>
                  {asset.assessmentPosture && (
                    <span className="rounded-[6px] border border-[#FF2E2E]/45 bg-[#240B0D] px-2.5 py-0.5 text-[12px] font-medium text-[#FF2E2E]">
                      {asset.assessmentPosture}
                    </span>
                  )}
                </div>
                {asset.aggregationRationale && (
                  <p className="text-[13px] leading-relaxed text-[#A3A3A3]">
                    {asset.aggregationRationale}
                  </p>
                )}
                {asset.coverage && (
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                    {[
                      ['Collection Coverage', `${asset.coverage.collectionCoveragePercent}%`],
                      ['Config Rule Coverage', `${asset.coverage.configurationCoveragePercent}%`],
                      ['Version Parseability', `${asset.coverage.vulnerabilityCoveragePercent}%`],
                      ['Catalog Product Coverage', `${asset.coverage.catalogProductCoveragePercent ?? 0}%`],
                      [
                        'Risk Factor Coverage',
                        asset.coverage.riskFactorCoveragePercent !== null &&
                        asset.coverage.riskFactorCoveragePercent !== undefined
                          ? `${asset.coverage.riskFactorCoveragePercent}%`
                          : 'N/A (0 risks)',
                      ],
                    ].map(([label, val]) => (
                      <div
                        key={String(label)}
                        className="rounded-[8px] border border-[#2C2C30] bg-[#151515] p-3"
                      >
                        <div className="text-[12px] text-[#858585]">{label}</div>
                        <div className="mt-1 font-mono-tech text-[17px] font-semibold text-[#FFFFFF]">
                          {val}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            )}
          </TabsContent>

          <TabsContent value="system-network" className="pt-0 space-y-6">
            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">Operating System & Collection</h3>
              <div className="overflow-hidden rounded-[10px] border border-[#2C2C30] bg-[#111111]">
              <dl className="grid grid-cols-1 divide-y divide-[#1E1E22] md:grid-cols-2 md:divide-y-0">
                {[
                  ['OS Family', asset.operatingSystem.family],
                  ['Operating System', asset.operatingSystem.name],
                  ['OS Version', asset.operatingSystem.version],
                  ['Build / Kernel', asset.operatingSystem.build],
                  ['Architecture', asset.operatingSystem.architecture],
                  [
                    'Uptime',
                    asset.operatingSystem.uptimeHours !== null
                      ? `${asset.operatingSystem.uptimeHours} hours`
                      : 'Unavailable',
                  ],
                  ['Schema Version', asset.schemaVersion],
                  ['Collection Status', asset.collectionStatus],
                  ['Observed At', formatUtcTimestamp(asset.lastObservedAt)],
                  ['Data Source', asset.dataSource],
                ].map(([k, v]) => (
                  <div
                    key={k}
                    className="flex items-center justify-between gap-4 border-b border-[#1E1E22] px-5 py-3.5 text-[14px]"
                  >
                    <dt className="text-[#858585]">{k}</dt>
                    <dd className="font-mono-tech text-[13px] text-[#FFFFFF]">{v}</dd>
                  </div>
                ))}
              </dl>
            </div>
            </div>

            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">Hardware Specifications</h3>
            <div className="overflow-hidden rounded-[10px] border border-[#2C2C30] bg-[#111111]">
              <dl className="grid grid-cols-1 md:grid-cols-2">
                {[
                  ['Manufacturer', asset.hardware.manufacturer],
                  ['Model', asset.hardware.model],
                  ['Processor', asset.hardware.cpu],
                  ['CPU Cores', String(asset.hardware.cpuCores)],
                  ['Memory (RAM)', `${asset.hardware.ramGb} GB`],
                  ['Storage Capacity', `${asset.hardware.storageGb} GB`],
                  ['Chassis Classification', asset.hardware.chassis],
                ].map(([k, v]) => (
                  <div
                    key={k}
                    className="flex items-center justify-between gap-4 border-b border-[#1E1E22] px-5 py-3.5 text-[14px]"
                  >
                    <dt className="text-[#858585]">{k}</dt>
                    <dd className="font-mono-tech text-[13px] text-[#FFFFFF]">{v}</dd>
                  </div>
                ))}
              </dl>
            </div>
            </div>

            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                Network Interfaces &amp; Local Listeners ({asset.interfaces.length})
              </h3>
              <div className="overflow-x-auto rounded-[10px] border border-[#2C2C30]">
                <table className="w-full text-left text-[14px]">
                  <thead className="border-b border-[#2C2C30] bg-[#1C1C1C] text-[13px] font-semibold text-[#A3A3A3]">
                    <tr>
                      <th className="px-4 py-3">Interface</th>
                      <th className="px-4 py-3">IP Address</th>
                      <th className="px-4 py-3">Subnet CIDR</th>
                      <th className="px-4 py-3">VLAN</th>
                      <th className="px-4 py-3">MAC Address</th>
                      <th className="px-4 py-3">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E1E22]">
                    {asset.interfaces.map((nic) => (
                      <tr key={nic.id} className="hover:bg-[#242424]">
                        <td className="px-4 py-3 font-mono-tech text-[13px]">{nic.name}</td>
                        <td className="px-4 py-3 font-mono-tech text-[13px] text-[#E5E7EB]">
                          {nic.ipAddress}
                        </td>
                        <td className="px-4 py-3 font-mono-tech text-[13px]">{nic.subnetCidr}</td>
                        <td className="px-4 py-3 font-mono-tech text-[13px]">{nic.vlanId}</td>
                        <td className="px-4 py-3 font-mono-tech text-[13px] text-[#A3A3A3]">
                          {nic.macSynthetic}
                        </td>
                        <td className="px-4 py-3">{nic.status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {exposures.length > 0 && (
                <div className="space-y-2 pt-4">
                  <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
                    Attack Surface Exposure Indicators ({exposures.length})
                  </h3>
                  <div className="overflow-x-auto rounded-[10px] border border-[#2C2C30]">
                    <table className="w-full text-left text-[14px]">
                      <thead className="border-b border-[#2C2C30] bg-[#1C1C1C] text-[13px] font-semibold text-[#A3A3A3]">
                        <tr>
                          <th className="px-4 py-3">Service / Process</th>
                          <th className="px-4 py-3">Binding</th>
                          <th className="px-4 py-3">Listen Scope</th>
                          <th className="px-4 py-3">Classification</th>
                          <th className="px-4 py-3">Coverage</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E1E22]">
                        {exposures.map((exp) => (
                          <tr key={exp.id} className="hover:bg-[#242424]">
                            <td className="px-4 py-3 font-medium text-[#FFFFFF]">
                              {exp.serviceName}
                              <span className="block font-mono-tech text-[11px] text-[#858585]">
                                {exp.serviceCategory} · {exp.evidenceId}
                              </span>
                            </td>
                            <td className="px-4 py-3 font-mono-tech text-[13px] text-[#E5E7EB]">
                              {exp.protocol ?? 'LOCAL'}:{exp.localPort ?? 'N/A'} ({exp.bindAddress})
                            </td>
                            <td className="px-4 py-3 text-[13px] text-[#F59E0B]">
                              {exp.listenScope}
                            </td>
                            <td className="px-4 py-3 text-[13px] text-[#E5E7EB]">
                              {exp.exposureClassification}
                            </td>
                            <td className="px-4 py-3 font-mono-tech text-[13px] text-[#A3A3A3]">
                              {exp.confidenceCoverage}%
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {asset.localNetworkObservations && asset.localNetworkObservations.length > 0 && (
                <div className="space-y-2 pt-4">
                  <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
                    Local Network Observations ({asset.localNetworkObservations.length})
                  </h3>
                  <div className="overflow-x-auto rounded-[10px] border border-[#2C2C30]">
                    <table className="w-full text-left text-[14px]">
                      <thead className="border-b border-[#2C2C30] bg-[#1C1C1C] text-[13px] font-semibold text-[#A3A3A3]">
                        <tr>
                          <th className="px-4 py-3">Protocol</th>
                          <th className="px-4 py-3">Bind Address</th>
                          <th className="px-4 py-3">Process</th>
                          <th className="px-4 py-3">Listen Scope</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E1E22]">
                        {asset.localNetworkObservations.map((obs) => (
                          <tr key={obs.id} className="hover:bg-[#242424]">
                            <td className="px-4 py-3 font-mono-tech text-[13px] text-[#E5E7EB]">
                              {obs.protocol}
                            </td>
                            <td className="px-4 py-3 font-mono-tech text-[13px] text-[#FFFFFF]">
                              {obs.bindAddress}:{obs.localPort}
                            </td>
                            <td className="px-4 py-3 font-mono-tech text-[13px] text-[#A3A3A3]">
                              {obs.processName || 'Unknown'}
                            </td>
                            <td className="px-4 py-3 text-[13px] text-[#FF2E2E]">
                              {obs.listenScope}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          </TabsContent>

          <TabsContent value="software-services" className="pt-0 space-y-6">
            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                Installed Software ({asset.software.length})
              </h3>
            {asset.software.length === 0 ? (
              <EmptyState
                title="No Software Observations Recorded"
                description="Collection status or manual entry did not provide package observations for this asset."
              />
            ) : (
              <div className="overflow-x-auto rounded-[10px] border border-[#2C2C30]">
                <table className="w-full text-left text-[14px]">
                  <thead className="border-b border-[#2C2C30] bg-[#1C1C1C] text-[13px] font-semibold text-[#A3A3A3]">
                    <tr>
                      <th className="px-4 py-3">Product</th>
                      <th className="px-4 py-3">Vendor</th>
                      <th className="px-4 py-3">Version</th>
                      <th className="px-4 py-3">Ecosystem</th>
                      <th className="px-4 py-3">Install Path</th>
                      <th className="px-4 py-3">Potential Matches</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E1E22]">
                    {asset.software.map((sw) => (
                      <tr key={sw.id} className="hover:bg-[#242424]">
                        <td className="px-4 py-3 font-medium text-[#FFFFFF]">{sw.name}</td>
                        <td className="px-4 py-3 text-[#A3A3A3]">{sw.vendor}</td>
                        <td className="px-4 py-3 font-mono-tech text-[13px] text-[#FFFFFF]">
                          {sw.version}
                        </td>
                        <td className="px-4 py-3 text-[#A3A3A3]">{sw.ecosystem}</td>
                        <td className="px-4 py-3 font-mono-tech text-[13px] text-[#858585]">
                          {sw.installPath}
                        </td>
                        <td className="px-4 py-3 font-mono-tech text-[13px]">
                          {sw.potentialFindingIds.length > 0 ? (
                            <span className="text-[#EF4444]">
                              {sw.potentialFindingIds.join(', ')}
                            </span>
                          ) : (
                            <span className="text-[#858585]">None matched</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            </div>

            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                Running Processes ({asset.processes.length})
              </h3>
            {asset.processes.length === 0 ? (
              <EmptyState
                title="No Process Telemetry Available"
                description="Process inventory was not captured in this telemetry snapshot."
              />
            ) : (
              <div className="overflow-x-auto rounded-[10px] border border-[#2C2C30]">
                <table className="w-full text-left text-[14px]">
                  <thead className="border-b border-[#2C2C30] bg-[#1C1C1C] text-[13px] font-semibold text-[#A3A3A3]">
                    <tr>
                      <th className="px-4 py-3">PID</th>
                      <th className="px-4 py-3">Process Name</th>
                      <th className="px-4 py-3">User Context</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3 text-right">CPU %</th>
                      <th className="px-4 py-3 text-right">Memory (MB)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E1E22]">
                    {asset.processes.map((proc) => (
                      <tr key={proc.id} className="hover:bg-[#242424]">
                        <td className="px-4 py-3 font-mono-tech text-[13px] text-[#A3A3A3]">
                          {proc.pid}
                        </td>
                        <td className="px-4 py-3 font-mono-tech text-[13px] text-[#FFFFFF]">
                          {proc.name}
                        </td>
                        <td className="px-4 py-3 font-mono-tech text-[13px] text-[#A3A3A3]">
                          {proc.userContext}
                        </td>
                        <td
                          className={`px-4 py-3 font-medium ${
                            proc.status.toLowerCase() === 'running'
                              ? 'text-[#22C55E]'
                              : 'text-[#858585]'
                          }`}
                        >
                          {proc.status}
                        </td>
                        <td className="px-4 py-3 text-right font-mono-tech text-[13px]">
                          {proc.cpuPercent ?? 'N/A'}
                        </td>
                        <td className="px-4 py-3 text-right font-mono-tech text-[13px]">
                          {proc.memoryMb ?? 'N/A'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            </div>

            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                System Services ({asset.services.length})
              </h3>
            {asset.services.length === 0 ? (
              <EmptyState
                title="No Services Observed"
                description="No local service bindings were recorded for this asset."
              />
            ) : (
              <div className="overflow-x-auto rounded-[10px] border border-[#2C2C30]">
                <table className="w-full text-left text-[14px]">
                  <thead className="border-b border-[#2C2C30] bg-[#1C1C1C] text-[13px] font-semibold text-[#A3A3A3]">
                    <tr>
                      <th className="px-4 py-3">Service</th>
                      <th className="px-4 py-3">Display Name</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Startup</th>
                      <th className="px-4 py-3">Local Binding</th>
                      <th className="px-4 py-3">Listen Scope</th>
                      <th className="px-4 py-3">Associated Product</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E1E22]">
                    {asset.services.map((svc) => (
                      <tr key={svc.id} className="hover:bg-[#242424]">
                        <td className="px-4 py-3 font-mono-tech text-[13px] text-[#FFFFFF]">
                          {svc.name}
                        </td>
                        <td className="px-4 py-3 text-[#A3A3A3]">{svc.displayName}</td>
                        <td
                          className={`px-4 py-3 font-medium ${
                            svc.status.toLowerCase() === 'running'
                              ? 'text-[#22C55E]'
                              : svc.status.toLowerCase() === 'stopped'
                                ? 'text-[#858585]'
                                : 'text-[#F59E0B]'
                          }`}
                        >
                          {svc.status}
                        </td>
                        <td className="px-4 py-3 text-[#A3A3A3]">{svc.startupType}</td>
                        <td className="px-4 py-3 font-mono-tech text-[13px]">
                          {svc.protocol ?? 'LOCAL'}:{svc.boundPort ?? '-'}
                        </td>
                        <td className="px-4 py-3 font-mono-tech text-[13px] text-[#E5E7EB]">
                          {svc.listenScope}
                        </td>
                        <td className="px-4 py-3 text-[#FFFFFF]">{svc.associatedProduct}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            </div>
          </TabsContent>

          <TabsContent value="findings" className="pt-0 space-y-6">
            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                Potential Vulnerability Matches ({vulnerabilities.length})
              </h3>
              {vulnerabilities.length === 0 ? (
                <EmptyState
                  title="No Potential Vulnerability Matches"
                  description="No software version rules matched advisory definitions on this asset."
                />
              ) : (
                <div className="space-y-4">
                  {vulnerabilities.map((v) => (
                    <div
                      key={v.id}
                      className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-5 text-[14px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <span className="font-mono-tech text-[14px] font-semibold text-[#FF2E2E]">
                            {v.referenceId}
                          </span>
                          <SeverityIndicator severity={v.severity} />
                          <VerificationIndicator status={v.applicabilityStatus} />
                        </div>
                        <PriorityIndicator priority={v.investigationPriority} score={v.riskScore} />
                      </div>
                      <div className="mt-2 text-[16px] font-medium text-[#FFFFFF]">{v.title}</div>
                      <p className="mt-1.5 text-[14px] text-[#A3A3A3]">{v.description}</p>
                      <div className="mt-3 text-[13px] text-[#858585]">
                        Installed:{' '}
                        <span className="font-mono-tech text-[#FFFFFF]">
                          {v.affectedProduct} {v.installedVersion}
                        </span>{' '}
                        · Limitation: {v.applicabilityLimitation}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-4">
              <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
                Security Configuration &amp; Access Policy ({configurations.length} Rules)
              </h3>
              {asset.accessPolicy && (
                <div className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
                  <h3 className="mb-3 text-[15px] font-semibold text-[#FFFFFF]">
                    Observed Access &amp; Privilege Posture
                  </h3>
                  <div className="grid grid-cols-1 gap-3 text-[14px] sm:grid-cols-4">
                    <div>
                      <span className="block text-[12px] text-[#858585]">Privilege Model</span>
                      <span className="font-mono-tech text-[#FFFFFF]">
                        {asset.accessPolicy.privilegeModel}
                      </span>
                    </div>
                    <div>
                      <span className="block text-[12px] text-[#858585]">MFA / Hardware Token</span>
                      <span className="font-mono-tech text-[#FFFFFF]">
                        {asset.accessPolicy.mfaEnforced}
                      </span>
                    </div>
                    <div>
                      <span className="block text-[12px] text-[#858585]">Remote Admin Policy</span>
                      <span className="font-mono-tech text-[#FFFFFF]">
                        {asset.accessPolicy.remoteAdminPolicy}
                      </span>
                    </div>
                    <div>
                      <span className="block text-[12px] text-[#858585]">Policy Notes</span>
                      <span className="font-mono-tech text-[#FFFFFF]">
                        {asset.accessPolicy.notes || 'None'}
                      </span>
                    </div>
                  </div>
                </div>
              )}
              <div className="overflow-x-auto rounded-[10px] border border-[#2C2C30]">
                <table className="w-full text-left text-[14px]">
                  <thead className="border-b border-[#2C2C30] bg-[#1C1C1C] text-[13px] font-semibold text-[#A3A3A3]">
                    <tr>
                      <th className="px-4 py-3">Rule</th>
                      <th className="px-4 py-3">Observed Value</th>
                      <th className="px-4 py-3">Expected Value</th>
                      <th className="px-4 py-3">Result</th>
                      <th className="px-4 py-3">Severity</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E1E22]">
                    {configurations.map((c) => (
                      <tr key={c.id} className="hover:bg-[#242424]">
                        <td className="px-4 py-3.5">
                          <div className="font-medium text-[#FFFFFF]">{c.ruleTitle}</div>
                          <div className="font-mono-tech text-[12px] text-[#858585]">{c.ruleId}</div>
                        </td>
                        <td className="px-4 py-3.5 font-mono-tech text-[13px] text-[#A3A3A3]">
                          {c.observedValue ?? 'Unknown (Not Collected)'}
                        </td>
                        <td className="px-4 py-3.5 font-mono-tech text-[13px] text-[#FFFFFF]">
                          {c.expectedValue}
                        </td>
                        <td className="px-4 py-3.5">
                          <ConfigResultIndicator result={c.result} />
                        </td>
                        <td className="px-4 py-3.5">
                          <SeverityIndicator severity={c.severity} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </TabsContent>

          <TabsContent value="risk-coverage" className="pt-0 space-y-6">
            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                Risk Intelligence Breakdown ({risks.length})
              </h3>
              {risks.length === 0 ? (
                <EmptyState
                  title="Low Baseline Risk"
                  description="No elevated vulnerability or failed configuration items contribute to risk scoring on this asset."
                />
              ) : (
                <div className="space-y-4">
                  {risks.map((r) => (
                    <div
                      key={r.id}
                      className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-5 text-[14px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <span className="text-[16px] font-semibold text-[#FFFFFF]">
                          {r.findingTitle}
                        </span>
                        <PriorityIndicator priority={r.priorityBand} score={r.compositeScore} />
                      </div>
                      <p className="mt-2 text-[14px] text-[#A3A3A3]">{r.explanation}</p>
                      <div className="mt-3 grid grid-cols-2 gap-3 text-[13px] text-[#858585] sm:grid-cols-4">
                        <div>Severity (40%): {r.severityScore ?? 'Unknown (Excluded)'}</div>
                        <div>Criticality (25%): {r.businessCriticalityScore ?? 'Unknown (Excluded)'}</div>
                        <div>Exposure (20%): {r.observedExposureScore ?? 'Unknown (Excluded)'}</div>
                        <div>Threat Context (15%): {r.threatContextScore ?? 'Unknown (Excluded)'}</div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                Correlated Multi-Factor Findings ({correlations.length})
              </h3>
              {correlations.length === 0 ? (
                <EmptyState
                  title="No Cross-Layer Correlations Triggered"
                  description="No combined exposure, vulnerability, or baseline configuration rules triggered together on this asset."
                />
              ) : (
                <div className="space-y-3">
                  {correlations.map((c) => (
                    <div
                      key={c.id}
                      className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4 text-[14px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono-tech text-[13px] font-semibold text-[#FF2E2E]">
                          {c.correlationRuleId}
                        </span>
                        <PriorityIndicator priority={c.investigationPriority} score={null} />
                      </div>
                      <div className="mt-1.5 font-semibold text-[#FFFFFF]">{c.title}</div>
                      <p className="mt-1 text-[13px] text-[#A3A3A3]">{c.explanation}</p>
                      <div className="mt-2 flex flex-wrap gap-3 text-[12px] text-[#858585]">
                        <span>Evidence Coverage: {c.evidenceCoverage}%</span>
                        <span>Limitations: {c.limitations}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                Grouped Defensive Remediation ({remediation?.groupedActions?.length ?? 0})
              </h3>
              {!remediation || remediation.groupedActions.length === 0 ? (
                <p className="text-[13px] text-[#858585]">
                  No grouped remediation guidance generated for this asset.
                </p>
              ) : (
                <div className="space-y-3">
                  {remediation.groupedActions.map((rem) => (
                    <div
                      key={rem.groupKey}
                      className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4 text-[13px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[#FFFFFF]">{rem.title}</span>
                        <span className="font-mono-tech text-[12px] text-[#FF2E2E]">
                          {rem.referenceOrRuleId} · {rem.priority}
                        </span>
                      </div>
                      <p className="mt-1.5 text-[#FF2E2E]">{rem.recommendedAction}</p>
                      <p className="mt-1 text-[#A3A3A3]">
                        Verification: {rem.verificationGuidance}
                      </p>
                      <p className="mt-1 text-[12px] text-[#858585]">
                        Limitations: {rem.limitations}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                Finding Lifecycle Tracking ({lifecycles.length})
              </h3>
              {lifecycles.length === 0 ? (
                <p className="text-[13px] text-[#858585]">
                  No tracked finding lifecycles recorded for this asset yet.
                </p>
              ) : (
                <div className="space-y-3">
                  {lifecycles.map((lf) => (
                    <LifecycleRow
                      key={lf.id}
                      lifecycle={lf}
                      saving={updateLifecycleMut.isPending}
                      onSave={(id, analystStatus, analystNotes) =>
                        void updateLifecycleMut.mutate({
                          lifecycleId: id,
                          analystStatus,
                          analystNotes,
                        })
                      }
                    />
                  ))}
                </div>
              )}
            </div>
          </TabsContent>

          <TabsContent value="evidence-history" className="pt-0 space-y-6">
            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">Asset Topology Graph</h3>
            {graphQuery.data && (
              <>
                <AttackSurfaceCanvas
                  segments={graphQuery.data.data.segments}
                  assets={graphQuery.data.data.assets}
                  relationships={graphQuery.data.data.relationships}
                  vulnerabilities={graphQuery.data.data.vulnerabilities}
                  configurations={graphQuery.data.data.configurations}
                  expandedSegmentIds={new Set([asset.segmentId])}
                  expandedAssetIds={new Set([asset.id])}
                  enabledRelTypes={
                    new Set([
                      'BELONGS_TO_SEGMENT',
                      'INTERFACE_BELONGS_TO_ASSET',
                      'INSTALLED_ON_ASSET',
                      'RUNS_ON_ASSET',
                      'SERVICE_BOUND_TO_INTERFACE',
                      'VULNERABILITY_AFFECTS_SOFTWARE',
                      'ASSOCIATED_WITH_FINDING',
                      'OBSERVED_COMMUNICATION',
                    ])
                  }
                  centerAssetId={asset.id}
                  height={480}
                  showMinimap={false}
                />
                <GraphLegend compact />
              </>
            )}
            </div>

            <div>
              <h3 className="mb-3 text-[16px] font-semibold text-[#FFFFFF]">
                Historical Deltas ({history.length})
              </h3>
            {history.length === 0 ? (
              <EmptyState
                title="No Historical Deltas Recorded"
                description="No attribute changes have been observed for this asset across ingested revisions."
              />
            ) : (
              <div className="space-y-4">
                {history.map((h) => (
                  <div
                    key={h.id}
                    className="rounded-[10px] border border-[#2C2C30] bg-[#111111] p-5 text-[14px]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-[#FFFFFF]">{h.attribute}</span>
                      <span className="font-mono-tech text-[13px] text-[#FF2E2E]">
                        {formatChangeState(h.changeState)} · {h.fromSnapshotId} → {h.toSnapshotId}
                      </span>
                    </div>
                    <div className="mt-3 grid grid-cols-1 gap-3 text-[13px] sm:grid-cols-2">
                      <div className="rounded-[8px] border border-[#2C2C30] bg-[#090909] p-3">
                        <span className="block text-[12px] text-[#858585]">Before</span>
                        <span className="mt-1 block font-mono-tech text-[#A3A3A3]">
                          {h.beforeValue ?? 'Not present'}
                        </span>
                      </div>
                      <div className="rounded-[8px] border border-[#2C2C30] bg-[#090909] p-3">
                        <span className="block text-[12px] text-[#858585]">After</span>
                        <span className="mt-1 block font-mono-tech text-[#FFFFFF]">
                          {h.afterValue ?? 'Not observed'}
                        </span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
            </div>

            <div className="space-y-6">
            <EvidencePanel
              title={`Collection Evidence — ${asset.hostname}`}
              source={asset.dataSource}
              timestamp={formatUtcTimestamp(asset.lastObservedAt)}
              schemaVersion={asset.schemaVersion}
              disclaimer={
                asset.isSynthetic === false
                  ? 'Signed endpoint agent observation persisted in the RED TEAM RECON backend.'
                  : 'Synthetic simulator observation persisted in the RED TEAM RECON backend.'
              }
              items={[
                { label: 'Collection Status', value: asset.collectionStatus },
                { label: 'Software Records', value: String(asset.software.length) },
                { label: 'Observed Services', value: String(asset.services.length) },
                { label: 'Config Rules Evaluated', value: String(configurations.length) },
                { label: 'Evidence Records Logged', value: String(evidence.length) },
                ...(asset.syntheticProfileProvenance?.requestedProfile
                  ? [
                      {
                        label: 'Synthetic Generation Profile',
                        value: `${asset.syntheticProfileProvenance.requestedProfile}${
                          asset.syntheticProfileProvenance.profileMismatch
                            ? ` (Calculated: ${asset.investigationPriority})`
                            : ''
                        }`,
                      },
                    ]
                  : []),
              ]}
              rawExcerpt={asset.rawEvidenceExcerpt}
            />

            {evidence.length > 0 && (
              <div className="space-y-2">
                <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
                  Persisted Intelligence Evidence Ledger ({evidence.length})
                </h3>
                <div className="overflow-x-auto rounded-[10px] border border-[#2C2C30]">
                  <table className="w-full text-left text-[13px]">
                    <thead className="border-b border-[#2C2C30] bg-[#1C1C1C] font-semibold text-[#A3A3A3]">
                      <tr>
                        <th className="px-4 py-3">Evidence ID</th>
                        <th className="px-4 py-3">Category</th>
                        <th className="px-4 py-3">Reference / Rule</th>
                        <th className="px-4 py-3">Observed Value</th>
                        <th className="px-4 py-3">Policy</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E1E22]">
                      {evidence.map((ev) => (
                        <tr key={ev.id} className="hover:bg-[#242424]">
                          <td className="px-4 py-3 font-mono-tech text-[#FF2E2E]">{ev.id}</td>
                          <td className="px-4 py-3 text-[#E5E7EB]">{ev.observationCategory}</td>
                          <td className="px-4 py-3 font-mono-tech text-[#FFFFFF]">
                            {ev.referenceOrRuleId}
                          </td>
                          <td className="px-4 py-3 font-mono-tech text-[#A3A3A3]">
                            {ev.observedValue}
                          </td>
                          <td className="px-4 py-3 font-mono-tech text-[#858585]">
                            {ev.analysisVersion}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
            </div>
          </TabsContent>
        </div>
      </Tabs>

      <AiAssistPanel
        contextTitle={asset.hostname}
        assessmentId={assessmentId}
        snapshotId={snapshotId}
        assetId={asset.id}
        actionLabel="Analyze Asset Posture"
        deterministicSummary={
          asset.aggregationRationale ||
          `${asset.hostname} (${asset.primaryIp}) has ${vulnerabilities.length} potential vulnerability matches and ${asset.configFailureCount} failed baseline checks.`
        }
      />
    </div>
  );
}
