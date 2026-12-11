import React, { useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import { Download, FilePlus2, Printer } from 'lucide-react';
import { useWorkspace } from '@/app/useWorkspace';
import { DataTable } from '@/components/tables/DataTable';
import { DataSourceIndicator } from '@/components/security/SecurityIndicators';
import {
  ErrorState,
  ExportMenu,
  LoadingSkeleton,
  PageHeader,
} from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input, NativeSelect } from '@/components/ui/input';
import {
  useAssetsQuery,
  useGenerateReportMutation,
  useOverviewQuery,
  useReportDetailQuery,
  useReportsQuery,
  useRisksQuery,
  useVulnerabilitiesQuery,
} from '@/hooks/useReconQueries';
import { reconService } from '@/services/reconService';
import type { Report } from '@/types/domain';
import { downloadCsv, downloadJson } from '@/utils/export';
import { formatUtcTimestamp } from '@/utils/formatters';

const REPORT_TYPE_OPTIONS: Array<Report['reportType']> = [
  'Comprehensive Internal Attack Surface Assessment',
  'Executive Security Summary',
  'Asset-Specific Assessment',
  'Vulnerability and Configuration Findings Report',
  'Historical Change Assessment',
];

export function ReportsPage() {
  const { assessmentId, snapshotId, assessments, snapshots } = useWorkspace();
  const reportsQuery = useReportsQuery(assessmentId);
  const overviewQuery = useOverviewQuery(assessmentId, snapshotId);
  const assetsQuery = useAssetsQuery(assessmentId, snapshotId);
  const vulnQuery = useVulnerabilitiesQuery(assessmentId, snapshotId);
  const riskQuery = useRisksQuery(assessmentId, snapshotId);
  const generateMut = useGenerateReportMutation();

  const [configOpen, setConfigOpen] = useState(false);
  const [reportTitle, setReportTitle] = useState('RED TEAM RECON Comprehensive Assessment Report');
  const [reportType, setReportType] = useState<Report['reportType']>(
    'Comprehensive Internal Attack Surface Assessment',
  );
  const [selectedAssessment, setSelectedAssessment] = useState(assessmentId);
  const [selectedSnapshot, setSelectedSnapshot] = useState(snapshotId);
  const [selectedAssetId, setSelectedAssetId] = useState<string>('');
  const [includeAiNarrative, setIncludeAiNarrative] = useState(false);
  const [genError, setGenError] = useState<string | null>(null);
  const [activePreviewReportId, setActivePreviewReportId] = useState<string | undefined>(undefined);

  const overview = overviewQuery.data?.data;
  const assetsList = assetsQuery.data?.data ?? [];
  const vulns = vulnQuery.data?.data ?? [];
  const risks = riskQuery.data?.data ?? [];
  const reports = reportsQuery.data?.data ?? [];
  const effectiveReportId = activePreviewReportId ?? reports[0]?.id;
  const detailQuery = useReportDetailQuery(effectiveReportId, assessmentId);
  const frozenReport = detailQuery.data?.data;
  const sr = (frozenReport?.structuredReport ?? {}) as Record<string, unknown>;

  const previewMeta = (sr.metadata as Record<string, unknown> | undefined) ?? undefined;
  const previewAsm = (sr.assessment as Record<string, unknown> | undefined) ?? undefined;
  const previewMetrics =
    frozenReport?.summaryMetrics ??
    (overview
      ? {
          assets: overview.metrics.totalAssets,
          vulnerabilities: overview.metrics.potentialVulnerabilityMatches,
          configFailures: overview.metrics.failedConfigurationChecks,
          criticalPriority: risks.filter((r) => r.priorityBand === 'Critical').length,
          correlations: 0,
        }
      : { assets: 0, vulnerabilities: 0, configFailures: 0, criticalPriority: 0, correlations: 0 });

  const previewAssets = (sr.assets as Array<Record<string, unknown>> | undefined) ?? [];
  const previewVulns = (sr.vulnerabilities as Array<Record<string, unknown>> | undefined) ?? vulns;
  const previewCfgs = (sr.configurations as Array<Record<string, unknown>> | undefined) ?? [];
  const previewCorrs = (sr.correlations as Array<Record<string, unknown>> | undefined) ?? [];
  const previewCoverage = (sr.coverage as Record<string, number | null> | undefined) ?? undefined;
  const previewRemediation =
    ((sr.remediation as Record<string, unknown> | undefined)?.groupedActions as
      | Array<Record<string, unknown>>
      | undefined) ?? [];
  const previewLimitations = (sr.limitations as string[] | undefined) ?? [];
  const previewAi = frozenReport?.aiNarrative;

  const openConfigureDialog = () => {
    setSelectedAssessment(assessmentId);
    setSelectedSnapshot(snapshotId);
    setGenError(null);
    setConfigOpen(true);
  };

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenError(null);
    try {
      const res = await generateMut.mutateAsync({
        title: reportTitle,
        reportType,
        assessmentId: selectedAssessment,
        snapshotId: selectedSnapshot,
        assetIds: selectedAssetId ? [selectedAssetId] : [],
        includeAiNarrative,
      });
      setActivePreviewReportId(res.data.id);
      setConfigOpen(false);
    } catch (err) {
      setGenError(err instanceof Error ? err.message : 'Report generation failed.');
    }
  };

  const handleExportCsv = () => {
    if (effectiveReportId) {
      window.open(
        reconService.getReportExportUrl(effectiveReportId, 'risks', 'csv', assessmentId),
        '_blank',
        'noopener',
      );
      return;
    }
    downloadCsv(
      `red_team_recon_report_${snapshotId}.csv`,
      ['Type', 'Finding ID', 'Asset', 'Severity', 'Priority', 'Provenance'],
      risks.map((r) => [
        r.findingType,
        r.findingId,
        r.assetHostname,
        r.severity,
        `${r.priorityBand} (${r.compositeScore ?? 'N/A'})`,
        'SYNTHETIC DEMO DATA',
      ]),
    );
  };

  const handleExportJson = () => {
    if (effectiveReportId) {
      window.open(
        reconService.getReportDownloadUrl(effectiveReportId, 'json', assessmentId),
        '_blank',
        'noopener',
      );
      return;
    }
    downloadJson(`red_team_recon_report_${snapshotId}.json`, {
      assessment: overview?.assessment,
      snapshot: overview?.snapshot,
      metrics: overview?.metrics,
      topRisks: risks.slice(0, 20),
    });
  };

  const handleDownloadSignedManifest = async () => {
    if (!effectiveReportId) return;
    const res = await reconService.getReportManifest(effectiveReportId);
    downloadJson(`manifest_${effectiveReportId}.json`, res.data);
  };

  const handleDownloadPdf = () => {
    if (!effectiveReportId) return;
    window.open(
      reconService.getReportDownloadUrl(effectiveReportId, 'pdf', assessmentId),
      '_blank',
      'noopener',
    );
  };

  const columns: ColumnDef<Report, unknown>[] = [
    {
      accessorKey: 'id',
      header: 'Report ID',
      cell: ({ row }) => (
        <span className="whitespace-nowrap font-mono-tech text-[13px] text-[#FF6666]">
          {row.original.id}
        </span>
      ),
    },
    {
      accessorKey: 'title',
      header: 'Report Title',
      cell: ({ row }) => (
        <span className="font-medium text-[#F5F5F5]">{row.original.title}</span>
      ),
    },
    {
      accessorKey: 'reportType',
      header: 'Type',
      cell: ({ row }) => <span className="text-[14px] text-[#A3A3A3]">{row.original.reportType}</span>,
    },
    {
      accessorKey: 'snapshotId',
      header: 'Snapshot',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#F5F5F5]">{row.original.snapshotId}</span>
      ),
    },
    {
      accessorKey: 'generatedAt',
      header: 'Generated At',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#858585]">
          {formatUtcTimestamp(row.original.generatedAt)}
        </span>
      ),
    },
  ];

  if (reportsQuery.isLoading || overviewQuery.isLoading) return <LoadingSkeleton rows={8} />;

  if (reportsQuery.isError || overviewQuery.isError) {
    return (
      <ErrorState
        title="Backend Unavailable"
        description={
          ((reportsQuery.error ?? overviewQuery.error) as Error | undefined)?.message ??
          'Failed to load reports from backend API.'
        }
        onRetry={() => {
          void reportsQuery.refetch();
          void overviewQuery.refetch();
        }}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="no-print space-y-6">
        <PageHeader
          title="Reports"
          meta={<DataSourceIndicator compact label="Report Engine" />}
          actions={
            <>
              {effectiveReportId && (
                <>
                  <Button variant="secondary" size="sm" onClick={handleDownloadPdf}>
                    <Download className="h-4 w-4 text-[#EF4444]" />
                    Download PDF
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void handleDownloadSignedManifest()}
                  >
                    Signed Manifest
                  </Button>
                </>
              )}
              <ExportMenu
                label="Export"
                onExportCsv={handleExportCsv}
                onExportJson={handleExportJson}
              />
              <Button variant="secondary" size="sm" onClick={() => window.print()}>
                <Printer className="h-4 w-4" />
                Print
              </Button>
              <Button variant="default" size="sm" onClick={openConfigureDialog}>
                <FilePlus2 className="h-4 w-4" />
                Generate Report
              </Button>
            </>
          }
        />

        <DataTable
          data={reports}
          columns={columns}
          pageSize={6}
          onRowClick={(r) => setActivePreviewReportId(r.id)}
          emptyMessage="No reports generated yet."
        />
      </div>

      {/* Immutable Report Preview */}
      {(frozenReport || overview) && (
        <article className="mx-auto max-w-5xl space-y-6 rounded-[10px] border border-[#303030] bg-[#151515] p-8">
          <header className="border-b border-[#303030] pb-5">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <div className="text-[12px] font-semibold tracking-wider text-[#EF4444]">
                  RED TEAM RECON · {frozenReport ? `IMMUTABLE REPORT (${frozenReport.id})` : 'LIVE SNAPSHOT PREVIEW'}
                </div>
                <h2 className="mt-1.5 text-[24px] font-semibold text-[#F5F5F5]">
                  {frozenReport?.title ?? overview?.assessment.name}
                </h2>
                <div className="mt-1 text-[13px] text-[#858585]">
                  {frozenReport?.reportType ?? 'Current Inventory Brief'}
                  {frozenReport?.dataRevision ? ` · DB Revision #${frozenReport.dataRevision}` : ''}
                </div>
              </div>
              <div className="text-right font-mono-tech text-[13px] text-[#A3A3A3]">
                <div>Snapshot: {String(previewMeta?.snapshotId ?? overview?.snapshot.id ?? 'current')}</div>
                <div className="mt-1">
                  Generated:{' '}
                  {formatUtcTimestamp(
                    String(previewMeta?.generatedAt ?? frozenReport?.generatedAt ?? new Date().toISOString()),
                  )}
                </div>
              </div>
            </div>
            <div className="mt-4 rounded-[8px] border border-[#DC2626]/40 bg-[#361010]/70 px-4 py-3 text-[13px] text-[#FCA5A5]">
              Disclosure: Metrics, inventories, findings, and risk scores in this report originate from
              authorized synthetic simulator observations over RFC 5737 test IP spaces.
              {frozenReport
                ? ' Frozen structured report remains unchanged across subsequent ingestions.'
                : ''}
            </div>
          </header>

          <section className="space-y-2">
            <h3 className="text-[17px] font-semibold text-[#F5F5F5]">1. Executive Summary</h3>
            <p className="text-[15px] leading-relaxed text-[#A3A3A3]">
              Covers {previewMetrics.assets} endpoint(s) in snapshot{' '}
              <span className="font-mono-tech text-[#F5F5F5]">
                {String(previewMeta?.snapshotId ?? overview?.snapshot.id ?? 'current')}
              </span>
              , surfacing {previewMetrics.vulnerabilities} potential CVE reference match(es),{' '}
              {previewMetrics.configFailures} baseline failure(s), and{' '}
              {previewMetrics.correlations ?? 0} cross-engine correlation indicator(s).
            </p>
            {previewAi?.answer && (
              <div className="mt-3 rounded-[8px] border border-[#303030] bg-[#111111] p-4 text-[14px]">
                <div className="mb-1 text-[12px] font-semibold text-[#FF6666]">
                  Optional Narrative ({previewAi.response_source})
                </div>
                <p className="leading-relaxed text-[#D4D4D4]">{previewAi.answer}</p>
              </div>
            )}
          </section>

          <section className="space-y-2">
            <h3 className="text-[17px] font-semibold text-[#F5F5F5]">2. Assessment Scope</h3>
            <p className="text-[15px] leading-relaxed text-[#A3A3A3]">
              Assessment{' '}
              <span className="font-mono-tech text-[14px] text-[#F5F5F5]">
                {String(previewAsm?.id ?? overview?.assessment.id ?? assessmentId)}
              </span>{' '}
              — Boundary:{' '}
              <span className="font-mono-tech text-[14px] text-[#F5F5F5]">
                {String(
                  (previewAsm?.scope as Record<string, unknown> | undefined)?.authorizedBoundary ??
                    overview?.assessment.scope.authorizedBoundary ??
                    '',
                )}
              </span>
              .
            </p>
          </section>

          <section className="space-y-3">
            <h3 className="text-[17px] font-semibold text-[#F5F5F5]">3. Frozen Report Metrics</h3>
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
              <div className="rounded-[8px] border border-[#303030] bg-[#111111] p-4">
                <div className="text-[13px] text-[#858585]">Scoped Assets</div>
                <div className="mt-1 font-mono-tech text-[24px] font-semibold text-[#F5F5F5]">
                  {previewMetrics.assets}
                </div>
              </div>
              <div className="rounded-[8px] border border-[#303030] bg-[#111111] p-4">
                <div className="text-[13px] text-[#858585]">CVE Matches</div>
                <div className="mt-1 font-mono-tech text-[24px] font-semibold text-[#F5F5F5]">
                  {previewMetrics.vulnerabilities}
                </div>
              </div>
              <div className="rounded-[8px] border border-[#303030] bg-[#111111] p-4">
                <div className="text-[13px] text-[#858585]">Config Failures</div>
                <div className="mt-1 font-mono-tech text-[24px] font-semibold text-[#F59E0B]">
                  {previewMetrics.configFailures}
                </div>
              </div>
              <div className="rounded-[8px] border border-[#303030] bg-[#111111] p-4">
                <div className="text-[13px] text-[#858585]">Critical Priority</div>
                <div className="mt-1 font-mono-tech text-[24px] font-semibold text-[#EF4444]">
                  {previewMetrics.criticalPriority}
                </div>
              </div>
            </div>
          </section>

          <section className="space-y-2">
            <h3 className="text-[17px] font-semibold text-[#F5F5F5]">
              4. Vulnerability Findings ({previewVulns.length})
            </h3>
            {previewVulns.length === 0 ? (
              <p className="text-[15px] text-[#A3A3A3]">
                No vulnerability reference matches recorded inside this report scope.
              </p>
            ) : (
              <p className="text-[15px] leading-relaxed text-[#A3A3A3]">
                Observed package matches:{' '}
                {Array.from(
                  new Set(
                    previewVulns
                      .slice(0, 8)
                      .map(
                        (v) =>
                          `${String(v.referenceId)} (${String(v.affectedProduct)} ${String(v.installedVersion)})`,
                      ),
                  ),
                ).join(', ')}
                . Passive version correlation indicates potential exposure pending OS backport checks.
              </p>
            )}
          </section>

          {previewCfgs.length > 0 && (
            <section className="space-y-2">
              <h3 className="text-[17px] font-semibold text-[#F5F5F5]">
                5. Configuration Baseline Summary ({previewCfgs.length} Checks)
              </h3>
              <p className="text-[15px] text-[#A3A3A3]">
                Passed: {previewCfgs.filter((c) => c.result === 'PASS').length} · Failed:{' '}
                {previewCfgs.filter((c) => c.result === 'FAIL').length} · Unknown:{' '}
                {previewCfgs.filter((c) => c.result === 'UNKNOWN').length} · Not Applicable:{' '}
                {previewCfgs.filter((c) => c.result === 'NOT_APPLICABLE').length}.
              </p>
            </section>
          )}

          {previewCoverage && (
            <section className="space-y-2">
              <h3 className="text-[17px] font-semibold text-[#F5F5F5]">6. Coverage &amp; Correlations</h3>
              <p className="text-[15px] text-[#A3A3A3]">
                Coverage — Collection: {previewCoverage.collectionCoveragePercent ?? 0}% · Config:{' '}
                {previewCoverage.configurationCoveragePercent ?? 0}% · Version Parseability:{' '}
                {previewCoverage.vulnerabilityVersionCoveragePercent ?? 0}% · Catalog Coverage:{' '}
                {previewCoverage.catalogProductCoveragePercent ?? 0}% · Risk Factors:{' '}
                {previewCoverage.riskFactorCoveragePercent !== null &&
                previewCoverage.riskFactorCoveragePercent !== undefined
                  ? `${previewCoverage.riskFactorCoveragePercent}%`
                  : 'N/A (0 risks)'}
                . Cross-engine correlations: {previewCorrs.length}.
              </p>
            </section>
          )}

          {previewAssets.length > 0 && (
            <section className="space-y-2">
              <h3 className="text-[17px] font-semibold text-[#F5F5F5]">
                7. Scoped Endpoint Inventory ({previewAssets.length})
              </h3>
              <p className="text-[14px] text-[#A3A3A3]">
                {previewAssets
                  .slice(0, 8)
                  .map(
                    (a) =>
                      `${String(a.hostname)} (${String(a.primaryIp)}, ${String(a.investigationPriority)})`,
                  )
                  .join(' · ')}
              </p>
            </section>
          )}

          <section className="space-y-2">
            <h3 className="text-[17px] font-semibold text-[#F5F5F5]">8. Prioritized Remediation</h3>
            {previewRemediation.length > 0 ? (
              <ul className="list-disc space-y-1.5 pl-6 text-[14px] text-[#A3A3A3]">
                {previewRemediation.slice(0, 6).map((rem, idx) => (
                  <li key={idx}>
                    <span className="font-semibold text-[#F5F5F5]">{String(rem.title)}:</span>{' '}
                    {String(rem.recommendedAction)}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-[14px] text-[#A3A3A3]">No remediation actions flagged in report scope.</p>
            )}
          </section>

          <section className="space-y-2">
            <h3 className="text-[17px] font-semibold text-[#F5F5F5]">9. Limitations</h3>
            <ul className="list-disc space-y-1 pl-6 text-[14px] text-[#A3A3A3]">
              {(previewLimitations.length > 0
                ? previewLimitations
                : [
                    'Synthetic simulator telemetry over RFC 5737 documentation IP space; no real endpoint agents or active scanning.',
                  ]
              ).map((lim, i) => (
                <li key={i}>{lim}</li>
              ))}
            </ul>
          </section>
        </article>
      )}

      <Dialog open={configOpen} onOpenChange={setConfigOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Configure Immutable Report</DialogTitle>
            <DialogDescription>
              Generates and persists a frozen structured assessment report (supporting downloadable
              ReportLab A4 PDF, JSON, and CSV exports).
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleGenerate} className="space-y-4 text-[14px]">
            <div>
              <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                Report Title
              </label>
              <Input
                value={reportTitle}
                onChange={(e) => setReportTitle(e.target.value)}
                required
              />
            </div>
            <div>
              <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                Report Type
              </label>
              <NativeSelect
                value={reportType}
                onChange={(e) => setReportType(e.target.value as Report['reportType'])}
                className="w-full"
              >
                {REPORT_TYPE_OPTIONS.map((rt) => (
                  <option key={rt} value={rt}>
                    {rt}
                  </option>
                ))}
              </NativeSelect>
            </div>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                  Assessment
                </label>
                <NativeSelect
                  value={selectedAssessment}
                  onChange={(e) => setSelectedAssessment(e.target.value)}
                  className="w-full"
                >
                  {assessments.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.id}
                    </option>
                  ))}
                </NativeSelect>
              </div>
              <div>
                <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                  Snapshot
                </label>
                <NativeSelect
                  value={selectedSnapshot}
                  onChange={(e) => setSelectedSnapshot(e.target.value)}
                  className="w-full"
                >
                  {snapshots.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.label}
                    </option>
                  ))}
                </NativeSelect>
              </div>
            </div>
            <div>
              <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                Asset Filter (Optional)
              </label>
              <NativeSelect
                value={selectedAssetId}
                onChange={(e) => setSelectedAssetId(e.target.value)}
                className="w-full"
              >
                <option value="">All Assets in Selected Snapshot</option>
                {assetsList.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.hostname} ({a.primaryIp})
                  </option>
                ))}
              </NativeSelect>
            </div>
            <label className="flex items-center gap-2 text-[13px] text-[#A3A3A3]">
              <input
                type="checkbox"
                checked={includeAiNarrative}
                onChange={(e) => setIncludeAiNarrative(e.target.checked)}
              />
              Include optional AI / rule-based executive narrative provenance
            </label>
            {genError && (
              <div className="rounded-[6px] border border-[#EF4444]/40 bg-[#361010] px-3 py-2 text-[12px] text-[#FCA5A5]">
                {genError}
              </div>
            )}
            <div className="flex justify-end gap-3 pt-2">
              <Button type="button" variant="secondary" onClick={() => setConfigOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="default" disabled={generateMut.isPending}>
                {generateMut.isPending ? 'Generating...' : 'Generate Report'}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
