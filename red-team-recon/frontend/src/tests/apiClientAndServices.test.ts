import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiClientError, apiClient } from '@/services/api/client';
import { reconService } from '@/services/reconService';

describe('ApiClient error handling & network resilience', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('throws NETWORK_UNAVAILABLE when fetch fails due to offline backend', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new TypeError('Failed to fetch')),
    );

    await expect(apiClient.request('/health')).rejects.toSatisfy((err: unknown) => {
      return err instanceof ApiClientError && err.code === 'NETWORK_UNAVAILABLE';
    });
  });

  it('throws TIMEOUT when request exceeds timeout signal', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation(
        (_url: string, init?: RequestInit) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              const err = new Error('Timeout');
              err.name = 'AbortError';
              reject(err);
            });
          }),
      ),
    );

    await expect(apiClient.request('/health', { timeoutMs: 15 })).rejects.toSatisfy(
      (err: unknown) => {
        return err instanceof ApiClientError && err.code === 'TIMEOUT';
      },
    );
  });

  it('throws HTTP_ERROR with FastAPI detail message on 4xx/5xx responses', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: 'Asset missing from snapshot' }), {
          status: 404,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    );

    await expect(apiClient.request('/assets/AST-999')).rejects.toSatisfy((err: unknown) => {
      return (
        err instanceof ApiClientError &&
        err.code === 'HTTP_ERROR' &&
        err.status === 404 &&
        err.message.includes('Asset missing from snapshot')
      );
    });
  });

  it('constructs live API routes with query parameters for all Phase 2 endpoints', async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ data: {}, meta: { mode: 'api', isSynthetic: true } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      ),
    );
    vi.stubGlobal('fetch', fetchMock);

    await reconService.getHealth();
    await reconService.getIngestionStatus('ASM-INTERNAL-BASELINE');
    await reconService.getOverview('ASM-INTERNAL-BASELINE', 'current');
    await reconService.getAssets('ASM-INTERNAL-BASELINE', 'current');
    await reconService.getAssetById('ASM-INTERNAL-BASELINE', 'current', 'AST-001');
    await reconService.getSimulatedAgents('ASM-INTERNAL-BASELINE');
    await reconService.getIngestionSubmissions('ASM-INTERNAL-BASELINE');
    await reconService.getSnapshotComparison('ASM-INTERNAL-BASELINE', 'baseline', 'current');
    await reconService.getSimulatorConfig();
    await reconService.createSnapshot({ assessmentId: 'ASM-INTERNAL-BASELINE', label: 'Snap A' });
    await reconService.getExposures('ASM-INTERNAL-BASELINE', 'current', 'AST-001');
    await reconService.getEvidence('ASM-INTERNAL-BASELINE', 'current', 'AST-001');
    await reconService.reprocessSubmission('SUB-123');
    await reconService.generateReport({
      title: 'Brief',
      reportType: 'Comprehensive Internal Attack Surface Assessment',
      assessmentId: 'ASM-INTERNAL-BASELINE',
      snapshotId: 'current',
    });
    await reconService.getCorrelations('ASM-INTERNAL-BASELINE', 'current', 'AST-001');
    await reconService.getCoverage('ASM-INTERNAL-BASELINE', 'current');
    await reconService.getFindingLifecycles('ASM-INTERNAL-BASELINE', 'AST-001');
    await reconService.updateFindingLifecycle('LF-1', {
      analystStatus: 'Under review',
      analystNotes: 'Checking patch',
    });
    await reconService.getAiStatus();
    await reconService.askAi({
      assessmentId: 'ASM-INTERNAL-BASELINE',
      snapshotId: 'current',
      question: 'Which assets have disabled firewalls?',
    });
    const pdfUrl = reconService.getReportDownloadUrl('RPT-1', 'pdf', 'ASM-INTERNAL-BASELINE');
    const csvUrl = reconService.getReportExportUrl('RPT-1', 'assets', 'csv', 'ASM-INTERNAL-BASELINE');

    const calledUrls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(calledUrls.some((u) => u.endsWith('/health'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/simulator/config'))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith('/snapshots'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/ingestion/status?assessmentId=ASM-INTERNAL-BASELINE'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/overview?assessmentId=ASM-INTERNAL-BASELINE&snapshotId=current'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/assets/AST-001?assessmentId=ASM-INTERNAL-BASELINE&snapshotId=current'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/agents?assessmentId=ASM-INTERNAL-BASELINE'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/ingestion/submissions?assessmentId=ASM-INTERNAL-BASELINE'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/exposures?assessmentId=ASM-INTERNAL-BASELINE&snapshotId=current&assetId=AST-001'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/evidence?assessmentId=ASM-INTERNAL-BASELINE&snapshotId=current&assetId=AST-001'))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith('/ingestion/submissions/SUB-123/reprocess'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('fromSnapshotId=baseline') && u.includes('toSnapshotId=current'))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith('/reports'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/correlations?assessmentId=ASM-INTERNAL-BASELINE'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/coverage?assessmentId=ASM-INTERNAL-BASELINE'))).toBe(true);
    expect(calledUrls.some((u) => u.includes('/finding-lifecycles?assessmentId=ASM-INTERNAL-BASELINE'))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith('/finding-lifecycles/LF-1'))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith('/ai/status'))).toBe(true);
    expect(calledUrls.some((u) => u.endsWith('/ai/ask'))).toBe(true);
    expect(pdfUrl).toContain('/reports/RPT-1/download?format=pdf');
    expect(csvUrl).toContain('/reports/RPT-1/export?dataset=assets&format=csv');
  });
});
