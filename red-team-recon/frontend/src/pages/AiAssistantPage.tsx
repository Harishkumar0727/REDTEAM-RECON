import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { SlidersHorizontal } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { AiAssistPanel } from '@/components/security/AiAssistPanel';
import { DataSourceIndicator } from '@/components/security/SecurityIndicators';
import {
  AwaitingIngestionPanel,
  CollapsibleSection,
  ErrorState,
  LoadingSkeleton,
  PageHeader,
} from '@/components/security/SharedPrimitives';
import { useWorkspace } from '@/app/useWorkspace';
import { useAiStatusQuery, useOverviewQuery } from '@/hooks/useReconQueries';
import { apiClient } from '@/services/api/client';
import type { ApiResponse } from '@/types/domain';

export function AiAssistantPage() {
  const navigate = useNavigate();
  const { assessmentId, snapshotId, currentAssessment, currentSnapshot } = useWorkspace();
  const overviewQuery = useOverviewQuery(assessmentId, snapshotId);
  const aiStatusQuery = useAiStatusQuery();
  const [evalMetrics, setEvalMetrics] = useState<Record<string, unknown> | null>(null);
  const [evalRunning, setEvalRunning] = useState(false);

  const handleRunEval = async () => {
    setEvalRunning(true);
    try {
      const res = await apiClient.request<ApiResponse<{ metrics: Record<string, unknown> }>>(
        '/ai/eval',
        { params: { assessmentId } },
      );
      setEvalMetrics(res.data.metrics);
    } finally {
      setEvalRunning(false);
    }
  };

  if (overviewQuery.isLoading) return <LoadingSkeleton rows={6} />;
  if (overviewQuery.isError || !overviewQuery.data) {
    return (
      <ErrorState
        description="Unable to load assessment context for AI analysis."
        onRetry={() => void overviewQuery.refetch()}
      />
    );
  }

  const data = overviewQuery.data.data;
  const revision = overviewQuery.data.meta.revision;
  const aiStatus = aiStatusQuery.data?.data;

  const deterministicSummary = `${data.metrics.totalAssets} assets, ${data.metrics.potentialVulnerabilityMatches} potential CVE matches, ${data.metrics.failedConfigurationChecks} failed config checks, and ${data.metrics.highPriorityFindings} high-priority findings in ${currentAssessment?.name ?? assessmentId}.`;

  return (
    <div className="space-y-5">
      <PageHeader
        title="AI Assistant"
        subtitle="Query observed inventory, configuration posture, vulnerabilities, and prioritized risks."
        meta={
          <div className="flex flex-wrap items-center gap-2">
            <DataSourceIndicator
              compact
              label={currentAssessment?.name ?? assessmentId}
              variant="info"
            />
            <DataSourceIndicator
              compact
              label={snapshotId === 'current' ? 'Live State' : currentSnapshot?.label ?? snapshotId}
              variant={snapshotId === 'current' ? 'success' : 'warning'}
            />
          </div>
        }
        actions={
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void handleRunEval()}
              disabled={evalRunning}
            >
              {evalRunning ? 'Evaluating...' : 'Run Grounding Eval'}
            </Button>
            <Button variant="secondary" size="sm" onClick={() => navigate('/settings')}>
              <SlidersHorizontal className="h-4 w-4" />
              AI Settings
            </Button>
          </div>
        }
      />
      {evalMetrics && (
        <div className="grid grid-cols-2 gap-3 rounded-[10px] border border-[#303030] bg-[#151515] p-4 text-[13px] sm:grid-cols-4">
          <div>
            <span className="text-[#858585]">Grounded Answer Rate</span>
            <div className="font-mono-tech text-[#22C55E]">
              {String(Number(evalMetrics.groundedAnswerRate ?? 0) * 100)}%
            </div>
          </div>
          <div>
            <span className="text-[#858585]">Citation Precision</span>
            <div className="font-mono-tech text-[#F5F5F5]">
              {String(Number(evalMetrics.citationPrecision ?? 0) * 100)}%
            </div>
          </div>
          <div>
            <span className="text-[#858585]">Unsupported Claims</span>
            <div className="font-mono-tech text-[#22C55E]">
              {String(Number(evalMetrics.unsupportedClaimRate ?? 0) * 100)}%
            </div>
          </div>
          <div>
            <span className="text-[#858585]">Injection Blocked</span>
            <div className="font-mono-tech text-[#22C55E]">
              {String(Number(evalMetrics.injectionBlockedRate ?? 0) * 100)}%
            </div>
          </div>
        </div>
      )}

      {data.metrics.totalAssets === 0 ? (
        <AwaitingIngestionPanel
          contextLabel={currentAssessment?.name ?? assessmentId}
          onNavigateDataSources={() => navigate('/data-sources')}
        />
      ) : (
        <AiAssistPanel
          contextTitle="Assessment Investigation"
          actionLabel="Summarize Assessment"
          assessmentId={assessmentId}
          snapshotId={snapshotId}
          revisionKey={revision}
          deterministicSummary={deterministicSummary}
        />
      )}

      <CollapsibleSection
        title="Evidence Scope & Grounding Policy"
        summary={
          aiStatus?.providerConfigured
            ? `${aiStatus.provider} (${aiStatus.model})`
            : 'Offline Deterministic Mode'
        }
      >
        <div className="grid grid-cols-1 gap-4 text-[13px] text-[#A3A3A3] md:grid-cols-3">
          <div>
            <div className="font-semibold text-[#F5F5F5]">Strict Assessment Scope</div>
            <p className="mt-1">
              Queries are bound to the active assessment and snapshot, referencing persisted asset,
              service, software, CVE match, and configuration records.
            </p>
          </div>
          <div>
            <div className="font-semibold text-[#F5F5F5]">Deterministic Fallback</div>
            <p className="mt-1">
              When external LLM credentials are unset or offline, responses synthesize directly from
              backend intelligence without synthetic hallucination.
            </p>
          </div>
          <div>
            <div className="font-semibold text-[#F5F5F5]">Verification Required</div>
            <p className="mt-1">
              Every asset pill and evidence reference opens the underlying record for manual
              analyst validation.
            </p>
          </div>
        </div>
      </CollapsibleSection>
    </div>
  );
}
