import { useEffect, useRef, useState } from 'react';
import { Cpu, Eraser, ExternalLink, RotateCw, Send, Sparkles } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { DetailDrawer, InfoHint } from '@/components/security/SharedPrimitives';
import { reconService } from '@/services/reconService';
import type { AiEvidenceItem, AiProviderStatus, AiStructuredResponse } from '@/types/domain';
import { formatUtcTimestamp } from '@/utils/formatters';

const SUGGESTED_QUESTIONS = [
  'Which endpoints have disabled firewalls?',
  'Which endpoints have enabled firewalls?',
  'Which assets require priority investigation?',
  'Which software products have potential vulnerability matches?',
  'Which assets have incomplete assessment coverage?',
];

export function AiAssistPanel({
  contextTitle,
  deterministicSummary,
  actionLabel = 'Analyze Assessment',
  assessmentId = 'ASM-INTERNAL-BASELINE',
  snapshotId = 'current',
  assetId,
  findingId,
  riskId,
  fromSnapshotId,
  toSnapshotId,
  revisionKey,
}: {
  contextTitle: string;
  deterministicSummary: string;
  actionLabel?: string;
  assessmentId?: string;
  snapshotId?: string;
  assetId?: string;
  findingId?: string;
  riskId?: string;
  fromSnapshotId?: string;
  toSnapshotId?: string;
  revisionKey?: string | number;
}) {
  const [statusInfo, setStatusInfo] = useState<AiProviderStatus | null>(null);
  const [question, setQuestion] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [aiResult, setAiResult] = useState<AiStructuredResponse | null>(null);
  const [showDeterministic, setShowDeterministic] = useState(false);
  const [selectedEvidence, setSelectedEvidence] = useState<AiEvidenceItem | null>(null);

  const requestSeqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const lastQueryRef = useRef<string | undefined>(undefined);

  useEffect(() => {
    const ctrl = new AbortController();
    void reconService
      .getAiStatus(ctrl.signal)
      .then((res) => setStatusInfo(res.data))
      .catch(() => {
        // Keep safe offline/SSR state
      });
    return () => ctrl.abort();
  }, []);

  // Context-aware reset & active request cancellation whenever scope changes
  useEffect(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    requestSeqRef.current += 1;
    setLoading(false);
    setAiResult(null);
    setErrorMsg(null);
    setShowDeterministic(false);
    setSelectedEvidence(null);
  }, [assessmentId, snapshotId, assetId, findingId, riskId, fromSnapshotId, toSnapshotId, contextTitle, revisionKey]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const badgeText = statusInfo?.providerConfigured
    ? `Configured: ${statusInfo.model} (Unverified)`
    : statusInfo?.aiState === 'AI_DISABLED'
      ? 'AI Disabled · Provider Not Configured'
      : 'Provider Not Configured';

  const runAction = async (customQuestion?: string) => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const seq = ++requestSeqRef.current;
    lastQueryRef.current = customQuestion;

    setLoading(true);
    setErrorMsg(null);
    setAiResult(null);
    setShowDeterministic(true);

    try {
      let res;
      if (customQuestion) {
        res = await reconService.askAi(
          { assessmentId, snapshotId, assetId, question: customQuestion },
          ctrl.signal,
        );
      } else if (findingId) {
        res = await reconService.explainFindingAi(
          { assessmentId, findingId, snapshotId },
          ctrl.signal,
        );
      } else if (riskId) {
        res = await reconService.explainRiskAi(
          { assessmentId, riskId, snapshotId },
          ctrl.signal,
        );
      } else if (fromSnapshotId && toSnapshotId) {
        res = await reconService.compareSnapshotsAi(
          { assessmentId, fromSnapshotId, toSnapshotId },
          ctrl.signal,
        );
      } else if (assetId) {
        res = await reconService.askAi(
          {
            assessmentId,
            snapshotId,
            assetId,
            question: `Analyze security posture and key findings for ${contextTitle}.`,
          },
          ctrl.signal,
        );
      } else {
        res = await reconService.summarizeAssessmentAi(
          { assessmentId, snapshotId },
          ctrl.signal,
        );
      }

      if (requestSeqRef.current !== seq) return;
      setAiResult(res.data);
    } catch (err) {
      if (requestSeqRef.current !== seq) return;
      if (err instanceof Error && err.name === 'AbortError') return;
      setErrorMsg(err instanceof Error ? err.message : 'Unable to reach AI intelligence service.');
    } finally {
      if (requestSeqRef.current === seq) {
        setLoading(false);
      }
    }
  };

  const evidenceLookup = new Map<string, AiEvidenceItem>();
  for (const item of aiResult?.evidence_items ?? []) {
    evidenceLookup.set(item.evidenceId, item);
    if (item.findingId) evidenceLookup.set(item.findingId, item);
    if (item.referenceOrRuleId) evidenceLookup.set(item.referenceOrRuleId, item);
  }

  const ctxMeta = aiResult?.context_metadata as
    | {
        totalMatchingRecords?: number;
        includedRecordCount?: number;
        omittedRecordCount?: number;
        contextTruncated?: boolean;
        coverageLimitation?: string;
      }
    | undefined;

  return (
    <section className="rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-[8px] border border-[#FF2E2E]/50 bg-[#240B0D]">
            <Cpu className="h-4 w-4 text-[#FF2E2E]" />
          </div>
          <h3 className="text-[16px] font-semibold text-[#FFFFFF]">
            AI Assistant — {contextTitle}
          </h3>
          <span
            className={
              statusInfo?.providerConfigured
                ? 'rounded-[6px] border border-[#FF2E2E]/50 bg-[#240B0D] px-2.5 py-0.5 text-[12px] font-medium text-[#FF2E2E]'
                : 'rounded-[6px] border border-[#2C2C30] bg-[#1C1C1C] px-2.5 py-0.5 text-[12px] font-medium text-[#A3A3A3]'
            }
          >
            {badgeText}
          </span>
          <InfoHint label="AI scope and grounding">
            {statusInfo?.providerConfigured
              ? `Grounded Q&A via ${statusInfo.model} constrained to ${assessmentId} (${snapshotId}) evidence.`
              : 'Deterministic offline analysis active. External LLM telemetry transmission is disabled; all responses cite verified assessment records.'}
          </InfoHint>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {(aiResult || showDeterministic || errorMsg) && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                abortRef.current?.abort();
                requestSeqRef.current += 1;
                setLoading(false);
                setAiResult(null);
                setErrorMsg(null);
                setShowDeterministic(false);
                setQuestion('');
                setSelectedEvidence(null);
              }}
            >
              <Eraser className="h-4 w-4" />
              Clear
            </Button>
          )}
          <Button
            size="sm"
            variant="outline"
            disabled={loading}
            onClick={() => void runAction()}
          >
            <Sparkles className="h-4 w-4 text-[#FF2E2E]" />
            {loading ? 'Analyzing...' : actionLabel}
          </Button>
        </div>
      </div>

      {/* Natural-Language Investigation Bar */}
      <form
        className="mt-4 flex flex-wrap gap-2.5"
        onSubmit={(e) => {
          e.preventDefault();
          if (question.trim().length >= 2) void runAction(question.trim());
        }}
      >
        <Input
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask an evidence-backed question about this assessment..."
          className="min-w-[240px] flex-1 text-[14px]"
        />
        <Button
          type="submit"
          size="md"
          variant="default"
          disabled={loading || question.trim().length < 2}
        >
          <Send className="h-4 w-4" />
          Ask
        </Button>
      </form>

      <div className="mt-3 flex flex-wrap gap-2">
        {SUGGESTED_QUESTIONS.map((sq) => (
          <button
            key={sq}
            type="button"
            disabled={loading}
            onClick={() => {
              setQuestion(sq);
              void runAction(sq);
            }}
            className="rounded-[6px] border border-[#2C2C30] bg-[#111111] px-3 py-1.5 text-[13px] text-[#A3A3A3] transition-colors hover:border-[#FF2E2E] hover:bg-[#240B0D]/70 hover:text-[#FFFFFF]"
          >
            {sq}
          </button>
        ))}
      </div>

      {errorMsg && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-[8px] border border-[#EF4444]/40 bg-[#7F1D1D]/40 px-4 py-3 text-[14px] text-[#FCA5A5]">
          <span>{errorMsg}</span>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void runAction(lastQueryRef.current)}
          >
            <RotateCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </div>
      )}

      {aiResult && (
        <div className="mt-5 space-y-4 rounded-[10px] border border-[#2C2C30] bg-[#090909] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#2C2C30] pb-3">
            <span className="inline-flex items-center gap-2 text-[14px] font-semibold text-[#FF2E2E]">
              <span className="h-2 w-2 rounded-full bg-[#FF2E2E]" />
              {aiResult.response_source}
            </span>
            <span className="font-mono-tech text-[12px] text-[#858585]">
              Scope: {aiResult.assessment_id} · Snapshot: {aiResult.snapshot_id ?? 'current'}
            </span>
          </div>

          <div>
            <h4 className="mb-1 text-[14px] font-semibold text-[#FFFFFF]">Summary</h4>
            <p className="text-[14px] leading-relaxed text-[#FFFFFF]">{aiResult.answer}</p>
          </div>

          {aiResult.key_findings.length > 0 && (
            <div className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-4">
              <h4 className="mb-1.5 text-[14px] font-semibold text-[#FFFFFF]">Findings</h4>
              <ul className="list-disc space-y-1.5 pl-5 text-[14px] leading-relaxed text-[#E5E7EB]">
                {aiResult.key_findings.map((kf, idx) => (
                  <li key={idx}>{kf}</li>
                ))}
              </ul>
            </div>
          )}

          {(aiResult.affected_asset_ids.length > 0 || aiResult.evidence_references.length > 0) && (
            <div className="space-y-2">
              <h4 className="text-[14px] font-semibold text-[#FFFFFF]">Citations</h4>
              <div className="flex flex-wrap gap-2">
                {aiResult.affected_asset_ids.map((aid) => (
                  <Link
                    key={aid}
                    to={`/assets/${aid}`}
                    className="inline-flex items-center gap-1.5 rounded-[6px] border border-[#FF2E2E]/50 bg-[#240B0D] px-2.5 py-1 font-mono-tech text-[13px] text-[#FF2E2E] hover:bg-[#FF2E2E] hover:text-[#090909]"
                  >
                    Asset: {aid.slice(0, 12)}...
                    <ExternalLink className="h-3 w-3" />
                  </Link>
                ))}
                {aiResult.evidence_references.map((ev) => {
                  const evDetail = evidenceLookup.get(ev);
                  return (
                    <button
                      key={ev}
                      type="button"
                      onClick={() =>
                        setSelectedEvidence(
                          evDetail ?? {
                            evidenceId: ev,
                            assetId: aiResult.affected_asset_ids[0] ?? '',
                            snapshotId: aiResult.snapshot_id ?? snapshotId,
                            observationCategory: 'Referenced Finding / Rule',
                            observedValue: `Referenced in ${aiResult.assessment_id} (${aiResult.snapshot_id ?? 'current'})`,
                            collectedAt: '',
                            dataSource: aiResult.response_source,
                            referenceOrRuleId: ev,
                            historicalContext: `Snapshot: ${aiResult.snapshot_id ?? snapshotId}`,
                          },
                        )
                      }
                      className="rounded-[6px] border border-[#2C2C30] bg-[#151515] px-2.5 py-1 font-mono-tech text-[13px] text-[#E5E7EB] transition-colors hover:border-[#FF2E2E] hover:bg-[#240B0D] hover:text-[#FFFFFF]"
                    >
                      {ev}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {aiResult.recommendations.length > 0 && (
            <div className="rounded-[8px] border border-[#FF2E2E]/35 bg-[#240B0D]/70 p-4">
              <h4 className="mb-2 text-[15px] font-semibold text-[#FF2E2E]">
                Defensive Recommendations
              </h4>
              <ul className="list-disc space-y-1.5 pl-5 text-[14px] leading-relaxed text-[#FFFFFF]">
                {aiResult.recommendations.map((rec, idx) => (
                  <li key={idx}>{rec}</li>
                ))}
              </ul>
            </div>
          )}

          {(aiResult.limitations.length > 0 || ctxMeta?.contextTruncated) && (
            <div className="space-y-1 border-t border-[#2C2C30] pt-3 text-[12px] leading-relaxed text-[#858585]">
              {ctxMeta && (
                <div>
                  Context Budget: {ctxMeta.includedRecordCount ?? 0} of{' '}
                  {ctxMeta.totalMatchingRecords ?? 0} matching records included
                  {ctxMeta.contextTruncated ? ' (Truncated — partial context disclosed)' : ''}.
                </div>
              )}
              {aiResult.limitations.length > 0 && (
                <div>Limitations: {aiResult.limitations.join(' ')}</div>
              )}
            </div>
          )}
        </div>
      )}

      {!aiResult && !errorMsg && showDeterministic && (
        <div className="mt-4 rounded-[8px] border border-[#2C2C30] bg-[#090909] p-4">
          <div className="mb-1.5 text-[13px] font-semibold tracking-wide text-[#A3A3A3]">
            Rule-Based Summary (Deterministic Backend Calculation)
          </div>
          <p className="text-[14px] leading-relaxed text-[#FFFFFF]">{deterministicSummary}</p>
        </div>
      )}

      <DetailDrawer
        open={selectedEvidence !== null}
        onClose={() => setSelectedEvidence(null)}
        title={selectedEvidence?.evidenceId ?? 'Evidence Details'}
        subtitle={selectedEvidence ? `${selectedEvidence.observationCategory} · Snapshot ${selectedEvidence.snapshotId ?? snapshotId}` : ''}
        widthClass="max-w-[540px]"
      >
        {selectedEvidence && (
          <div className="space-y-4 text-[14px]">
            <dl className="space-y-3 rounded-[10px] border border-[#2C2C30] bg-[#111111] p-4">
              <div className="flex justify-between gap-4">
                <dt className="text-[#858585]">Evidence ID</dt>
                <dd className="font-mono-tech text-[#FF2E2E]">{selectedEvidence.evidenceId}</dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-[#858585]">Asset</dt>
                <dd>
                  {selectedEvidence.assetId ? (
                    <Link
                      to={`/assets/${selectedEvidence.assetId}`}
                      onClick={() => setSelectedEvidence(null)}
                      className="font-mono-tech text-[#FF2E2E] hover:underline"
                    >
                      {selectedEvidence.assetHostname || selectedEvidence.assetId}
                    </Link>
                  ) : (
                    'Assessment-Wide'
                  )}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-[#858585]">Rule / Advisory</dt>
                <dd className="font-mono-tech text-[#FFFFFF]">{selectedEvidence.referenceOrRuleId}</dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-[#858585]">Data Source</dt>
                <dd className="text-[#E5E7EB]">{selectedEvidence.dataSource}</dd>
              </div>
              {selectedEvidence.collectedAt && (
                <div className="flex justify-between gap-4">
                  <dt className="text-[#858585]">Collected (UTC)</dt>
                  <dd className="font-mono-tech text-[#E5E7EB]">
                    {formatUtcTimestamp(selectedEvidence.collectedAt)}
                  </dd>
                </div>
              )}
              {selectedEvidence.historicalContext && (
                <div className="flex justify-between gap-4">
                  <dt className="text-[#858585]">Historical Context</dt>
                  <dd className="font-mono-tech text-[#A3A3A3]">{selectedEvidence.historicalContext}</dd>
                </div>
              )}
            </dl>
            <div className="rounded-[10px] border border-[#2C2C30] bg-[#090909] p-4">
              <div className="mb-1.5 text-[13px] font-semibold text-[#858585]">Observed Value</div>
              <div className="break-words font-mono-tech text-[13px] leading-relaxed text-[#FFFFFF]">
                {selectedEvidence.observedValue}
              </div>
            </div>
          </div>
        )}
      </DetailDrawer>
    </section>
  );
}
