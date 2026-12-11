import { useEffect, useRef } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ENV_CONFIG } from '@/config/constants';
import { reconService } from '@/services/reconService';
import type { Assessment, Report } from '@/types/domain';

export const reconKeys = {
  health: ['health'] as const,
  organization: ['organization'] as const,
  segments: ['segments'] as const,
  assessments: ['assessments'] as const,
  snapshots: (assessmentId?: string) => ['snapshots', assessmentId ?? 'all'] as const,
  overview: (assessmentId: string, snapshotId: string) =>
    ['overview', assessmentId, snapshotId] as const,
  assets: (assessmentId: string, snapshotId: string) =>
    ['assets', assessmentId, snapshotId] as const,
  assetDetail: (assessmentId: string, snapshotId: string, assetId: string) =>
    ['asset-detail', assessmentId, snapshotId, assetId] as const,
  attackSurface: (assessmentId: string, snapshotId: string) =>
    ['attack-surface', assessmentId, snapshotId] as const,
  vulnerabilities: (assessmentId: string, snapshotId: string) =>
    ['vulnerabilities', assessmentId, snapshotId] as const,
  configurations: (assessmentId: string, snapshotId: string) =>
    ['configurations', assessmentId, snapshotId] as const,
  risks: (assessmentId: string, snapshotId: string) =>
    ['risks', assessmentId, snapshotId] as const,
  exposures: (assessmentId: string, snapshotId: string, assetId?: string) =>
    ['exposures', assessmentId, snapshotId, assetId ?? 'all'] as const,
  evidence: (assessmentId: string, snapshotId: string, assetId?: string) =>
    ['evidence', assessmentId, snapshotId, assetId ?? 'all'] as const,
  comparison: (assessmentId: string, fromId: string, toId: string) =>
    ['comparison', assessmentId, fromId, toId] as const,
  submissions: (assessmentId?: string) => ['ingestion-submissions', assessmentId ?? 'all'] as const,
  ingestionStatus: (assessmentId?: string) => ['ingestion-status', assessmentId ?? 'all'] as const,
  simulatorConfig: ['simulator-config'] as const,
  agents: (assessmentId?: string) => ['agents', assessmentId ?? 'all'] as const,
  fleetAgents: (assessmentId?: string) => ['fleet-agents', assessmentId ?? 'all'] as const,
  agentDetail: (agentId: string) => ['agent-detail', agentId] as const,
  enrollmentTokens: (assessmentId?: string) => ['enrollment-tokens', assessmentId ?? 'all'] as const,
  threatFeeds: ['threat-feeds'] as const,
  advisories: (q = '', kevOnly = false) => ['advisories', q, kevOnly] as const,
  attackPaths: (assessmentId: string, includeInferred = true) =>
    ['attack-paths', assessmentId, includeInferred] as const,
  driftAlerts: (assessmentId: string) => ['drift-alerts', assessmentId] as const,
  driftPredictions: (assessmentId: string) => ['drift-predictions', assessmentId] as const,
  remediationTasks: (assessmentId: string) => ['remediation-tasks', assessmentId] as const,
  remediationSla: (assessmentId: string) => ['remediation-sla', assessmentId] as const,
  policies: ['policies'] as const,
  ruleExceptions: (assessmentId?: string) => ['rule-exceptions', assessmentId ?? 'all'] as const,
  reports: (assessmentId?: string) => ['reports', assessmentId ?? 'all'] as const,
  reportDetail: (reportId?: string) => ['report-detail', reportId ?? 'none'] as const,
  correlations: (assessmentId: string, snapshotId: string, assetId?: string) =>
    ['correlations', assessmentId, snapshotId, assetId ?? 'all'] as const,
  coverage: (assessmentId: string, snapshotId: string) =>
    ['coverage', assessmentId, snapshotId] as const,
  aiStatus: ['ai-status'] as const,
  auditLogs: (assessmentId?: string) => ['audit-logs', assessmentId ?? 'all'] as const,
  auditVerify: ['audit-verify'] as const,
};

export function useHealthQuery() {
  return useQuery({
    queryKey: reconKeys.health,
    queryFn: ({ signal }) => reconService.getHealth(signal),
    refetchInterval: ENV_CONFIG.pollingIntervalMs,
    retry: 0,
  });
}

export function useIngestionStatusPolling(assessmentId: string) {
  const qc = useQueryClient();
  const prevRevisionRef = useRef<number | null>(null);
  const prevSubmissionRef = useRef<number | null>(null);

  const query = useQuery({
    queryKey: reconKeys.ingestionStatus(assessmentId),
    queryFn: ({ signal }) => reconService.getIngestionStatus(assessmentId || undefined, signal),
    refetchInterval: ENV_CONFIG.pollingIntervalMs,
    retry: 0,
  });

  const statusData = query.data?.data;

  useEffect(() => {
    if (!statusData) return;
    const rev = statusData.revision;
    const subs = statusData.submissionCount;
    if (
      prevRevisionRef.current !== null &&
      (prevRevisionRef.current !== rev || prevSubmissionRef.current !== subs)
    ) {
      // Refresh ONLY current-inventory views & ingestion logs; immutable historical snapshots stay cached
      const currentSnapshotKeys = new Set([
        'overview',
        'assets',
        'asset-detail',
        'attack-surface',
        'vulnerabilities',
        'configurations',
        'risks',
        'exposures',
        'evidence',
        'correlations',
        'coverage',
      ]);
      void qc.invalidateQueries({
        predicate: (q) => {
          const root = String(q.queryKey[0] ?? '');
          if (currentSnapshotKeys.has(root)) {
            return q.queryKey[2] === 'current';
          }
          if (root === 'comparison') {
            return q.queryKey[3] === 'current';
          }
          return (
            root === 'ingestion-submissions' ||
            root === 'agents' ||
            root === 'audit-logs' ||
            root === 'snapshots'
          );
        },
      });
    }
    prevRevisionRef.current = rev;
    prevSubmissionRef.current = subs;
  }, [statusData, qc]);

  return query;
}

export function useOrganizationQuery() {
  return useQuery({
    queryKey: reconKeys.organization,
    queryFn: ({ signal }) => reconService.getOrganization(signal),
  });
}

export function useSegmentsQuery() {
  return useQuery({
    queryKey: reconKeys.segments,
    queryFn: ({ signal }) => reconService.getSegments(signal),
  });
}

export function useAssessmentsQuery() {
  return useQuery({
    queryKey: reconKeys.assessments,
    queryFn: ({ signal }) => reconService.getAssessments(signal),
  });
}

export function useSnapshotsQuery(assessmentId?: string) {
  return useQuery({
    queryKey: reconKeys.snapshots(assessmentId),
    queryFn: ({ signal }) => reconService.getSnapshots(assessmentId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useOverviewQuery(assessmentId: string, snapshotId = 'current') {
  return useQuery({
    queryKey: reconKeys.overview(assessmentId, snapshotId),
    queryFn: ({ signal }) => reconService.getOverview(assessmentId, snapshotId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useAssetsQuery(assessmentId: string, snapshotId = 'current') {
  return useQuery({
    queryKey: reconKeys.assets(assessmentId, snapshotId),
    queryFn: ({ signal }) => reconService.getAssets(assessmentId, snapshotId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useAssetDetailQuery(assessmentId: string, snapshotId: string, assetId: string) {
  return useQuery({
    queryKey: reconKeys.assetDetail(assessmentId, snapshotId, assetId),
    queryFn: ({ signal }) => reconService.getAssetById(assessmentId, snapshotId, assetId, signal),
    enabled: Boolean(assessmentId && assetId),
  });
}

export function useAttackSurfaceQuery(assessmentId: string, snapshotId = 'current') {
  return useQuery({
    queryKey: reconKeys.attackSurface(assessmentId, snapshotId),
    queryFn: ({ signal }) => reconService.getAttackSurfaceGraph(assessmentId, snapshotId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useVulnerabilitiesQuery(assessmentId: string, snapshotId = 'current') {
  return useQuery({
    queryKey: reconKeys.vulnerabilities(assessmentId, snapshotId),
    queryFn: ({ signal }) => reconService.getVulnerabilities(assessmentId, snapshotId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useConfigurationsQuery(assessmentId: string, snapshotId = 'current') {
  return useQuery({
    queryKey: reconKeys.configurations(assessmentId, snapshotId),
    queryFn: ({ signal }) => reconService.getConfigurations(assessmentId, snapshotId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useRisksQuery(assessmentId: string, snapshotId = 'current') {
  return useQuery({
    queryKey: reconKeys.risks(assessmentId, snapshotId),
    queryFn: ({ signal }) => reconService.getRiskAssessments(assessmentId, snapshotId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useSnapshotComparisonQuery(
  assessmentId: string,
  fromSnapshotId: string,
  toSnapshotId: string,
) {
  return useQuery({
    queryKey: reconKeys.comparison(assessmentId, fromSnapshotId, toSnapshotId),
    queryFn: ({ signal }) =>
      reconService.getSnapshotComparison(assessmentId, fromSnapshotId, toSnapshotId, signal),
    enabled: Boolean(assessmentId && fromSnapshotId && toSnapshotId),
  });
}

export function useIngestionSubmissionsQuery(assessmentId?: string) {
  return useQuery({
    queryKey: reconKeys.submissions(assessmentId),
    queryFn: ({ signal }) => reconService.getIngestionSubmissions(assessmentId, signal),
  });
}

export function useAgentsQuery(assessmentId?: string) {
  return useQuery({
    queryKey: reconKeys.agents(assessmentId),
    queryFn: ({ signal }) => reconService.getSimulatedAgents(assessmentId, signal),
  });
}

export function useReportsQuery(assessmentId?: string) {
  return useQuery({
    queryKey: reconKeys.reports(assessmentId),
    queryFn: ({ signal }) => reconService.getReports(assessmentId, signal),
  });
}

export function useAuditLogsQuery(assessmentId?: string) {
  return useQuery({
    queryKey: reconKeys.auditLogs(assessmentId),
    queryFn: ({ signal }) => reconService.getAuditEvents(assessmentId, signal),
  });
}

export function useSimulatorConfigQuery() {
  return useQuery({
    queryKey: reconKeys.simulatorConfig,
    queryFn: ({ signal }) => reconService.getSimulatorConfig(signal),
  });
}

export function useUpdateSimulatorConfigMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { targetAssessmentId: string; updatedBy?: string }) =>
      reconService.updateSimulatorConfig(input),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: reconKeys.simulatorConfig });
      void qc.invalidateQueries({ queryKey: reconKeys.health });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useCreateSnapshotMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: { assessmentId: string; label?: string }) =>
      reconService.createSnapshot(input),
    onSuccess: (_data, vars) => {
      void qc.invalidateQueries({ queryKey: reconKeys.snapshots(vars.assessmentId) });
      void qc.invalidateQueries({ queryKey: reconKeys.assessments });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useCreateAssessmentMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: Omit<Assessment, 'id' | 'organizationId' | 'snapshotIds' | 'isSynthetic'>) =>
      reconService.createAssessment(input),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: reconKeys.assessments });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useUpdateAssessmentMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      patch,
    }: {
      id: string;
      patch: Partial<Omit<Assessment, 'id' | 'organizationId' | 'isSynthetic'>>;
    }) => reconService.updateAssessment(id, patch),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: reconKeys.assessments });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useArchiveAssessmentMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => reconService.archiveAssessment(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: reconKeys.assessments });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useReportDetailQuery(reportId?: string, assessmentId?: string) {
  return useQuery({
    queryKey: reconKeys.reportDetail(reportId),
    queryFn: ({ signal }) => reconService.getReportById(reportId!, assessmentId, signal),
    enabled: Boolean(reportId),
  });
}

export function useAiStatusQuery() {
  return useQuery({
    queryKey: reconKeys.aiStatus,
    queryFn: ({ signal }) => reconService.getAiStatus(signal),
    retry: 0,
  });
}

export function useCorrelationsQuery(assessmentId: string, snapshotId = 'current', assetId?: string) {
  return useQuery({
    queryKey: reconKeys.correlations(assessmentId, snapshotId, assetId),
    queryFn: ({ signal }) => reconService.getCorrelations(assessmentId, snapshotId, assetId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useCoverageQuery(assessmentId: string, snapshotId = 'current') {
  return useQuery({
    queryKey: reconKeys.coverage(assessmentId, snapshotId),
    queryFn: ({ signal }) => reconService.getCoverage(assessmentId, snapshotId, undefined, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useUpdateLifecycleMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      lifecycleId,
      analystStatus,
      analystNotes,
    }: {
      lifecycleId: string;
      analystStatus: string;
      analystNotes?: string;
    }) => reconService.updateFindingLifecycle(lifecycleId, { analystStatus, analystNotes }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['asset-detail'] });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useGenerateReportMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      title: string;
      reportType: Report['reportType'];
      assessmentId: string;
      snapshotId: string;
      assetIds?: string[];
      findingCategories?: string[];
      priorityLevels?: string[];
      sections?: string[];
      includeAiNarrative?: boolean;
    }) => reconService.generateReport(input),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['reports'] });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useReprocessSubmissionMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (submissionId: string) => reconService.reprocessSubmission(submissionId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['ingestion-submissions'] });
      void qc.invalidateQueries({ queryKey: ['ingestion-status'] });
      void qc.invalidateQueries({ queryKey: ['overview'] });
      void qc.invalidateQueries({ queryKey: ['assets'] });
      void qc.invalidateQueries({ queryKey: ['asset-detail'] });
      void qc.invalidateQueries({ queryKey: ['attack-surface'] });
      void qc.invalidateQueries({ queryKey: ['vulnerabilities'] });
      void qc.invalidateQueries({ queryKey: ['configurations'] });
      void qc.invalidateQueries({ queryKey: ['risks'] });
      void qc.invalidateQueries({ queryKey: ['correlations'] });
      void qc.invalidateQueries({ queryKey: ['coverage'] });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useFleetAgentsQuery(assessmentId?: string) {
  return useQuery({
    queryKey: reconKeys.fleetAgents(assessmentId),
    queryFn: ({ signal }) => reconService.getFleetAgents(assessmentId, signal),
    refetchInterval: ENV_CONFIG.pollingIntervalMs,
  });
}

export function useEnrolledAgentDetailQuery(agentId: string) {
  return useQuery({
    queryKey: reconKeys.agentDetail(agentId),
    queryFn: ({ signal }) => reconService.getEnrolledAgentDetail(agentId, signal),
    enabled: Boolean(agentId),
  });
}

export function useEnrollmentTokensQuery(assessmentId?: string) {
  return useQuery({
    queryKey: reconKeys.enrollmentTokens(assessmentId),
    queryFn: ({ signal }) => reconService.getEnrollmentTokens(assessmentId, signal),
  });
}

export function useCreateEnrollmentTokenMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      assessmentId: string;
      ttlMinutes?: number;
      allowedSegmentId?: string;
      allowedDepartment?: string;
    }) => reconService.createEnrollmentToken(input),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['enrollment-tokens'] });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useUpdateAgentPolicyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      agentId,
      collectionIntervalSeconds,
    }: {
      agentId: string;
      collectionIntervalSeconds: number;
    }) => reconService.updateAgentPolicy(agentId, { collectionIntervalSeconds }),
    onSuccess: (_res, vars) => {
      void qc.invalidateQueries({ queryKey: reconKeys.agentDetail(vars.agentId) });
      void qc.invalidateQueries({ queryKey: ['fleet-agents'] });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useThreatFeedsQuery() {
  return useQuery({
    queryKey: reconKeys.threatFeeds,
    queryFn: ({ signal }) => reconService.getThreatFeeds(signal),
  });
}

export function useSyncThreatFeedMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (sourceId: string) => reconService.syncThreatFeed(sourceId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: reconKeys.threatFeeds });
      void qc.invalidateQueries({ queryKey: ['advisories'] });
      void qc.invalidateQueries({ queryKey: ['vulnerabilities'] });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useAdvisoriesQuery(q = '', kevOnly = false) {
  return useQuery({
    queryKey: reconKeys.advisories(q, kevOnly),
    queryFn: ({ signal }) => reconService.getAdvisories(q, kevOnly, signal),
  });
}

export function usePolicyPacksQuery() {
  return useQuery({
    queryKey: reconKeys.policies,
    queryFn: ({ signal }) => reconService.getPolicyPacks(signal),
  });
}

export function useRuleExceptionsQuery(assessmentId?: string) {
  return useQuery({
    queryKey: reconKeys.ruleExceptions(assessmentId),
    queryFn: ({ signal }) => reconService.getRuleExceptions(assessmentId, signal),
  });
}

export function useCreateRuleExceptionMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: {
      assessmentId: string;
      assetId?: string;
      ruleId: string;
      owner: string;
      reason: string;
      expiresDays?: number;
    }) => reconService.createRuleException(input),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['rule-exceptions'] });
      void qc.invalidateQueries({ queryKey: ['configurations'] });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useWhatIfSimulationMutation() {
  return useMutation({
    mutationFn: (input: {
      assessmentId: string;
      snapshotId?: string;
      weights?: {
        severity: number;
        businessCriticality: number;
        observedExposure: number;
        threatContext: number;
      };
      criticalityOverride?: string | null;
      riskAppetite?: number;
      assumePatchedFindingIds?: string[];
    }) => reconService.simulateRiskWhatIf(input),
  });
}

export function useAttackPathsQuery(assessmentId: string, includeInferred = true) {
  return useQuery({
    queryKey: reconKeys.attackPaths(assessmentId, includeInferred),
    queryFn: ({ signal }) => reconService.getAttackPaths(assessmentId, includeInferred, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useToggleCrownJewelMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ assetId, isCrownJewel }: { assetId: string; isCrownJewel: boolean }) =>
      reconService.toggleCrownJewel(assetId, isCrownJewel),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['assets'] });
      void qc.invalidateQueries({ queryKey: ['attack-surface'] });
      void qc.invalidateQueries({ queryKey: ['attack-paths'] });
    },
  });
}

export function useDriftAlertsQuery(assessmentId: string) {
  return useQuery({
    queryKey: reconKeys.driftAlerts(assessmentId),
    queryFn: ({ signal }) => reconService.getDriftAlerts(assessmentId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useDriftPredictionsQuery(assessmentId: string) {
  return useQuery({
    queryKey: reconKeys.driftPredictions(assessmentId),
    queryFn: ({ signal }) => reconService.getDriftPredictions(assessmentId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useDriftFeedbackMutation(assessmentId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      alertId,
      feedback,
      note,
    }: {
      alertId: string;
      feedback: 'true_positive' | 'false_positive' | 'expected_change';
      note?: string;
    }) => reconService.submitDriftFeedback(alertId, feedback, note ?? ''),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: reconKeys.driftAlerts(assessmentId) });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useRemediationTasksQuery(assessmentId: string) {
  return useQuery({
    queryKey: reconKeys.remediationTasks(assessmentId),
    queryFn: ({ signal }) => reconService.getRemediationTasks(assessmentId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useRemediationSlaQuery(assessmentId: string) {
  return useQuery({
    queryKey: reconKeys.remediationSla(assessmentId),
    queryFn: ({ signal }) => reconService.getRemediationSlaSummary(assessmentId, signal),
    enabled: Boolean(assessmentId),
  });
}

export function useTransitionRemediationMutation(assessmentId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ taskId, toStatus, reason }: { taskId: string; toStatus: string; reason?: string }) =>
      reconService.transitionRemediationTask(taskId, toStatus, reason ?? ''),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: reconKeys.remediationTasks(assessmentId) });
      void qc.invalidateQueries({ queryKey: reconKeys.remediationSla(assessmentId) });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useVerifyRemediationMutation(assessmentId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (taskId: string) => reconService.verifyRemediationTask(taskId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: reconKeys.remediationTasks(assessmentId) });
      void qc.invalidateQueries({ queryKey: reconKeys.remediationSla(assessmentId) });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useAuditVerifyQuery() {
  return useQuery({
    queryKey: reconKeys.auditVerify,
    queryFn: ({ signal }) => reconService.verifyAuditChain(signal),
  });
}

export function useRotateSigningKeyMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => reconService.rotateSigningKey(),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: reconKeys.auditVerify });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}

export function useRevokeAgentMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ agentId, reason }: { agentId: string; reason: string }) =>
      reconService.revokeAgent(agentId, reason),
    onSuccess: (_res, vars) => {
      void qc.invalidateQueries({ queryKey: reconKeys.agentDetail(vars.agentId) });
      void qc.invalidateQueries({ queryKey: ['fleet-agents'] });
      void qc.invalidateQueries({ queryKey: ['audit-logs'] });
    },
  });
}
