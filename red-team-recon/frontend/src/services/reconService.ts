import { ENV_CONFIG } from '@/config/constants';
import { apiClient } from '@/services/api/client';
import type {
  AdvisorySummary,
  AiProviderStatus,
  AiStructuredResponse,
  ApiResponse,
  Assessment,
  AssessmentCoverageSummary,
  Asset,
  AssetCoverageMetrics,
  AttackPathsResponse,
  AttackSurfaceExposure,
  AuditChainVerification,
  AuditEvent,
  ConfigurationFinding,
  CorrelatedFinding,
  DriftAlertItem,
  EnrolledEndpointAgent,
  EnrollmentTokenSummary,
  EvidenceRecord,
  FindingLifecycle,
  HealthStatus,
  HistoricalChange,
  IngestionStatusData,
  IngestionSubmission,
  IssuedEnrollmentToken,
  NetworkRelationship,
  NetworkSegment,
  Organization,
  OverviewSummaryData,
  PredictiveRiskForecast,
  RemediationActionGroup,
  RemediationSlaSummary,
  RemediationTaskItem,
  Report,
  RiskAssessment,
  SignedReportManifest,
  SimulatedAgent,
  SimulatorConfig,
  SnapshotSummary,
  ThreatFeedHealthResponse,
  PolicyPackSummary,
  RuleExceptionSummary,
  VulnerabilityFinding,
  WhatIfSimulationResult,
} from '@/types/domain';

export const reconService = {
  getHealth: (signal?: AbortSignal): Promise<ApiResponse<HealthStatus>> =>
    apiClient.request('/health', { signal }),

  getOrganization: (signal?: AbortSignal): Promise<ApiResponse<Organization>> =>
    apiClient.request('/organization', { signal }),

  getSegments: (signal?: AbortSignal): Promise<ApiResponse<NetworkSegment[]>> =>
    apiClient.request('/segments', { signal }),

  getAssessments: (signal?: AbortSignal): Promise<ApiResponse<Assessment[]>> =>
    apiClient.request('/assessments', { signal }),

  createAssessment: (
    input: Omit<Assessment, 'id' | 'organizationId' | 'snapshotIds' | 'isSynthetic'>,
  ): Promise<ApiResponse<Assessment>> =>
    apiClient.request('/assessments', { method: 'POST', body: input }),

  updateAssessment: (
    id: string,
    patch: Partial<Omit<Assessment, 'id' | 'organizationId' | 'isSynthetic'>>,
  ): Promise<ApiResponse<Assessment>> =>
    apiClient.request(`/assessments/${id}`, { method: 'PATCH', body: patch }),

  archiveAssessment: (id: string): Promise<ApiResponse<Assessment>> =>
    apiClient.request(`/assessments/${id}/archive`, { method: 'POST' }),

  getSnapshots: (
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<SnapshotSummary[]>> =>
    apiClient.request('/snapshots', { params: { assessmentId }, signal }),

  createSnapshot: (input: {
    assessmentId: string;
    label?: string;
  }): Promise<ApiResponse<SnapshotSummary>> =>
    apiClient.request('/snapshots', { method: 'POST', body: input }),

  getSimulatorConfig: (signal?: AbortSignal): Promise<ApiResponse<SimulatorConfig>> =>
    apiClient.request('/simulator/config', { signal }),

  updateSimulatorConfig: (input: {
    targetAssessmentId: string;
    updatedBy?: string;
  }): Promise<ApiResponse<SimulatorConfig>> =>
    apiClient.request('/simulator/config', { method: 'PUT', body: input }),

  getOverview: (
    assessmentId: string,
    snapshotId = 'current',
    signal?: AbortSignal,
  ): Promise<ApiResponse<OverviewSummaryData>> =>
    apiClient.request('/overview', { params: { assessmentId, snapshotId }, signal }),

  getAssets: (
    assessmentId: string,
    snapshotId = 'current',
    signal?: AbortSignal,
  ): Promise<ApiResponse<Asset[]>> =>
    apiClient.request('/assets', { params: { assessmentId, snapshotId }, signal }),

  getAssetById: (
    assessmentId: string,
    snapshotId: string,
    assetId: string,
    signal?: AbortSignal,
  ): Promise<
    ApiResponse<{
      asset: Asset;
      vulnerabilities: VulnerabilityFinding[];
      configurations: ConfigurationFinding[];
      risks: RiskAssessment[];
      relationships: NetworkRelationship[];
      exposures?: AttackSurfaceExposure[];
      evidence?: EvidenceRecord[];
      correlations?: CorrelatedFinding[];
      lifecycles?: FindingLifecycle[];
      remediation?: { groupedActions: RemediationActionGroup[] };
      history: HistoricalChange[];
    }>
  > =>
    apiClient.request(`/assets/${assetId}`, {
      params: { assessmentId, snapshotId },
      signal,
    }),

  getAttackSurfaceGraph: (
    assessmentId: string,
    snapshotId = 'current',
    signal?: AbortSignal,
  ): Promise<
    ApiResponse<{
      segments: NetworkSegment[];
      assets: Asset[];
      relationships: NetworkRelationship[];
      exposures?: AttackSurfaceExposure[];
      vulnerabilities: VulnerabilityFinding[];
      configurations: ConfigurationFinding[];
    }>
  > =>
    apiClient.request('/attack-surface', { params: { assessmentId, snapshotId }, signal }),

  getExposures: (
    assessmentId: string,
    snapshotId = 'current',
    assetId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<AttackSurfaceExposure[]>> =>
    apiClient.request('/exposures', { params: { assessmentId, snapshotId, assetId }, signal }),

  getEvidence: (
    assessmentId: string,
    snapshotId = 'current',
    assetId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<EvidenceRecord[]>> =>
    apiClient.request('/evidence', { params: { assessmentId, snapshotId, assetId }, signal }),

  reprocessSubmission: (submissionId: string): Promise<ApiResponse<Record<string, unknown>>> =>
    apiClient.request(`/ingestion/submissions/${submissionId}/reprocess`, { method: 'POST' }),

  getVulnerabilities: (
    assessmentId: string,
    snapshotId = 'current',
    signal?: AbortSignal,
  ): Promise<ApiResponse<VulnerabilityFinding[]>> =>
    apiClient.request('/vulnerabilities', { params: { assessmentId, snapshotId }, signal }),

  getConfigurations: (
    assessmentId: string,
    snapshotId = 'current',
    signal?: AbortSignal,
  ): Promise<ApiResponse<ConfigurationFinding[]>> =>
    apiClient.request('/configurations', { params: { assessmentId, snapshotId }, signal }),

  getRiskAssessments: (
    assessmentId: string,
    snapshotId = 'current',
    signal?: AbortSignal,
  ): Promise<ApiResponse<RiskAssessment[]>> =>
    apiClient.request('/risks', { params: { assessmentId, snapshotId }, signal }),

  getSnapshotComparison: (
    assessmentId: string,
    fromSnapshotId: string,
    toSnapshotId: string,
    signal?: AbortSignal,
  ): Promise<
    ApiResponse<{
      fromSnapshot: SnapshotSummary;
      toSnapshot: SnapshotSummary;
      changes: HistoricalChange[];
    }>
  > =>
    apiClient.request('/history/compare', {
      params: { assessmentId, fromSnapshotId, toSnapshotId },
      signal,
    }),

  getIngestionSubmissions: (
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<IngestionSubmission[]>> =>
    apiClient.request('/ingestion/submissions', { params: { assessmentId }, signal }),

  getIngestionStatus: (
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<IngestionStatusData>> =>
    apiClient.request('/ingestion/status', { params: { assessmentId }, signal }),

  getSimulatedAgents: (
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<SimulatedAgent[]>> =>
    apiClient.request('/agents', { params: { assessmentId }, signal }),

  getFleetAgents: (
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<EnrolledEndpointAgent[]>> =>
    apiClient.request('/fleet/agents', { params: { assessmentId }, signal }),

  getEnrolledAgentDetail: (
    agentId: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<EnrolledEndpointAgent>> =>
    apiClient.request(`/agents/${agentId}`, { signal }),

  getEnrollmentTokens: (
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<EnrollmentTokenSummary[]>> =>
    apiClient.request('/agents/enrollment-tokens', { params: { assessmentId }, signal }),

  createEnrollmentToken: (input: {
    assessmentId: string;
    ttlMinutes?: number;
    allowedSegmentId?: string;
    allowedDepartment?: string;
  }): Promise<ApiResponse<IssuedEnrollmentToken>> =>
    apiClient.request('/agents/enrollment-tokens', { method: 'POST', body: input }),

  updateAgentPolicy: (
    agentId: string,
    input: {
      collectionIntervalSeconds: number;
      heartbeatOnlineSeconds?: number;
      heartbeatStaleSeconds?: number;
      heartbeatOfflineSeconds?: number;
    },
  ): Promise<ApiResponse<Record<string, unknown>>> =>
    apiClient.request(`/agents/${agentId}/policy`, { method: 'PUT', body: input }),

  revokeAgent: (
    agentId: string,
    reason: string,
  ): Promise<ApiResponse<Record<string, unknown>>> =>
    apiClient.request(`/agents/${agentId}/revoke`, { method: 'POST', body: { reason } }),

  getReports: (
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<Report[]>> =>
    apiClient.request('/reports', { params: { assessmentId }, signal }),

  getReportById: (
    reportId: string,
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<Report>> =>
    apiClient.request(`/reports/${reportId}`, { params: { assessmentId }, signal }),

  getReportDownloadUrl: (reportId: string, format: 'pdf' | 'json' = 'pdf', assessmentId?: string): string => {
    const q = new URLSearchParams({ format });
    if (assessmentId) q.set('assessmentId', assessmentId);
    return `${ENV_CONFIG.apiBaseUrl}/reports/${encodeURIComponent(reportId)}/download?${q.toString()}`;
  },

  getReportExportUrl: (
    reportId: string,
    dataset: 'assets' | 'software' | 'vulnerabilities' | 'configurations' | 'risks' | 'history' | 'correlations',
    format: 'csv' | 'json' = 'csv',
    assessmentId?: string,
  ): string => {
    const q = new URLSearchParams({ dataset, format });
    if (assessmentId) q.set('assessmentId', assessmentId);
    return `${ENV_CONFIG.apiBaseUrl}/reports/${encodeURIComponent(reportId)}/export?${q.toString()}`;
  },

  generateReport: (input: {
    title: string;
    reportType: Report['reportType'];
    assessmentId: string;
    snapshotId: string;
    assetIds?: string[];
    findingCategories?: string[];
    priorityLevels?: string[];
    sections?: string[];
    includeAiNarrative?: boolean;
  }): Promise<ApiResponse<Report>> =>
    apiClient.request('/reports', { method: 'POST', body: input }),

  getCorrelations: (
    assessmentId: string,
    snapshotId = 'current',
    assetId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<CorrelatedFinding[]>> =>
    apiClient.request('/correlations', { params: { assessmentId, snapshotId, assetId }, signal }),

  getCoverage: (
    assessmentId: string,
    snapshotId = 'current',
    assetId?: string,
    signal?: AbortSignal,
  ): Promise<
    ApiResponse<{
      assessment: AssessmentCoverageSummary;
      assets?: AssetCoverageMetrics[];
      asset?: AssetCoverageMetrics | null;
    }>
  > => apiClient.request('/coverage', { params: { assessmentId, snapshotId, assetId }, signal }),

  getFindingLifecycles: (
    assessmentId: string,
    assetId?: string,
    status?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<FindingLifecycle[]>> =>
    apiClient.request('/finding-lifecycles', { params: { assessmentId, assetId, status }, signal }),

  updateFindingLifecycle: (
    lifecycleId: string,
    input: { analystStatus: string; analystNotes?: string },
  ): Promise<ApiResponse<FindingLifecycle>> =>
    apiClient.request(`/finding-lifecycles/${lifecycleId}`, { method: 'PATCH', body: input }),

  getRemediation: (
    assessmentId: string,
    assetId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<{ groupedActions: RemediationActionGroup[] }>> =>
    apiClient.request('/remediation', { params: { assessmentId, assetId }, signal }),

  getSummary: (
    assessmentId: string,
    snapshotId = 'current',
    signal?: AbortSignal,
  ): Promise<ApiResponse<Record<string, unknown>>> =>
    apiClient.request('/summary', { params: { assessmentId, snapshotId }, signal }),

  getAiStatus: (signal?: AbortSignal): Promise<ApiResponse<AiProviderStatus>> =>
    apiClient.request('/ai/status', { signal }),

  askAi: (
    input: {
      assessmentId: string;
      snapshotId?: string;
      assetId?: string;
      question: string;
    },
    signal?: AbortSignal,
  ): Promise<ApiResponse<AiStructuredResponse>> =>
    apiClient.request('/ai/ask', { method: 'POST', body: input, signal }),

  summarizeAssessmentAi: (
    input: {
      assessmentId: string;
      snapshotId?: string;
    },
    signal?: AbortSignal,
  ): Promise<ApiResponse<AiStructuredResponse>> =>
    apiClient.request('/ai/summarize-assessment', { method: 'POST', body: input, signal }),

  explainFindingAi: (
    input: {
      assessmentId: string;
      findingId: string;
      snapshotId?: string;
    },
    signal?: AbortSignal,
  ): Promise<ApiResponse<AiStructuredResponse>> =>
    apiClient.request('/ai/explain-finding', { method: 'POST', body: input, signal }),

  explainRiskAi: (
    input: {
      assessmentId: string;
      riskId: string;
      snapshotId?: string;
    },
    signal?: AbortSignal,
  ): Promise<ApiResponse<AiStructuredResponse>> =>
    apiClient.request('/ai/explain-risk', { method: 'POST', body: input, signal }),

  compareSnapshotsAi: (
    input: {
      assessmentId: string;
      fromSnapshotId: string;
      toSnapshotId: string;
    },
    signal?: AbortSignal,
  ): Promise<ApiResponse<AiStructuredResponse>> =>
    apiClient.request('/ai/compare-snapshots', { method: 'POST', body: input, signal }),

  getAuditEvents: (
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<AuditEvent[]>> =>
    apiClient.request('/audit-logs', { params: { assessmentId }, signal }),

  recordAuditEvent: (...args: [string, string, string]): Promise<void> => {
    void args;
    return Promise.resolve();
  },

  getThreatFeeds: (signal?: AbortSignal): Promise<ApiResponse<ThreatFeedHealthResponse>> =>
    apiClient.request('/threat-feeds', { signal }),

  syncThreatFeed: (sourceId: string): Promise<ApiResponse<Record<string, unknown>>> =>
    apiClient.request(`/threat-feeds/${sourceId}/sync`, { method: 'POST', body: {} }),

  getAdvisories: (
    q = '',
    kevOnly = false,
    signal?: AbortSignal,
  ): Promise<ApiResponse<AdvisorySummary[]>> =>
    apiClient.request('/advisories', { params: { q, kevOnly }, signal }),

  getPolicyPacks: (signal?: AbortSignal): Promise<ApiResponse<PolicyPackSummary[]>> =>
    apiClient.request('/policies', { signal }),

  getRuleExceptions: (
    assessmentId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<RuleExceptionSummary[]>> =>
    apiClient.request('/rule-exceptions', { params: { assessmentId }, signal }),

  createRuleException: (input: {
    assessmentId: string;
    assetId?: string;
    ruleId: string;
    owner: string;
    reason: string;
    expiresDays?: number;
  }): Promise<ApiResponse<RuleExceptionSummary>> =>
    apiClient.request('/rule-exceptions', { method: 'POST', body: input }),

  approveRuleException: (exceptionId: string): Promise<ApiResponse<RuleExceptionSummary>> =>
    apiClient.request(`/rule-exceptions/${exceptionId}/approve`, { method: 'POST', body: {} }),

  simulateRiskWhatIf: (input: {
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
  }): Promise<ApiResponse<WhatIfSimulationResult>> =>
    apiClient.request('/risks/what-if', { method: 'POST', body: input }),

  getAttackPaths: (
    assessmentId: string,
    includeInferred = true,
    signal?: AbortSignal,
  ): Promise<ApiResponse<AttackPathsResponse>> =>
    apiClient.request('/attack-paths', {
      params: { assessmentId, includeInferred },
      signal,
    }),

  toggleCrownJewel: (assetId: string, isCrownJewel: boolean): Promise<ApiResponse<Record<string, unknown>>> =>
    apiClient.request(`/assets/${assetId}/crown-jewel`, {
      method: 'PUT',
      body: { isCrownJewel },
    }),

  getDriftAlerts: (
    assessmentId: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<DriftAlertItem[]>> =>
    apiClient.request('/drift/alerts', { params: { assessmentId }, signal }),

  submitDriftFeedback: (
    alertId: string,
    feedback: 'true_positive' | 'false_positive' | 'expected_change',
    note = '',
  ): Promise<ApiResponse<DriftAlertItem>> =>
    apiClient.request(`/drift/alerts/${alertId}/feedback`, {
      method: 'POST',
      body: { feedback, note },
    }),

  getDriftPredictions: (
    assessmentId: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<PredictiveRiskForecast>> =>
    apiClient.request('/drift/predictions', { params: { assessmentId }, signal }),

  getRemediationTasks: (
    assessmentId: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<RemediationTaskItem[]>> =>
    apiClient.request('/remediation-tasks', { params: { assessmentId }, signal }),

  getRemediationSlaSummary: (
    assessmentId: string,
    signal?: AbortSignal,
  ): Promise<ApiResponse<RemediationSlaSummary>> =>
    apiClient.request('/remediation-tasks/sla-summary', { params: { assessmentId }, signal }),

  createRemediationTask: (input: {
    assessmentId: string;
    assetId: string;
    findingId: string;
    findingType: 'Vulnerability' | 'Configuration';
    referenceOrRuleId: string;
    title: string;
    severity: string;
    owner?: string;
    team?: string;
    recommendedAction?: string;
  }): Promise<ApiResponse<RemediationTaskItem>> =>
    apiClient.request('/remediation-tasks', { method: 'POST', body: input }),

  transitionRemediationTask: (
    taskId: string,
    toStatus: string,
    reason = '',
  ): Promise<ApiResponse<RemediationTaskItem>> =>
    apiClient.request(`/remediation-tasks/${taskId}/transition`, {
      method: 'POST',
      body: { toStatus, reason },
    }),

  verifyRemediationTask: (taskId: string): Promise<ApiResponse<RemediationTaskItem>> =>
    apiClient.request(`/remediation-tasks/${taskId}/verify`, { method: 'POST', body: {} }),

  verifyAuditChain: (signal?: AbortSignal): Promise<ApiResponse<AuditChainVerification>> =>
    apiClient.request('/integrity/audit-verify', { signal }),

  rotateSigningKey: (): Promise<ApiResponse<Record<string, unknown>>> =>
    apiClient.request('/integrity/keys/rotate', { method: 'POST', body: {} }),

  getReportManifest: (reportId: string): Promise<ApiResponse<SignedReportManifest>> =>
    apiClient.request(`/reports/${reportId}/manifest`),
};
