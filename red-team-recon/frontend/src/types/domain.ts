export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type PriorityBand =
  | 'Critical'
  | 'High'
  | 'Medium'
  | 'Low'
  | 'Insufficient Evidence'
  | 'Not Assessed'
  | 'Unassessed';
export type DeviceType = 'Workstation' | 'Server' | 'NetworkDevice';
export type BusinessCriticality = 'Critical' | 'High' | 'Medium' | 'Low';
export type CollectionStatus = 'Complete' | 'Partial' | 'Stale' | 'Unavailable';
export type ApplicabilityStatus =
  | 'POTENTIAL_MATCH'
  | 'NEEDS_VERIFICATION'
  | 'PARTIAL_EVIDENCE'
  | 'MITIGATED_BY_CONFIG';
export type ConfigCheckResult = 'PASS' | 'FAIL' | 'UNKNOWN' | 'NOT_APPLICABLE';
export type ChangeState = 'NEWLY_OBSERVED' | 'CHANGED' | 'REMOVED' | 'NOT_OBSERVED' | 'UNKNOWN';

export type DepartmentName =
  | 'Software Development'
  | 'IT Infrastructure'
  | 'Security Operations'
  | 'Human Resources'
  | 'Finance'
  | 'Administration';

export type SegmentId =
  | 'SEG-CORP-WS'
  | 'SEG-ENG-DEV'
  | 'SEG-INFRA-CORE'
  | 'SEG-SEC-OPS'
  | 'SEG-FIN-HR'
  | 'SEG-NET-MGMT';

export interface Organization {
  id: string;
  name: string;
  industry: string;
  domain: string;
  isSynthetic: boolean;
}

export interface AssessmentScope {
  departments: DepartmentName[];
  segmentIds: SegmentId[];
  includedAssetIds: string[];
  excludedNotes: string;
  authorizedBoundary: string;
}

export interface Assessment {
  id: string;
  organizationId: string;
  name: string;
  objective: string;
  status: 'Active' | 'Scheduled' | 'Completed' | 'Archived';
  startDate: string;
  endDate: string;
  snapshotIds: string[];
  responsibleAnalyst: string;
  scope: AssessmentScope;
  isSynthetic: boolean;
}

export interface SnapshotSummary {
  id: string;
  assessmentId: string;
  label: string;
  capturedAt: string;
  assetCount: number;
  workstationCount: number;
  serverCount: number;
  networkDeviceCount: number;
  importBatchId: string;
  sourceLabel: string;
  isImmutable?: boolean;
  isSynthetic: boolean;
}

export interface SimulatorConfig {
  targetAssessmentId: string;
  assessmentName: string;
  assessmentStatus: string;
  acceptsObservations: boolean;
}

export interface OperatingSystem {
  family: 'Windows' | 'Linux' | 'macOS' | 'NetworkOS';
  name: string;
  version: string;
  build: string;
  architecture: 'x86_64' | 'arm64' | 'mips64';
  uptimeHours: number | null;
}

export interface Hardware {
  manufacturer: string;
  model: string;
  cpu: string;
  cpuCores: number;
  ramGb: number;
  availableRamGb?: number | null;
  storageGb: number;
  availableStorageGb?: number | null;
  chassis: string;
}

export interface NetworkInterface {
  id: string;
  name: string;
  ipAddress: string;
  subnetCidr: string;
  macSynthetic: string;
  vlanId: number;
  status: 'Up' | 'Down' | 'Unknown';
}

export interface SoftwareObservation {
  id: string;
  assetId: string;
  name: string;
  vendor: string;
  version: string;
  ecosystem: 'OS Package' | 'Runtime' | 'Application' | 'Driver' | 'Firmware';
  installPath: string;
  observedAt: string;
  potentialFindingIds: string[];
}

export interface ProcessObservation {
  id: string;
  assetId: string;
  pid: number;
  name: string;
  userContext: string;
  status: 'Running' | 'Sleeping' | 'Stopped';
  cpuPercent: number | null;
  memoryMb: number | null;
}

export interface ServiceObservation {
  id: string;
  assetId: string;
  name: string;
  displayName: string;
  status: 'Running' | 'Stopped' | 'Unknown';
  startupType: 'Automatic' | 'Manual' | 'Disabled';
  boundPort: number | null;
  protocol: 'TCP' | 'UDP' | null;
  listenScope: 'Localhost' | 'Segment' | 'AllInterfaces' | 'Unknown';
  associatedProduct: string;
}

export interface SecurityConfiguration {
  id: string;
  assetId: string;
  settingKey: string;
  category: 'Authentication' | 'Network' | 'Encryption' | 'Logging' | 'EndpointHardening';
  observedValue: string | null;
  expectedValue: string;
  result: ConfigCheckResult;
  observedAt: string;
}

export interface LocalNetworkObservation {
  id: string;
  protocol: 'TCP' | 'UDP';
  localPort: number;
  bindAddress: string;
  processName: string;
  listenScope: 'Localhost' | 'Segment' | 'AllInterfaces' | 'Unknown';
}

export interface AccessPolicyObservation {
  privilegeModel: string;
  mfaEnforced: string;
  remoteAdminPolicy: string;
  notes: string;
}

export interface NetworkSegment {
  id: SegmentId;
  name: string;
  cidr: string;
  vlan: number;
  purpose: string;
  isolationLevel: 'Restricted' | 'Segmented' | 'Standard';
}

export interface Asset {
  id: string;
  displayId?: string;
  hostname: string;
  deviceType: DeviceType;
  primaryIp: string;
  department: DepartmentName;
  segmentId: SegmentId;
  segmentName: string;
  businessCriticality: BusinessCriticality;
  isCrownJewel?: boolean;
  collectionStatus: CollectionStatus;
  insufficientCoverage?: boolean;
  unknownConfigCount?: number;
  assessmentPosture?: string;
  aggregationRationale?: string;
  coverage?: AssetCoverageMetrics | null;
  dataSource: string;
  isSynthetic?: boolean;
  collectorMode?: 'SYNTHETIC_SIMULATOR' | 'ENDPOINT_AGENT';
  firstSeenAt?: string;
  lastObservedAt: string;
  syntheticProfileProvenance?: {
    requestedProfile?: string | null;
    profileTemplateId?: string | null;
    profileTemplateVersion?: string | null;
    simulatorExecutionTimestamp?: string | null;
    syntheticSourceIdentifier?: string | null;
    profileMismatch?: boolean;
  } | null;
  operatingSystem: OperatingSystem;
  hardware: Hardware;
  interfaces: NetworkInterface[];
  software: SoftwareObservation[];
  processes: ProcessObservation[];
  services: ServiceObservation[];
  securityConfigurations: SecurityConfiguration[];
  localNetworkObservations?: LocalNetworkObservation[];
  accessPolicy?: AccessPolicyObservation | null;
  vulnerabilityCount: number;
  configFailureCount: number;
  findingsCount: number;
  riskScore: number | null;
  investigationPriority: PriorityBand;
  schemaVersion: string;
  rawEvidenceExcerpt: Record<string, unknown>;
}

export interface NetworkRelationship {
  id: string;
  snapshotId: string;
  sourceId: string;
  sourceType: 'segment' | 'asset' | 'interface' | 'software' | 'service' | 'vulnerability' | 'configuration';
  targetId: string;
  targetType: 'segment' | 'asset' | 'interface' | 'software' | 'service' | 'vulnerability' | 'configuration';
  relationshipType:
    | 'BELONGS_TO_SEGMENT'
    | 'INTERFACE_BELONGS_TO_ASSET'
    | 'INSTALLED_ON_ASSET'
    | 'RUNS_ON_ASSET'
    | 'SERVICE_BOUND_TO_INTERFACE'
    | 'VULNERABILITY_AFFECTS_SOFTWARE'
    | 'ASSOCIATED_WITH_FINDING'
    | 'OBSERVED_COMMUNICATION';
  observedAt: string;
  evidenceId?: string;
  evidenceRef: string;
  confidenceStatus?: string;
  note: string;
}

export interface AttackSurfaceExposure {
  id: string;
  snapshotId: string;
  assetId: string;
  serviceId: string | null;
  serviceName: string;
  protocol: string | null;
  localPort: number | null;
  bindAddress: string;
  listenScope: string;
  serviceCategory: string;
  exposureClassification: string;
  confidenceCoverage: number;
  limitations: string;
  observedAt: string;
  evidenceId: string;
}

export interface EvidenceRecord {
  id: string;
  assessmentId: string;
  assetId: string;
  observationId: string;
  observationCategory: string;
  observedValue: string;
  collectedAt: string;
  dataSource: string;
  referenceOrRuleId: string;
  analysisVersion: string;
  isCurrent?: boolean;
  supersededAt?: string | null;
}

export interface VulnerabilityFinding {
  id: string;
  snapshotId: string;
  assetId: string;
  assetHostname: string;
  department: DepartmentName;
  referenceId: string;
  advisoryId?: string | null;
  isVerifiedCve: boolean;
  title: string;
  description: string;
  affectedProduct: string;
  installedVersion: string;
  severity: SeverityLevel;
  cvssVersion?: string | null;
  cvssScore?: number | null;
  epssScore?: number | null;
  isKev?: boolean;
  vendorPatchStatus?: string | null;
  fixedVersionHint?: string | null;
  applicabilityStatus: ApplicabilityStatus;
  applicabilityLimitation: string;
  matchingRationale?: string;
  patchContext?: string;
  investigationPriority: PriorityBand;
  riskScore: number | null;
  referenceSource: string;
  referenceUrl: string;
  softwareEvidenceId: string;
  evidenceId?: string;
  assessedAt?: string;
  defensiveRecommendation: string;
  isSimulated: boolean;
}

export interface ConfigurationFinding {
  id: string;
  snapshotId: string;
  ruleId: string;
  ruleVersion?: string;
  ruleFamily?: string;
  policyPackId?: string;
  policyVersion?: string;
  ruleTitle: string;
  ruleDescription: string;
  category: SecurityConfiguration['category'];
  applicableSystems: string;
  assetId: string;
  assetHostname: string;
  department: DepartmentName;
  observedValue: string | null;
  expectedValue: string;
  result: ConfigCheckResult;
  unknownReason?: string | null;
  severity: SeverityLevel;
  evidence: string;
  evidenceId?: string;
  exceptionId?: string | null;
  exceptionStatus?: string | null;
  benchmarkRef?: string | null;
  rationale?: string;
  referenceDoc?: string;
  recommendation: string;
  evaluatedAt?: string;
  isSimulated: boolean;
}

export interface RiskAssessment {
  id: string;
  snapshotId: string;
  findingId: string;
  evidenceId?: string;
  findingTitle: string;
  findingType: 'Vulnerability' | 'Configuration';
  assetId: string;
  assetHostname: string;
  department: DepartmentName;
  severity: SeverityLevel;
  businessCriticality: BusinessCriticality;
  severityScore: number | null;
  businessCriticalityScore: number | null;
  observedExposureScore: number | null;
  threatContextScore: number | null;
  originalWeights?: Record<string, number>;
  effectiveWeights?: Record<string, number>;
  compositeScore: number | null;
  priorityBand: PriorityBand;
  scoreCoveragePercent: number;
  insufficientEvidence?: boolean;
  policyVersion?: string;
  missingFactors: string[];
  evidenceConfidence: 'High' | 'Moderate' | 'Limited';
  explanation: string;
  factorBreakdown?: Array<{
    factor: string;
    rawInput: string;
    score: number | null;
    baseWeight: number;
    effectiveWeight: number;
    contribution: number | null;
    status: string;
    rationale: string;
  }>;
  kevApplied?: boolean;
  epssSignal?: number | null;
  appetiteStatus?: string;
  isSimulated: boolean;
}

export interface WhatIfSimulationResult {
  isSimulationOnly: boolean;
  persistedChanges: boolean;
  riskAppetiteThreshold: number;
  summary: {
    averageScoreBefore: number | null;
    averageScoreAfter: number | null;
    aboveAppetiteBefore: number;
    aboveAppetiteAfter: number;
    itemsEvaluated: number;
  };
  items: Array<{
    riskId: string;
    findingId: string;
    findingTitle: string;
    assetHostname: string;
    originalScore: number | null;
    originalBand: string;
    simulatedScore: number | null;
    simulatedBand: string;
    delta: number | null;
    coveragePercent: number;
    appetiteStatus: string;
  }>;
}

export interface HistoricalChange {
  id: string;
  fromSnapshotId: string;
  toSnapshotId: string;
  assetId: string;
  assetHostname: string;
  department: DepartmentName;
  changeCategory: 'Asset' | 'Software' | 'Service' | 'Configuration' | 'Finding' | 'Priority';
  changeState: ChangeState;
  attribute: string;
  beforeValue: string | null;
  afterValue: string | null;
  observedAt: string;
  observationId?: string | null;
  evidenceId?: string | null;
  note: string;
}

export interface IngestionSubmission {
  id: string;
  submissionId: string;
  assessmentId: string;
  agentId: string | null;
  assetId: string | null;
  hostname: string;
  sourceType: string;
  schemaVersion: string;
  collectedAt: string;
  receivedAt: string;
  ingestionStatus: string;
  analysisStatus: string;
  analysisPolicyVersion?: string;
  analyzedAt?: string | null;
  observationOrderStatus?: string;
  acceptedObservations: number;
  rejectedObservations: number;
  validationErrors: string[];
  errorMessage: string | null;
  isSynthetic?: boolean;
}

export interface IngestionStatusData {
  assessmentId: string;
  revision: number;
  assetCount: number;
  submissionCount: number;
  latestSubmissionId: string | null;
  latestSubmissionAt: string | null;
  lastIngestionStatus: string | null;
  lastAnalysisStatus: string | null;
}

export interface SimulatedAgent {
  id: string;
  displayId: string;
  assessmentId: string;
  assetId: string;
  hostname: string;
  osName: string;
  dataSource: string;
  isSynthetic?: boolean;
  collectorMode?: 'SYNTHETIC_SIMULATOR' | 'ENDPOINT_AGENT';
  firstReceivedAt: string;
  lastReceivedAt: string;
  submissionCount: number;
  lastIngestionStatus: string;
}

export interface AgentPolicyConfig {
  id: string;
  assessmentId: string;
  name: string;
  version: number;
  collectionIntervalSeconds: number;
  categoryAllowlist: string[];
  heartbeatOnlineSeconds: number;
  heartbeatStaleSeconds: number;
  heartbeatOfflineSeconds: number;
  updatedBy: string;
  updatedAt: string;
}

export interface EnrolledEndpointAgent {
  id: string;
  displayId: string;
  assessmentId: string;
  assetId: string | null;
  assetUid: string;
  hostname: string;
  osFamily: string;
  osName: string;
  agentVersion: string;
  status: 'Pending' | 'Enrolled' | 'Active' | 'Suspended' | 'Revoked';
  livenessStatus: 'online' | 'stale' | 'offline' | 'revoked' | 'suspended' | 'unhealthy' | 'enrolled';
  policyVersion: number;
  pendingUpdateVersion?: string | null;
  lastSequenceNumber: number;
  lastHeartbeatAt: string | null;
  lastTelemetryAt: string | null;
  enrolledAt: string;
  revokedAt?: string | null;
  revokeReason?: string | null;
  activeKeyId?: string | null;
  keyStatus: string;
  collectorStatuses: Record<string, string>;
  isSynthetic: boolean;
  collectorMode: 'ENDPOINT_AGENT';
  policy?: AgentPolicyConfig;
  keys?: Array<{
    id: string;
    keyId: string;
    algorithm: string;
    status: string;
    createdAt: string;
    rotatedAt?: string | null;
    revokedAt?: string | null;
  }>;
  recentHeartbeats?: Array<{
    id: string;
    receivedAt: string;
    agentVersion: string;
    policyVersion: number;
    queueDepth: number;
    collectorStatuses: Record<string, string>;
  }>;
  recentSubmissions?: Array<{
    submissionId: string;
    collectedAt: string;
    receivedAt: string;
    ingestionStatus: string;
    analysisStatus: string;
    schemaVersion: string;
  }>;
}

export interface EnrollmentTokenSummary {
  id: string;
  assessmentId: string;
  allowedSegmentId?: string | null;
  allowedDepartment?: string | null;
  issuedBy: string;
  issuedAt: string;
  expiresAt: string;
  usedAt?: string | null;
  status: string;
  enrolledAgentId?: string | null;
}

export interface IssuedEnrollmentToken {
  enrollmentId: string;
  enrollmentToken: string;
  assessmentId: string;
  allowedSegmentId?: string | null;
  allowedDepartment?: string | null;
  expiresAt: string;
  status: string;
}

export interface CorrelatedFinding {
  id: string;
  snapshotId: string;
  assessmentId: string;
  assetId: string;
  correlationRuleId: string;
  title: string;
  relatedFindingIds: string[];
  evidenceReferences: string[];
  explanation: string;
  investigationPriority: PriorityBand;
  evidenceCoverage: number;
  limitations: string;
  analysisPolicyVersion: string;
  createdAt: string;
}

export interface AssetCoverageMetrics {
  id: string;
  assetId: string;
  collectionCoveragePercent: number;
  configurationCoveragePercent: number;
  vulnerabilityCoveragePercent: number;
  catalogProductCoveragePercent?: number;
  riskFactorCoveragePercent: number | null;
  details: Record<string, unknown>;
  evaluatedAt: string;
}

export interface AssessmentCoverageSummary {
  assetCount: number;
  collectionCoveragePercent: number;
  configurationCoveragePercent: number;
  vulnerabilityVersionCoveragePercent: number;
  catalogProductCoveragePercent?: number;
  riskFactorCoveragePercent: number | null;
  riskFactorApplicableAssets?: number;
  riskFactorNotApplicableAssets?: number;
  assetsWithCoverageGaps: number;
  definition?: string;
}

export interface FindingLifecycle {
  id: string;
  stableKey: string;
  assessmentId: string;
  assetId: string;
  findingCategory: string;
  referenceOrRuleId: string;
  currentFindingId: string | null;
  autoStatus: string;
  analystStatus: string;
  analystLocked: boolean;
  analystNotes: string;
  resolutionEvidence: string;
  firstObservedAt: string;
  lastObservedAt: string;
  historicalObservations: Array<Record<string, unknown>>;
  statusHistory: Array<Record<string, unknown>>;
  updatedBy: string;
  updatedAt: string;
}

export interface RemediationActionGroup {
  groupKey: string;
  category: string;
  referenceOrRuleId: string;
  title: string;
  recommendedAction: string;
  verificationGuidance: string;
  priority: string;
  applicableReference: string;
  limitations: string;
  affectedAssetIds: string[];
  affectedHostnames: string[];
  findingIds: string[];
  evidenceReferences: string[];
}

export interface AiProviderStatus {
  aiEnabled: boolean;
  providerConfigured: boolean;
  connectionVerified?: boolean;
  fallbackActive?: boolean;
  aiState?: string;
  provider: string;
  model: string;
  modeLabel: string;
  externalTransmission: boolean;
}

export interface AiEvidenceItem {
  evidenceId: string;
  findingId?: string;
  assetId: string;
  assetHostname?: string;
  snapshotId?: string;
  observationCategory: string;
  observedValue: string;
  collectedAt: string;
  dataSource: string;
  referenceOrRuleId: string;
  historicalContext?: string;
}

export interface AiStructuredResponse {
  answer: string;
  key_findings: string[];
  affected_asset_ids: string[];
  evidence_references: string[];
  evidence_items?: AiEvidenceItem[];
  recommendations: string[];
  limitations: string[];
  context_metadata?: Record<string, unknown>;
  response_source: string;
  assessment_id: string;
  snapshot_id: string | null;
}

export interface Report {
  id: string;
  title: string;
  reportType:
    | 'Comprehensive Internal Attack Surface Assessment'
    | 'Executive Security Summary'
    | 'Asset-Specific Assessment'
    | 'Vulnerability and Configuration Findings Report'
    | 'Historical Change Assessment'
    | 'Executive Assessment'
    | 'Technical Findings'
    | 'Configuration Baseline'
    | 'Snapshot Diff';
  assessmentId: string;
  snapshotId: string;
  dataRevision?: number;
  generatedAt: string;
  generatedBy: string;
  includesSyntheticDisclaimer: boolean;
  filters?: Record<string, unknown>;
  aiNarrative?: AiStructuredResponse | null;
  structuredReport?: Record<string, unknown>;
  summaryMetrics: {
    assets: number;
    vulnerabilities: number;
    configFailures: number;
    criticalPriority: number;
    correlations?: number;
  };
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  eventType: string;
  actor: string;
  assessmentId: string;
  result: 'Success' | 'Warning' | 'Blocked';
  details: string;
  isLocalDemo: boolean;
}

export interface OverviewSummaryData {
  organization: Organization;
  assessment: Assessment;
  snapshot: SnapshotSummary;
  metrics: {
    totalAssets: number;
    installedSoftwareRecords: number;
    observedServices: number;
    potentialVulnerabilityMatches: number;
    configurationFindings: number;
    failedConfigurationChecks: number;
    highPriorityFindings: number;
    receivedSubmissions: number;
    latestIngestionAt: string | null;
  };
  assetTypeDistribution: Array<{ name: string; value: number }>;
  severityDistribution: Array<{ name: string; value: number }>;
  osDistribution: Array<{ name: string; value: number }>;
  departmentDistribution: Array<{ name: DepartmentName; assets: number; findings: number }>;
  configSummary: {
    PASS: number;
    FAIL: number;
    UNKNOWN: number;
    NOT_APPLICABLE: number;
  };
  historicalTrend: Array<{
    snapshotId: string;
    label: string;
    assets: number;
    vulnerabilities: number;
    configFailures: number;
    criticalHighPriority: number;
  }>;
  priorityFindings: RiskAssessment[];
  mostAffectedAssets: Asset[];
  recentChanges: HistoricalChange[];
}

export interface ThreatFeedSourceItem {
  id: string;
  name: string;
  baseUrl: string;
  healthStatus: 'Healthy' | 'Stale' | 'Error' | 'NeverSynced' | 'Partial';
  isStale: boolean;
  staleAfterHours: number;
  lastSyncAt: string | null;
  lastSuccessAt: string | null;
  recordCount: number;
  lastError: string | null;
  parserVersion: string;
  recentRuns: Array<{
    id: string;
    startedAt: string;
    finishedAt: string | null;
    status: string;
    recordsFetched: number;
    recordsUpserted: number;
    recordsQuarantined: number;
    errorMessage: string | null;
    triggeredBy: string;
  }>;
}

export interface ThreatFeedHealthResponse {
  sources: ThreatFeedSourceItem[];
  totalAdvisories: number;
  kevCount: number;
}

export interface AdvisorySummary {
  id: string;
  cveId: string | null;
  sourceId: string;
  sourceAdvisoryId: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  cvssVersion: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
  epssScore: number | null;
  epssPercentile: number | null;
  isKev: boolean;
  kevDueDate: string | null;
  status: string;
  publishedAt: string | null;
  modifiedAt: string | null;
  fetchedAt: string;
  lastVerifiedAt: string;
  sourcePayloadHash: string;
  parserVersion: string;
  referenceUrl: string;
}

export interface PolicyPackSummary {
  id: string;
  name: string;
  profile: string;
  version: string;
  description: string;
  ruleCount: number;
  isActive: boolean;
  createdAt?: string | null;
}

export interface RuleExceptionSummary {
  id: string;
  assessmentId: string;
  assetId: string | null;
  ruleId: string;
  owner: string;
  reason: string;
  status: string;
  approvedBy: string | null;
  approvedAt: string | null;
  expiresAt: string;
  expiringSoon: boolean;
  daysRemaining: number;
  createdAt: string | null;
}

export interface AttackPathStep {
  nodeId: string;
  nodeType: string;
  label: string;
}

export interface AttackPathItem {
  id: string;
  sourceNodeId: string;
  targetAssetId: string;
  targetHostname: string;
  isCrownJewel: boolean;
  hopCount: number;
  confidence: number;
  estimatedPathRisk: number;
  hasInferredEdges: boolean;
  hasUnknownUpstreamControls: boolean;
  caveat: string;
  steps: AttackPathStep[];
}

export interface AttackPathsResponse {
  assessmentId: string;
  bounds: { maxDepth: number; maxPaths: number; truncatedByBound: boolean };
  summary: {
    totalNodes: number;
    totalEdges: number;
    observedEdges: number;
    inferredEdges: number;
    unknownControlNodes: number;
    crownJewelCount: number;
    attackPathCount: number;
  };
  unknownControlCaveats: Array<{ nodeId: string; label: string; status: string }>;
  paths: AttackPathItem[];
  remediationBreakpoints: Array<{
    nodeId: string;
    label: string;
    nodeType: string;
    pathsImpacted: number;
    recommendation: string;
  }>;
}

export interface DriftAlertItem {
  id: string;
  assessmentId: string;
  assetId: string;
  assetHostname: string;
  dedupKey: string;
  ruleCode: string;
  severity: SeverityLevel;
  title: string;
  explanation: string;
  occurrenceCount: number;
  analystFeedback: string | null;
  feedbackNote: string;
  lastSeenAt: string | null;
}

export interface PredictiveRiskForecast {
  assessmentId: string;
  policy: { minHistoryPoints: number; minCoveragePct: number };
  assetForecasts: Array<{
    scopeType: string;
    assetId: string;
    label: string;
    isPredicted: boolean;
    estimateNotice?: string;
    forecastAvailable: boolean;
    observationCount: number;
    requiredObservations: number;
    averageCoveragePct: number;
    gateReason: string | null;
    latestObservedScore?: number;
    slopePerObservation?: number;
    predictedNextScore: number | null;
    trendDirection: string | null;
  }>;
  departmentForecasts: Array<Record<string, unknown>>;
}

export interface RemediationTaskItem {
  id: string;
  assessmentId: string;
  assetId: string;
  assetHostname: string;
  department: string;
  findingId: string;
  findingType: string;
  referenceOrRuleId: string;
  title: string;
  severity: SeverityLevel;
  status: string;
  owner: string;
  team: string;
  recommendedAction: string;
  approvedBy: string | null;
  verificationEvidenceId: string | null;
  verificationNotes: string;
  slaDueAt: string;
  isOverdue: boolean;
  createdAt: string;
  verifiedAt: string | null;
  transitions: Array<{
    id: string;
    fromStatus: string | null;
    toStatus: string;
    actor: string;
    reason: string;
    verificationEvidenceId: string | null;
    createdAt: string;
  }>;
}

export interface RemediationSlaSummary {
  totalTasks: number;
  openTasks: number;
  overdueTasks: number;
  verifiedResolvedTasks: number;
  outboxPendingEvents: number;
}

export interface AuditChainVerification {
  valid: boolean;
  chainedEventCount: number;
  tamperedEventIds: string[];
  checkpointCount: number;
  invalidCheckpointIds: string[];
  tipHash: string;
}

export interface SignedReportManifest {
  manifestVersion: string;
  reportId: string;
  assessmentId: string;
  snapshotId: string;
  reportContentHash: string;
  auditChainTipHash: string;
  keyId: string;
  publicKeyPem: string;
  signatureB64: string;
}

export interface HealthStatus {
  status: string;
  database: string;
  assetCount: number;
  syntheticAssetCount?: number;
  realAssetCount?: number;
  submissionCount: number;
}

export interface ApiResponse<T> {
  data: T;
  meta: {
    mode: 'api';
    isSynthetic: boolean;
    generatedAt: string;
    snapshotId?: string;
    assessmentId?: string;
    revision?: number;
    pagination?: {
      page: number;
      pageSize: number;
      totalItems: number;
      totalPages: number;
    };
  };
}
