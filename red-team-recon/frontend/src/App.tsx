import { Suspense, lazy } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { WorkspaceProvider } from '@/app/WorkspaceContext';
import { ApplicationShell } from '@/components/layout/ApplicationShell';
import { LoadingSkeleton } from '@/components/security/SharedPrimitives';
import { TooltipProvider } from '@/components/ui/primitives';

const OverviewPage = lazy(() =>
  import('@/pages/OverviewPage').then((m) => ({ default: m.OverviewPage })),
);
const AssessmentsPage = lazy(() =>
  import('@/pages/AssessmentsPage').then((m) => ({ default: m.AssessmentsPage })),
);
const DataSourcesPage = lazy(() =>
  import('@/pages/DataSourcesPage').then((m) => ({ default: m.DataSourcesPage })),
);
const AssetInventoryPage = lazy(() =>
  import('@/pages/AssetInventoryPage').then((m) => ({ default: m.AssetInventoryPage })),
);
const AssetDetailPage = lazy(() =>
  import('@/pages/AssetDetailPage').then((m) => ({ default: m.AssetDetailPage })),
);
const AttackSurfaceMapPage = lazy(() =>
  import('@/pages/AttackSurfaceMapPage').then((m) => ({ default: m.AttackSurfaceMapPage })),
);
const VulnerabilitiesPage = lazy(() =>
  import('@/pages/VulnerabilitiesPage').then((m) => ({ default: m.VulnerabilitiesPage })),
);
const ThreatFeedsPage = lazy(() =>
  import('@/pages/ThreatFeedsPage').then((m) => ({ default: m.ThreatFeedsPage })),
);
const ConfigurationsPage = lazy(() =>
  import('@/pages/ConfigurationsPage').then((m) => ({ default: m.ConfigurationsPage })),
);
const RiskIntelligencePage = lazy(() =>
  import('@/pages/RiskIntelligencePage').then((m) => ({ default: m.RiskIntelligencePage })),
);
const AiAssistantPage = lazy(() =>
  import('@/pages/AiAssistantPage').then((m) => ({ default: m.AiAssistantPage })),
);
const ReconHistoryPage = lazy(() =>
  import('@/pages/ReconHistoryPage').then((m) => ({ default: m.ReconHistoryPage })),
);
const ReportsPage = lazy(() =>
  import('@/pages/ReportsPage').then((m) => ({ default: m.ReportsPage })),
);
const RemediationQueuePage = lazy(() =>
  import('@/pages/RemediationQueuePage').then((m) => ({ default: m.RemediationQueuePage })),
);
const AgentManagementPage = lazy(() =>
  import('@/pages/AgentManagementPage').then((m) => ({ default: m.AgentManagementPage })),
);
const AgentDetailPage = lazy(() =>
  import('@/pages/AgentDetailPage').then((m) => ({ default: m.AgentDetailPage })),
);
const AuditLogsPage = lazy(() =>
  import('@/pages/AuditLogsPage').then((m) => ({ default: m.AuditLogsPage })),
);
const SettingsPage = lazy(() =>
  import('@/pages/SettingsPage').then((m) => ({ default: m.SettingsPage })),
);
const AdminPage = lazy(() =>
  import('@/pages/AdminPage').then((m) => ({ default: m.AdminPage })),
);
const IntegrationsPage = lazy(() =>
  import('@/pages/IntegrationsPage').then((m) => ({ default: m.IntegrationsPage })),
);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function RouteFallback() {
  return <LoadingSkeleton rows={6} />;
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider delayDuration={180}>
        <BrowserRouter>
          <WorkspaceProvider>
            <Suspense fallback={<RouteFallback />}>
              <Routes>
                <Route element={<ApplicationShell />}>
                  <Route path="/" element={<OverviewPage />} />
                  <Route path="/assessments" element={<AssessmentsPage />} />
                  <Route path="/data-sources" element={<DataSourcesPage />} />
                  <Route path="/assets" element={<AssetInventoryPage />} />
                  <Route path="/assets/:assetId" element={<AssetDetailPage />} />
                  <Route path="/attack-surface" element={<AttackSurfaceMapPage />} />
                  <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
                  <Route path="/threat-feeds" element={<ThreatFeedsPage />} />
                  <Route path="/configurations" element={<ConfigurationsPage />} />
                  <Route path="/risk" element={<RiskIntelligencePage />} />
                  <Route path="/ai-assistant" element={<AiAssistantPage />} />
                  <Route path="/history" element={<ReconHistoryPage />} />
                  <Route path="/remediation" element={<RemediationQueuePage />} />
                  <Route path="/reports" element={<ReportsPage />} />
                  <Route path="/agents" element={<AgentManagementPage />} />
                  <Route path="/agents/:agentId" element={<AgentDetailPage />} />
                  <Route path="/audit-logs" element={<AuditLogsPage />} />
                  <Route path="/admin" element={<AdminPage />} />
                  <Route path="/integrations" element={<IntegrationsPage />} />
                  <Route path="/settings" element={<SettingsPage />} />
                  <Route path="*" element={<Navigate to="/" replace />} />
                </Route>
              </Routes>
            </Suspense>
          </WorkspaceProvider>
        </BrowserRouter>
      </TooltipProvider>
    </QueryClientProvider>
  );
}

export default App;
