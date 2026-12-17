import { useState } from 'react';
import { CheckCircle2, RotateCcw } from 'lucide-react';
import { useWorkspace, type TableDensity } from '@/app/useWorkspace';
import { DataSourceIndicator } from '@/components/security/SecurityIndicators';
import { CollapsibleSection, PageHeader } from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import { Input, NativeSelect } from '@/components/ui/input';
import { Switch } from '@/components/ui/primitives';
import { ENV_CONFIG, PRIORITY_BANDS, RISK_WEIGHTS } from '@/config/constants';
import { useAiStatusQuery, useHealthQuery } from '@/hooks/useReconQueries';
import { reconService } from '@/services/reconService';

export function SettingsPage() {
  const {
    assessmentId,
    assessments,
    snapshots,
    preferences,
    updatePreferences,
    resetPreferences,
  } = useWorkspace();
  const healthQuery = useHealthQuery();
  const aiStatusQuery = useAiStatusQuery();
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const notifySaved = (msg: string) => {
    setSavedMsg(msg);
    reconService.recordAuditEvent('SETTINGS_UPDATED', assessmentId, msg);
    window.setTimeout(() => setSavedMsg(null), 3000);
  };

  const aiStatus = aiStatusQuery.data?.data;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        meta={<DataSourceIndicator compact label="System & Preferences" />}
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              resetPreferences();
              notifySaved('Restored default workspace preferences.');
            }}
          >
            <RotateCcw className="h-4 w-4" />
            Reset Defaults
          </Button>
        }
      />

      {savedMsg && (
        <div className="flex items-center gap-2.5 rounded-[8px] border border-[#22C55E]/40 bg-[#22C55E]/10 px-4 py-3 text-[14px] text-[#4ADE80]">
          <CheckCircle2 className="h-5 w-5 text-[#22C55E]" />
          <span>{savedMsg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-5 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-6">
          <h2 className="border-b border-[#2C2C30] pb-3 text-[18px] font-semibold text-[#FFFFFF]">
            Workspace & Appearance
          </h2>

          <div className="flex items-center justify-between gap-4 text-[14px]">
            <div>
              <div className="font-medium text-[#FFFFFF]">Theme</div>
              <div className="text-[13px] text-[#858585]">
                Obsidian Black &amp; Bright Red (#090909 / #FF2E2E)
              </div>
            </div>
            <span className="rounded-[8px] border border-[#FF2E2E]/50 bg-[#240B0D] px-3 py-1.5 font-mono-tech text-[13px] font-medium text-[#FF2E2E]">
              Black + Bright Red
            </span>
          </div>

          <div className="flex items-center justify-between gap-4 text-[14px]">
            <div>
              <div className="font-medium text-[#FFFFFF]">Table Density</div>
              <div className="text-[13px] text-[#858585]">Controls row padding across tables</div>
            </div>
            <NativeSelect
              aria-label="Table density"
              value={preferences.tableDensity}
              onChange={(e) => {
                updatePreferences({ tableDensity: e.target.value as TableDensity });
                notifySaved(`Table density updated to ${e.target.value}.`);
              }}
            >
              <option value="comfortable">Comfortable</option>
              <option value="standard">Standard (Default)</option>
              <option value="compact">Compact</option>
            </NativeSelect>
          </div>

          <div className="flex items-center justify-between gap-4 text-[14px]">
            <div>
              <div className="font-medium text-[#FFFFFF]">Collapsed Sidebar by Default</div>
              <div className="text-[13px] text-[#858585]">Icon rail with tooltips</div>
            </div>
            <Switch
              checked={preferences.sidebarCollapsed}
              onCheckedChange={(checked) => {
                updatePreferences({ sidebarCollapsed: checked });
                notifySaved(`Sidebar collapsed state: ${checked}.`);
              }}
            />
          </div>

          <div className="flex items-center justify-between gap-4 text-[14px]">
            <div>
              <div className="font-medium text-[#FFFFFF]">Backend & Environment Indicator</div>
              <div className="text-[13px] text-[#858585]">
                Displays live backend status indicator in top navigation
              </div>
            </div>
            <Switch
              checked={preferences.showSyntheticBanner}
              onCheckedChange={(checked) => {
                updatePreferences({ showSyntheticBanner: checked });
                notifySaved(`Synthetic indicator visibility: ${checked}.`);
              }}
            />
          </div>
        </section>

        <section className="space-y-5 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-6">
          <h2 className="border-b border-[#2C2C30] pb-3 text-[18px] font-semibold text-[#FFFFFF]">
            Default Assessment & Snapshot
          </h2>
          <div>
            <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
              Default Assessment
            </label>
            <NativeSelect
              value={preferences.defaultAssessmentId}
              onChange={(e) => {
                updatePreferences({ defaultAssessmentId: e.target.value });
                notifySaved(`Default assessment set to ${e.target.value}.`);
              }}
              className="w-full"
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id} · {a.name}
                </option>
              ))}
            </NativeSelect>
          </div>

          <div>
            <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
              Default Snapshot
            </label>
            <NativeSelect
              value={preferences.defaultSnapshotId}
              onChange={(e) => {
                updatePreferences({ defaultSnapshotId: e.target.value });
                notifySaved(`Default snapshot set to ${e.target.value}.`);
              }}
              className="w-full"
            >
              {snapshots.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label} ({s.id})
                </option>
              ))}
            </NativeSelect>
          </div>
        </section>

        <section className="space-y-5 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-6">
          <h2 className="border-b border-[#2C2C30] pb-3 text-[18px] font-semibold text-[#FFFFFF]">
            Backend API & Auto-Refresh Configuration
          </h2>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3.5">
              <div className="text-[13px] text-[#858585]">Backend Health Status</div>
              <div
                className={`mt-1 font-mono-tech text-[14px] ${
                  healthQuery.isError
                    ? 'text-[#EF4444]'
                    : healthQuery.data
                      ? 'text-[#FF2E2E]'
                      : 'text-[#A3A3A3]'
                }`}
              >
                {healthQuery.isError
                  ? 'Offline / Unreachable'
                  : healthQuery.data?.data
                    ? `Connected (${healthQuery.data.data.assetCount} assets)`
                    : 'Checking...'}
              </div>
            </div>
            <div className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3.5">
              <div className="text-[13px] text-[#858585]">Ingestion Poll Interval</div>
              <div className="mt-1 font-mono-tech text-[14px] text-[#FFFFFF]">
                {ENV_CONFIG.pollingIntervalMs} ms
              </div>
            </div>
          </div>
          <div>
            <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
              Configured Backend API Base URL
            </label>
            <Input value={ENV_CONFIG.apiBaseUrl} readOnly className="font-mono-tech" />
          </div>
        </section>

        <section className="space-y-5 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-6">
          <h2 className="border-b border-[#2C2C30] pb-3 text-[18px] font-semibold text-[#FFFFFF]">
            AI Provider Status
          </h2>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3.5">
              <div className="text-[13px] text-[#858585]">Mode</div>
              <div className="mt-1 font-mono-tech text-[14px] text-[#FFFFFF]">
                {aiStatus?.providerConfigured
                  ? `${aiStatus.provider} (${aiStatus.model})`
                  : 'Deterministic Offline Fallback'}
              </div>
            </div>
            <div className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3.5">
              <div className="text-[13px] text-[#858585]">External Transmission</div>
              <div className="mt-1 font-mono-tech text-[14px] text-[#FFFFFF]">
                {aiStatus?.externalTransmission ? 'Enabled' : 'Disabled'}
              </div>
            </div>
          </div>
          <p className="text-[13px] text-[#858585]">
            Configure <code className="font-mono-tech text-[#E5E7EB]">RTR_AI_PROVIDER</code> and{' '}
            <code className="font-mono-tech text-[#E5E7EB]">OPENAI_API_KEY</code> /{' '}
            <code className="font-mono-tech text-[#E5E7EB]">GEMINI_API_KEY</code> on the backend to
            enable external LLM synthesis over verified evidence context.
          </p>
        </section>
      </div>

      <CollapsibleSection
        title="Methodology, Risk Policy & Database Maintenance"
        summary="40/25/20/15 weights · Scoring bands · Safe reset"
      >
        <div className="space-y-6">
          <div>
            <h3 className="mb-3 text-[15px] font-semibold text-[#FFFFFF]">
              Risk Prioritization Weights &amp; Bands (Non-CVSS)
            </h3>
            <div className="mb-3 grid grid-cols-2 gap-3 text-[14px] text-[#A3A3A3] sm:grid-cols-4">
              <div>Severity: {RISK_WEIGHTS.severity * 100}%</div>
              <div>Criticality: {RISK_WEIGHTS.businessCriticality * 100}%</div>
              <div>Exposure: {RISK_WEIGHTS.observedExposure * 100}%</div>
              <div>Threat Context: {RISK_WEIGHTS.threatContext * 100}%</div>
            </div>
            <div className="grid grid-cols-2 gap-3 text-center sm:grid-cols-4">
              {PRIORITY_BANDS.map((band) => (
                <div
                  key={band.label}
                  className="rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3"
                >
                  <div style={{ color: band.color }} className="text-[14px] font-semibold">
                    {band.label}
                  </div>
                  <div className="mt-0.5 font-mono-tech text-[13px] text-[#A3A3A3]">
                    {band.min}–{band.max}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="border-t border-[#2C2C30] pt-4 text-[13px] text-[#A3A3A3]">
            <div className="font-semibold text-[#FFFFFF]">Safe Database Reset</div>
            <p className="mt-1">
              Run <code className="font-mono-tech text-[#FF2E2E]">python simulate_agent.py --reset</code>{' '}
              from <code className="font-mono-tech text-[#E5E7EB]">red-team-recon/</code> to clear
              persisted endpoint telemetry while preserving schema integrity.
            </p>
          </div>
        </div>
      </CollapsibleSection>
    </div>
  );
}
