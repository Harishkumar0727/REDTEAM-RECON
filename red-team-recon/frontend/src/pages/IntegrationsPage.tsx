import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiClient } from '@/services/api/client';
import { DataSourceIndicator } from '@/components/security/SecurityIndicators';
import { ErrorState, LoadingSkeleton, MetricPanel, PageHeader } from '@/components/security/SharedPrimitives';
import type { ApiResponse } from '@/types/domain';

interface ConnectorItem {
  id: string;
  connectorType: string;
  provider: string;
  name: string;
  endpointUrl: string;
  secretMasked: string;
  healthStatus: string;
  readOnly: boolean;
  lastSyncAt: string | null;
  lastError: string;
}

export function IntegrationsPage() {
  const qc = useQueryClient();
  const listQuery = useQuery({
    queryKey: ['integrations'],
    queryFn: ({ signal }) => apiClient.request<ApiResponse<ConnectorItem[]>>('/integrations', { signal }),
  });

  const [connType, setConnType] = useState<'siem' | 'itsm' | 'notification' | 'cloud'>('siem');
  const [provider, setProvider] = useState('wazuh');
  const [name, setName] = useState('Primary Wazuh SIEM');

  const createMut = useMutation({
    mutationFn: () =>
      apiClient.request('/integrations', {
        method: 'POST',
        body: {
          connectorType: connType,
          provider,
          name,
          endpointUrl: 'https://siem.internal.local',
          apiKeyOrSecret: 'demo-secret-key-9999',
        },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['integrations'] }),
  });

  const syncMut = useMutation({
    mutationFn: (id: string) =>
      apiClient.request(`/integrations/${id}/sync`, { method: 'POST', body: {} }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['integrations'] }),
  });

  if (listQuery.isLoading) return <LoadingSkeleton rows={6} />;
  if (listQuery.isError) {
    return (
      <ErrorState
        description={(listQuery.error as Error).message}
        onRetry={() => void listQuery.refetch()}
      />
    );
  }

  const connectors = listQuery.data?.data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Integration Center"
        meta={<DataSourceIndicator compact label="SIEM / ITSM / Cloud Read-Only" variant="info" />}
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
        <MetricPanel label="Registered Connectors" value={connectors.length} />
        <MetricPanel
          label="Healthy"
          value={connectors.filter((c) => c.healthStatus === 'Healthy').length}
          accentColor="#22C55E"
        />
        <MetricPanel
          label="Rate Limited"
          value={connectors.filter((c) => c.healthStatus === 'RateLimited').length}
          accentColor="#F59E0B"
        />
        <MetricPanel
          label="Read-Only Connectors"
          value={connectors.filter((c) => c.readOnly).length}
        />
      </div>

      <section className="flex flex-wrap items-center gap-3 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-4 text-[13px]">
        <select
          aria-label="Connector Type"
          value={connType}
          onChange={(e) => {
            const v = e.target.value as 'siem' | 'itsm' | 'notification' | 'cloud';
            setConnType(v);
            setProvider(v === 'siem' ? 'wazuh' : v === 'itsm' ? 'jira' : v === 'notification' ? 'slack' : 'aws');
          }}
          className="h-10 rounded-[8px] border border-[#2C2C30] bg-[#090909] px-3 py-1.5 text-[#FFFFFF] focus:border-[#FF2E2E] focus:outline-none"
        >
          <option value="siem">SIEM (Wazuh/Splunk/Elastic/Sentinel)</option>
          <option value="itsm">ITSM (Jira/ServiceNow)</option>
          <option value="notification">Notifications (Slack/Teams/Email)</option>
          <option value="cloud">Cloud Read-Only (AWS/Azure/GCP)</option>
        </select>
        <input
          type="text"
          value={provider}
          onChange={(e) => setProvider(e.target.value)}
          placeholder="Provider..."
          className="h-10 rounded-[8px] border border-[#2C2C30] bg-[#090909] px-3 py-1.5 text-[#FFFFFF] focus:border-[#FF2E2E] focus:outline-none"
        />
        <input
          type="text"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Connector display name..."
          className="h-10 w-60 rounded-[8px] border border-[#2C2C30] bg-[#090909] px-3 py-1.5 text-[#FFFFFF] focus:border-[#FF2E2E] focus:outline-none"
        />
        <button
          type="button"
          onClick={() => createMut.mutate()}
          disabled={createMut.isPending}
          className="h-10 rounded-[8px] bg-[#FF2E2E] px-4 font-semibold text-[#090909] hover:bg-[#FF5252] disabled:opacity-45"
        >
          Register Connector
        </button>
      </section>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {connectors.map((c) => (
          <div
            key={c.id}
            className="space-y-2 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-4 text-[13px]"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-[#FFFFFF]">{c.name}</span>
              <span
                className={`rounded border px-2 py-0.5 font-mono-tech text-[11px] ${
                  c.healthStatus === 'Healthy'
                    ? 'border-[#22C55E]/40 bg-[#22C55E]/10 text-[#4ADE80]'
                    : c.healthStatus === 'RateLimited'
                      ? 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]'
                      : 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]'
                }`}
              >
                {c.healthStatus}
              </span>
            </div>
            <div className="font-mono-tech text-[11px] text-[#858585]">
              {c.connectorType.toUpperCase()} / {c.provider} · Secret: {c.secretMasked} ·{' '}
              {c.readOnly ? 'Read-Only' : 'Dry-Run/Ticketing'}
            </div>
            <button
              type="button"
              onClick={() => syncMut.mutate(c.id)}
              className="rounded-[6px] border border-[#2C2C30] bg-[#1C1C1C] px-3 py-1.5 text-[12px] font-medium text-[#FFFFFF] hover:border-[#FF2E2E]/65 hover:bg-[#242424]"
            >
              Run Sync / Health Check
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
