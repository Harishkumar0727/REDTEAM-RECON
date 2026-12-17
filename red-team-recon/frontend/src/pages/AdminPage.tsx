import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiClient } from '@/services/api/client';
import { DataSourceIndicator } from '@/components/security/SecurityIndicators';
import { ErrorState, LoadingSkeleton, MetricPanel, PageHeader } from '@/components/security/SharedPrimitives';
import type { ApiResponse } from '@/types/domain';

interface OrgItem {
  id: string;
  name: string;
  industry: string;
  domain: string;
}

interface UserItem {
  id: string;
  email: string;
  displayName: string;
  organizationId: string;
  role: string;
  mfaEnabled: boolean;
  authProvider: string;
}

interface JobItem {
  id: string;
  organizationId: string;
  jobType: string;
  status: string;
  attempts: number;
  createdBy: string;
  createdAt: string | null;
}

export function AdminPage() {
  const orgsQuery = useQuery({
    queryKey: ['admin-orgs'],
    queryFn: ({ signal }) => apiClient.request<ApiResponse<OrgItem[]>>('/orgs', { signal }),
  });
  const usersQuery = useQuery({
    queryKey: ['admin-users'],
    queryFn: ({ signal }) => apiClient.request<ApiResponse<UserItem[]>>('/users', { signal }),
  });
  const jobsQuery = useQuery({
    queryKey: ['admin-jobs'],
    queryFn: ({ signal }) => apiClient.request<ApiResponse<JobItem[]>>('/jobs', { signal }),
  });
  const [selectedRole, setSelectedRole] = useState('SecurityAnalyst');

  if (orgsQuery.isLoading || usersQuery.isLoading) return <LoadingSkeleton rows={6} />;
  if (orgsQuery.isError || usersQuery.isError) {
    return (
      <ErrorState
        description="Unable to load enterprise identity & tenancy directory."
        onRetry={() => {
          void orgsQuery.refetch();
          void usersQuery.refetch();
        }}
      />
    );
  }

  const orgs = orgsQuery.data?.data ?? [];
  const users = usersQuery.data?.data ?? [];
  const jobs = jobsQuery.data?.data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Enterprise Tenancy, RBAC & Jobs"
        meta={<DataSourceIndicator compact label="OIDC / MFA & Tenant Isolation" variant="info" />}
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <MetricPanel label="Organizations (Tenants)" value={orgs.length} />
        <MetricPanel label="Provisioned Identities" value={users.length} accentColor="#FF2E2E" />
        <MetricPanel label="Background Jobs" value={jobs.length} />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-3 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5">
          <h3 className="text-[16px] font-semibold text-[#FFFFFF]">Organizations (Tenants)</h3>
          {orgs.map((o) => (
            <div
              key={o.id}
              className="flex items-center justify-between rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3 text-[13px]"
            >
              <div>
                <div className="font-medium text-[#FFFFFF]">{o.name}</div>
                <div className="text-[12px] text-[#858585]">
                  {o.industry} · {o.domain}
                </div>
              </div>
              <span className="font-mono-tech text-[12px] text-[#A3A3A3]">{o.id}</span>
            </div>
          ))}
        </section>

        <section className="space-y-3 rounded-[10px] border border-[#2C2C30] bg-[#151515] p-5">
          <div className="flex items-center justify-between">
            <h3 className="text-[16px] font-semibold text-[#FFFFFF]">RBAC Directory</h3>
            <span className="font-mono-tech text-[11px] text-[#858585]">
              Filter Preview: {selectedRole}
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {['ALL', 'PlatformAdmin', 'OrgAdmin', 'SecurityAnalyst', 'AssetOwner', 'Auditor'].map(
              (r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => setSelectedRole(r)}
                  className={`rounded border px-2 py-0.5 text-[11px] ${
                    selectedRole === r
                      ? 'border-[#FF2E2E] bg-[#2D0E10] text-[#FF2E2E]'
                      : 'border-[#2C2C30] bg-[#111111] text-[#A3A3A3] hover:text-[#FFFFFF]'
                  }`}
                >
                  {r}
                </button>
              ),
            )}
          </div>
          {users
            .filter((u) => selectedRole === 'ALL' || u.role === selectedRole)
            .map((u) => (
              <div
                key={u.id}
                className="flex items-center justify-between rounded-[8px] border border-[#2C2C30] bg-[#111111] p-3 text-[13px]"
              >
                <div>
                  <div className="font-medium text-[#FFFFFF]">{u.displayName}</div>
                  <div className="font-mono-tech text-[11px] text-[#858585]">
                    {u.email} · {u.organizationId} · {u.mfaEnabled ? 'MFA Enabled' : 'MFA Off'}
                  </div>
                </div>
                <span className="rounded border border-[#2C2C30] bg-[#090909] px-2 py-0.5 font-mono-tech text-[11px] text-[#FF2E2E]">
                  {u.role}
                </span>
              </div>
            ))}
        </section>
      </div>
    </div>
  );
}
