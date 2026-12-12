import React, { useState } from 'react';
import { Building2, Clock, Menu, Search, Sparkles, User } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { Breadcrumbs } from '@/components/layout/Breadcrumbs';
import { AssessmentSelector, SnapshotSelector } from '@/components/layout/Selectors';
import { DataSourceIndicator } from '@/components/security/SecurityIndicators';
import { useWorkspace } from '@/app/useWorkspace';
import { useHealthQuery, useIngestionStatusPolling } from '@/hooks/useReconQueries';
import { formatUtcTimestamp } from '@/utils/formatters';

export function TopNavigation({ onOpenMobileMenu }: { onOpenMobileMenu: () => void }) {
  const navigate = useNavigate();
  const { organizationName, assessmentId, currentSnapshot, globalSearch, setGlobalSearch, preferences } =
    useWorkspace();
  const [profileOpen, setProfileOpen] = useState(false);
  const healthQuery = useHealthQuery();
  const ingestionQuery = useIngestionStatusPolling(assessmentId);

  const backendUnavailable = healthQuery.isError || ingestionQuery.isError;
  const assetCount = ingestionQuery.data?.data?.assetCount ?? healthQuery.data?.data?.assetCount ?? 0;

  const realCount = healthQuery.data?.data?.realAssetCount ?? 0;
  const synthCount = healthQuery.data?.data?.syntheticAssetCount ?? assetCount;

  const statusPill = healthQuery.isLoading && !healthQuery.data
    ? { label: 'Connecting...', variant: 'info' as const, title: 'Checking local backend API' }
    : backendUnavailable
      ? {
          label: 'Backend Offline',
          variant: 'danger' as const,
          title: 'Cannot reach RED TEAM RECON backend API.',
        }
      : assetCount === 0
        ? {
            label: 'Awaiting Ingestion',
            variant: 'warning' as const,
            title: 'Backend connected (0 assets). Enroll an endpoint agent or run the simulator.',
          }
        : {
            label: `Live · ${assetCount} Asset${assetCount === 1 ? '' : 's'}`,
            variant: 'success' as const,
            title: `Backend connected — ${realCount} real endpoint(s), ${synthCount} synthetic endpoint(s)`,
          };

  const handleGlobalSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (globalSearch.trim()) {
      navigate('/assets');
    }
  };

  return (
    <header className="no-print sticky top-0 z-30 border-b border-[#2A2D33] bg-[#111214]">
      <div className="flex h-16 items-center justify-between gap-4 px-5 lg:px-7">
        {/* Left: Mobile toggle & Breadcrumbs */}
        <div className="flex min-w-0 items-center gap-3">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            aria-label="Open navigation menu"
            className="flex h-10 w-10 items-center justify-center rounded-[8px] text-[#A6ACB8] hover:bg-[#26292E] hover:text-[#FFFFFF] lg:hidden"
          >
            <Menu className="h-5 w-5" />
          </button>
          <Breadcrumbs />
        </div>

        {/* Right: Single-row concise global controls */}
        <div className="flex shrink-0 items-center gap-2">
          <div className="hidden items-center gap-2 2xl:flex">
            <AssessmentSelector />
          </div>
          <div className="hidden items-center gap-2 xl:flex">
            <SnapshotSelector />
          </div>

          {/* Global search */}
          <form onSubmit={handleGlobalSearchSubmit} className="relative hidden md:block">
            <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-[#7C828E]" />
            <input
              type="search"
              value={globalSearch}
              onChange={(e) => setGlobalSearch(e.target.value)}
              placeholder="Search assets..."
              aria-label="Global workspace search"
              className="h-10 w-44 rounded-[8px] border border-[#2A2D33] bg-[#0B0B0C] pl-9 pr-3 text-[14px] text-[#FFFFFF] placeholder:text-[#7C828E] focus:border-[#C6F432] focus:outline-none focus:ring-2 focus:ring-[#C6F432]/40 xl:w-48 2xl:w-60"
            />
          </form>

          {preferences.showSyntheticBanner && (
            <div className="hidden lg:block">
              <DataSourceIndicator
                label={statusPill.label}
                variant={statusPill.variant}
                title={statusPill.title}
                compact
              />
            </div>
          )}

          <button
            type="button"
            onClick={() => navigate('/ai-assistant')}
            aria-label="Open AI Assistant"
            title="AI Assistant"
            className="inline-flex h-10 items-center gap-1.5 rounded-[8px] border border-[#2A2D33] bg-[#16171A] px-2.5 text-[13px] font-medium text-[#FFFFFF] hover:border-[#C6F432]/70 hover:bg-[#26292E] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C6F432]"
          >
            <Sparkles className="h-4 w-4 text-[#C6F432]" />
            <span className="hidden xl:inline">AI</span>
          </button>

          {/* User Profile & Context Menu */}
          <div className="relative">
            <button
              type="button"
              onClick={() => setProfileOpen((o) => !o)}
              aria-label="Analyst profile and environment menu"
              className="inline-flex h-10 items-center gap-2 rounded-[8px] border border-[#2A2D33] bg-[#16171A] px-3 text-[14px] font-medium text-[#FFFFFF] hover:border-[#C6F432]/70 hover:bg-[#26292E] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C6F432]"
            >
              <User className="h-4 w-4 text-[#C6F432]" />
              <span className="hidden sm:inline">M. Vance</span>
            </button>
            {profileOpen && (
              <div
                className="absolute right-0 z-40 mt-2 w-80 rounded-[10px] border border-[#2A2D33] bg-[#1D1F23] p-4 text-[13px] shadow-xl"
                onMouseLeave={() => setProfileOpen(false)}
              >
                <div className="font-semibold text-[#FFFFFF]">M. Vance</div>
                <div className="text-[#A6ACB8]">Principal Red Team Lead</div>

                <div className="mt-3 space-y-2 border-t border-[#2A2D33] pt-3 text-[13px]">
                  <div className="flex items-center gap-2 text-[#A6ACB8]">
                    <Building2 className="h-4 w-4 text-[#7C828E]" />
                    <span>{organizationName}</span>
                  </div>
                  {currentSnapshot && (
                    <div className="flex items-center gap-2 font-mono-tech text-[12px] text-[#7C828E]">
                      <Clock className="h-4 w-4 shrink-0" />
                      <span>{formatUtcTimestamp(currentSnapshot.capturedAt)}</span>
                    </div>
                  )}
                  <div className="space-y-2 pt-1 2xl:hidden">
                    <AssessmentSelector className="w-full" />
                    <div className="xl:hidden">
                      <SnapshotSelector className="w-full" />
                    </div>
                  </div>
                </div>

                <div className="mt-3 border-t border-[#2A2D33] pt-2.5 text-[12px] text-[#7C828E]">
                  Status: {statusPill.label}
                </div>
                <div className="mt-3 flex gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setProfileOpen(false);
                      navigate('/settings');
                    }}
                    className="h-9 flex-1 rounded-[8px] border border-[#2A2D33] bg-[#16171A] px-3 text-[13px] font-medium text-[#FFFFFF] hover:border-[#C6F432]/70 hover:bg-[#26292E]"
                  >
                    Settings
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setProfileOpen(false);
                      navigate('/audit-logs');
                    }}
                    className="h-9 flex-1 rounded-[8px] border border-[#2A2D33] bg-[#16171A] px-3 text-[13px] font-medium text-[#FFFFFF] hover:border-[#C6F432]/70 hover:bg-[#26292E]"
                  >
                    Audit Logs
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </header>
  );
}
