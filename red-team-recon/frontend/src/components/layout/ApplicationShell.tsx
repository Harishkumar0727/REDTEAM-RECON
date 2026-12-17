import React, { useState } from 'react';
import { Outlet } from 'react-router-dom';
import { Sidebar } from '@/components/layout/Sidebar';
import { TopNavigation } from '@/components/layout/TopNavigation';
import { useWorkspace } from '@/app/useWorkspace';
import { useIngestionStatusPolling } from '@/hooks/useReconQueries';

export class WorkspaceErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { hasError: boolean; message: string }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error.message };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="m-6 rounded-[10px] border border-[#EF4444]/50 bg-[#151515] p-6 text-[#FFFFFF]">
          <h2 className="text-[20px] font-semibold text-[#EF4444]">
            Frontend View Rendering Error
          </h2>
          <p className="mt-2 font-mono-tech text-[14px] text-[#A3A3A3]">{this.state.message}</p>
          <button
            type="button"
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="mt-4 h-10 rounded-[8px] border border-[#2C2C30] bg-[#1C1C1C] px-4 text-[14px] font-medium text-[#FFFFFF] hover:border-[#FF2E2E]/60 hover:bg-[#242424]"
          >
            Recover Workspace
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

export function ApplicationShell() {
  const { assessmentId, preferences, updatePreferences } = useWorkspace();
  const [mobileOpen, setMobileOpen] = useState(false);

  // Continuously track backend ingestion revisions across all pages so simulator runs auto-refresh views.
  useIngestionStatusPolling(assessmentId);

  return (
    <div className="flex min-h-screen w-full bg-[#090909] text-[#FFFFFF]">
      <Sidebar
        collapsed={preferences.sidebarCollapsed}
        onToggleCollapse={() =>
          updatePreferences({ sidebarCollapsed: !preferences.sidebarCollapsed })
        }
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopNavigation onOpenMobileMenu={() => setMobileOpen(true)} />

        <main className="mx-auto w-full max-w-[1680px] min-w-0 flex-1 p-6 lg:p-8">
          <WorkspaceErrorBoundary>
            <Outlet />
          </WorkspaceErrorBoundary>
        </main>
      </div>
    </div>
  );
}
