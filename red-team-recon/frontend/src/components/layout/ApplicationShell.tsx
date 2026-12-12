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
        <div className="m-6 rounded-[10px] border border-[#EF4444]/50 bg-[#16171A] p-6 text-[#FFFFFF]">
          <h2 className="text-[20px] font-semibold text-[#EF4444]">
            Frontend View Rendering Error
          </h2>
          <p className="mt-2 font-mono-tech text-[14px] text-[#A6ACB8]">{this.state.message}</p>
          <button
            type="button"
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="mt-4 h-10 rounded-[8px] border border-[#2A2D33] bg-[#1D1F23] px-4 text-[14px] font-medium text-[#FFFFFF] hover:border-[#C6F432]/60 hover:bg-[#26292E]"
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
    <div className="flex min-h-screen w-full bg-[#0B0B0C] text-[#FFFFFF]">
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
