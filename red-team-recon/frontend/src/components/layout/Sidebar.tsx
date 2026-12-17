import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  Database,
  FileSpreadsheet,
  Gauge,
  GitCompare,
  History,
  LayoutDashboard,
  ListChecks,
  Network,
  Plug,
  Rss,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Users,
} from 'lucide-react';
import { APP_IDENTITY } from '@/config/constants';
import { cn } from '@/utils/formatters';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/primitives';

interface NavGroup {
  label: string;
  items: Array<{
    to: string;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'WORKSPACE',
    items: [
      { to: '/', label: 'Overview', icon: LayoutDashboard },
      { to: '/assessments', label: 'Assessments', icon: Crosshair },
      { to: '/data-sources', label: 'Data Sources', icon: Database },
    ],
  },
  {
    label: 'RECONNAISSANCE',
    items: [
      { to: '/assets', label: 'Assets', icon: Server },
      { to: '/attack-surface', label: 'Attack Surface', icon: Network },
    ],
  },
  {
    label: 'INTELLIGENCE',
    items: [
      { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
      { to: '/threat-feeds', label: 'Threat Feeds', icon: Rss },
      { to: '/configurations', label: 'Configuration', icon: ShieldCheck },
      { to: '/risk', label: 'Risk Intelligence', icon: Gauge },
      { to: '/ai-assistant', label: 'AI Assistant', icon: Sparkles },
    ],
  },
  {
    label: 'ANALYSIS',
    items: [
      { to: '/history', label: 'History', icon: GitCompare },
      { to: '/remediation', label: 'Remediation Queue', icon: ListChecks },
      { to: '/reports', label: 'Reports', icon: FileSpreadsheet },
    ],
  },
  {
    label: 'ADMINISTRATION',
    items: [
      { to: '/agents', label: 'Agent Management', icon: Activity },
      { to: '/integrations', label: 'Integrations', icon: Plug },
      { to: '/admin', label: 'Enterprise Admin', icon: Users },
      { to: '/audit-logs', label: 'Audit Logs', icon: History },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
];

export function Sidebar({
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}: {
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}) {
  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}
      <aside
        className={cn(
          'fixed inset-y-0 left-0 z-50 flex flex-col border-r border-[#2C2C30] bg-[#111111] transition-all duration-150 lg:sticky lg:top-0 lg:h-screen lg:shrink-0',
          collapsed ? 'w-[68px]' : 'w-[276px]',
          mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0',
        )}
      >
        {/* Brand Header */}
        <div className="flex h-16 shrink-0 items-center justify-between border-b border-[#2C2C30] px-3.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] border border-[#FF2E2E]/60 bg-[#240B0D] shadow-[0_0_16px_rgba(255,46,46,0.20)]">
              <Shield className="h-4 w-4 text-[#FF2E2E]" />
            </div>
            {!collapsed && (
              <div className="min-w-0">
                <div className="text-[14px] font-bold tracking-wide">
                  <span className="text-[#FF2E2E]">RED TEAM</span>{' '}
                  <span className="text-[#FFFFFF]">RECON</span>
                </div>
                <div className="whitespace-nowrap text-[11px] text-[#858585]">
                  {APP_IDENTITY.tagline}
                </div>
              </div>
            )}
          </div>
          {!collapsed && (
            <button
              type="button"
              onClick={onToggleCollapse}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              className="hidden h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-[#A3A3A3] hover:bg-[#242424] hover:text-[#FFFFFF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FF2E2E] lg:inline-flex"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
          )}
        </div>

        {/* Expand button when collapsed */}
        {collapsed && (
          <div className="hidden justify-center border-b border-[#2C2C30] py-2 lg:flex">
            <Tooltip>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={onToggleCollapse}
                  aria-label="Expand sidebar"
                  className="flex h-9 w-9 items-center justify-center rounded-[6px] text-[#A3A3A3] hover:bg-[#242424] hover:text-[#FFFFFF] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FF2E2E]"
                >
                  <ChevronRight className="h-4 w-4" />
                </button>
              </TooltipTrigger>
              <TooltipContent side="right">Expand sidebar</TooltipContent>
            </Tooltip>
          </div>
        )}

        {/* Independently scrollable navigation groups */}
        <nav className="flex-1 overflow-y-auto px-3 py-2.5" aria-label="Primary Navigation">
          <div className="space-y-3">
            {NAV_GROUPS.map((group) => (
              <div key={group.label}>
                {!collapsed && (
                  <div className="mb-1 px-3 text-[12px] font-semibold tracking-wider text-[#858585]">
                    {group.label}
                  </div>
                )}
                <ul className="space-y-0.5">
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const linkNode = (
                      <NavLink
                        to={item.to}
                        end={item.to === '/'}
                        onClick={onCloseMobile}
                        className={({ isActive }) =>
                          cn(
                            'group flex h-[38px] items-center gap-3 rounded-[6px] px-3 text-[14px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FF2E2E]',
                            collapsed && 'justify-center px-0',
                            isActive
                              ? 'border-l-[3px] border-[#FF2E2E] bg-gradient-to-r from-[#2D0E10] via-[#240B0D]/75 to-transparent text-[#FFFFFF]'
                              : 'border-l-[3px] border-transparent text-[#A3A3A3] hover:bg-[#242424]/80 hover:text-[#FFFFFF]',
                          )
                        }
                      >
                        {({ isActive }) => (
                          <>
                            <Icon
                              className={cn(
                                'h-[18px] w-[18px] shrink-0 transition-colors',
                                isActive
                                  ? 'text-[#FF2E2E]'
                                  : 'text-[#858585] group-hover:text-[#FFFFFF]',
                              )}
                            />
                            {!collapsed && <span className="truncate">{item.label}</span>}
                          </>
                        )}
                      </NavLink>
                    );

                    return (
                      <li key={item.to}>
                        {collapsed ? (
                          <Tooltip>
                            <TooltipTrigger asChild>{linkNode}</TooltipTrigger>
                            <TooltipContent side="right">{item.label}</TooltipContent>
                          </Tooltip>
                        ) : (
                          linkNode
                        )}
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </div>
        </nav>

        {/* Bottom Environment Indicator */}
        {!collapsed && (
          <div className="shrink-0 border-t border-[#2C2C30] px-4 py-2 text-[12px] text-[#858585]">
            <span className="inline-flex items-center gap-1.5 font-semibold text-[#22C55E]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#22C55E]" />
              Live Backend
            </span>{' '}
            · Endpoint Telemetry
          </div>
        )}
      </aside>
    </>
  );
}
