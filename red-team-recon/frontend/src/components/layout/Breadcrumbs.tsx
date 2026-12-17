import React from 'react';
import { ChevronRight } from 'lucide-react';
import { Link, useLocation } from 'react-router-dom';

const ROUTE_LABELS: Record<string, string> = {
  '': 'Overview',
  assessments: 'Assessments',
  'data-sources': 'Data Sources',
  assets: 'Assets',
  'attack-surface': 'Attack Surface',
  vulnerabilities: 'Vulnerabilities',
  'threat-feeds': 'Threat Feeds',
  configurations: 'Configuration',
  risk: 'Risk Intelligence',
  'ai-assistant': 'AI Assistant',
  history: 'History',
  remediation: 'Remediation Queue',
  reports: 'Reports',
  agents: 'Agent Management',
  integrations: 'Integrations',
  admin: 'Enterprise Admin',
  'audit-logs': 'Audit Logs',
  settings: 'Settings',
};

export function Breadcrumbs() {
  const { pathname } = useLocation();
  const segments = pathname.split('/').filter(Boolean);

  return (
    <nav
      aria-label="Breadcrumb"
      className="flex min-w-0 items-center gap-2 overflow-hidden whitespace-nowrap text-[14px]"
    >
      <Link
        to="/"
        className="shrink-0 whitespace-nowrap font-semibold tracking-wide transition-opacity hover:opacity-90 lg:hidden"
      >
        <span className="text-[#FF2E2E]">RED TEAM</span>{' '}
        <span className="text-[#FFFFFF]">RECON</span>
      </Link>
      {segments.length === 0 ? (
        <>
          <ChevronRight className="h-4 w-4 shrink-0 text-[#858585] lg:hidden" />
          <span className="truncate font-semibold text-[#FFFFFF]">Overview</span>
        </>
      ) : (
        segments.map((seg, idx) => {
          const path = '/' + segments.slice(0, idx + 1).join('/');
          const isLast = idx === segments.length - 1;
          const label = ROUTE_LABELS[seg] ?? seg;
          return (
            <React.Fragment key={path}>
              {(idx > 0 || segments.length > 0) && (
                <ChevronRight
                  className={`h-4 w-4 shrink-0 text-[#858585] ${idx === 0 ? 'lg:hidden' : ''}`}
                />
              )}
              {isLast ? (
                <span className="truncate font-semibold text-[#FFFFFF]">{label}</span>
              ) : (
                <Link
                  to={path}
                  className="shrink-0 text-[#A3A3A3] transition-colors hover:text-[#FFFFFF]"
                >
                  {label}
                </Link>
              )}
            </React.Fragment>
          );
        })
      )}
    </nav>
  );
}
