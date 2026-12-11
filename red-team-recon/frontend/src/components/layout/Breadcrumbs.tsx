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
  configurations: 'Configuration',
  risk: 'Risk Intelligence',
  'ai-assistant': 'AI Assistant',
  history: 'History',
  reports: 'Reports',
  agents: 'Agent Management',
  'audit-logs': 'Audit Logs',
  settings: 'Settings',
};

export function Breadcrumbs() {
  const { pathname } = useLocation();
  const segments = pathname.split('/').filter(Boolean);

  return (
    <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-2 text-[14px]">
      <Link
        to="/"
        className="shrink-0 font-semibold tracking-wide transition-opacity hover:opacity-90"
      >
        <span className="text-[#EF4444]">RED TEAM</span>{' '}
        <span className="text-[#F5F5F5]">RECON</span>
      </Link>
      {segments.length === 0 ? (
        <>
          <ChevronRight className="h-4 w-4 shrink-0 text-[#858585]" />
          <span className="truncate font-medium text-[#F5F5F5]">Overview</span>
        </>
      ) : (
        segments.map((seg, idx) => {
          const path = '/' + segments.slice(0, idx + 1).join('/');
          const isLast = idx === segments.length - 1;
          const label = ROUTE_LABELS[seg] ?? seg;
          return (
            <React.Fragment key={path}>
              <ChevronRight className="h-4 w-4 shrink-0 text-[#858585]" />
              {isLast ? (
                <span className="truncate font-medium text-[#F5F5F5]">{label}</span>
              ) : (
                <Link
                  to={path}
                  className="shrink-0 text-[#A3A3A3] transition-colors hover:text-[#F5F5F5]"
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
