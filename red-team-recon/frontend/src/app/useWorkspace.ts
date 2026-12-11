import { createContext, useContext } from 'react';
import type { Assessment, SnapshotSummary } from '@/types/domain';

export type TableDensity = 'comfortable' | 'standard' | 'compact';

export interface WorkspacePreferences {
  tableDensity: TableDensity;
  sidebarCollapsed: boolean;
  defaultAssessmentId: string;
  defaultSnapshotId: string;
  showSyntheticBanner: boolean;
  showTechnicalTooltips: boolean;
  futureApiUrlPreview: string;
}

export interface WorkspaceContextValue {
  organizationName: string;
  assessmentId: string;
  snapshotId: string;
  assessments: Assessment[];
  snapshots: SnapshotSummary[];
  currentAssessment: Assessment | undefined;
  currentSnapshot: SnapshotSummary | undefined;
  globalSearch: string;
  setGlobalSearch: (value: string) => void;
  setAssessmentId: (id: string) => void;
  setSnapshotId: (id: string) => void;
  preferences: WorkspacePreferences;
  updatePreferences: (patch: Partial<WorkspacePreferences>) => void;
  resetPreferences: () => void;
}

export const WorkspaceContext = createContext<WorkspaceContextValue | null>(null);

export function useWorkspace(): WorkspaceContextValue {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) {
    throw new Error('useWorkspace must be used inside WorkspaceProvider');
  }
  return ctx;
}
