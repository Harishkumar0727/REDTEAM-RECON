import React, { useEffect, useMemo, useState } from 'react';
import { WorkspaceContext, type WorkspacePreferences } from '@/app/useWorkspace';
import { reconService } from '@/services/reconService';
import { useAssessmentsQuery, useSnapshotsQuery } from '@/hooks/useReconQueries';

const PREFS_STORAGE_KEY = 'rtr.workspace.preferences.v3';

const DEFAULT_PREFS: WorkspacePreferences = {
  tableDensity: 'standard',
  sidebarCollapsed: false,
  defaultAssessmentId: '',
  defaultSnapshotId: 'current',
  showSyntheticBanner: true,
  showTechnicalTooltips: true,
  futureApiUrlPreview: 'http://127.0.0.1:8000/api/v1',
};

function loadPrefs(): WorkspacePreferences {
  try {
    const raw = localStorage.getItem(PREFS_STORAGE_KEY);
    if (!raw) return DEFAULT_PREFS;
    return { ...DEFAULT_PREFS, ...(JSON.parse(raw) as Partial<WorkspacePreferences>) };
  } catch {
    return DEFAULT_PREFS;
  }
}

export function WorkspaceProvider({ children }: { children: React.ReactNode }) {
  const [preferences, setPreferences] = useState<WorkspacePreferences>(loadPrefs);
  const [assessmentId, setAssessmentIdState] = useState<string>(preferences.defaultAssessmentId);
  const [snapshotId, setSnapshotIdState] = useState<string>(preferences.defaultSnapshotId || 'current');
  const [globalSearch, setGlobalSearch] = useState('');

  const { data: assessmentsResp } = useAssessmentsQuery();
  const assessments = useMemo(() => assessmentsResp?.data ?? [], [assessmentsResp]);

  // Synchronize selected assessmentId with backend list; clear stale invalid selections
  useEffect(() => {
    if (assessments.length === 0) return;
    const isValid = assessments.some((a) => a.id === assessmentId);
    if (!assessmentId || !isValid) {
      const preferred =
        assessments.find((a) => a.status === 'Active')?.id ?? assessments[0]!.id;
      setAssessmentIdState(preferred);
    }
  }, [assessments, assessmentId]);

  const effectiveAssessmentId = useMemo(() => {
    if (assessments.length === 0) return assessmentId;
    if (assessments.some((a) => a.id === assessmentId)) return assessmentId;
    return assessments.find((a) => a.status === 'Active')?.id ?? assessments[0]!.id;
  }, [assessments, assessmentId]);

  const { data: snapshotsResp } = useSnapshotsQuery(effectiveAssessmentId);
  const snapshots = useMemo(() => snapshotsResp?.data ?? [], [snapshotsResp]);

  // Synchronize selected snapshotId strictly within the selected assessment's snapshots
  useEffect(() => {
    if (snapshots.length === 0) return;
    const isValid = snapshots.some((s) => s.id === snapshotId);
    if (!snapshotId || !isValid) {
      setSnapshotIdState(snapshots[0]!.id);
    }
  }, [snapshots, snapshotId]);

  const effectiveSnapshotId = useMemo(() => {
    if (snapshots.length === 0) return snapshotId || 'current';
    return snapshots.some((s) => s.id === snapshotId) ? snapshotId : snapshots[0]!.id;
  }, [snapshots, snapshotId]);

  const updatePreferences = (patch: Partial<WorkspacePreferences>) => {
    setPreferences((prev) => {
      const next = { ...prev, ...patch };
      try {
        localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  };

  const resetPreferences = () => {
    setPreferences(DEFAULT_PREFS);
    try {
      localStorage.removeItem(PREFS_STORAGE_KEY);
    } catch {
      // Ignore
    }
  };

  const setAssessmentId = (id: string) => {
    setAssessmentIdState(id);
    setSnapshotIdState('current');
    void reconService.recordAuditEvent(
      'ASSESSMENT_SELECTED',
      id,
      `Switched active workspace assessment to ${id}.`,
    );
  };

  const setSnapshotId = (id: string) => {
    setSnapshotIdState(id);
  };

  const currentAssessment = assessments.find((a) => a.id === effectiveAssessmentId);
  const currentSnapshot = snapshots.find((s) => s.id === effectiveSnapshotId);

  return (
    <WorkspaceContext.Provider
      value={{
        organizationName: 'NEXORA TECHNOLOGIES',
        assessmentId: effectiveAssessmentId,
        snapshotId: effectiveSnapshotId,
        assessments,
        snapshots,
        currentAssessment,
        currentSnapshot,
        globalSearch,
        setGlobalSearch,
        setAssessmentId,
        setSnapshotId,
        preferences,
        updatePreferences,
        resetPreferences,
      }}
    >
      {children}
    </WorkspaceContext.Provider>
  );
}
