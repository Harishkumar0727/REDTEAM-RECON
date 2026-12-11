import { NativeSelect } from '@/components/ui/input';
import { useWorkspace } from '@/app/useWorkspace';

export function AssessmentSelector({ className }: { className?: string }) {
  const { assessments, assessmentId, setAssessmentId } = useWorkspace();
  return (
    <label className="inline-flex items-center gap-2">
      <span className="hidden text-[13px] font-medium text-[#858585] 2xl:inline">Assessment</span>
      <NativeSelect
        aria-label="Select Assessment"
        value={assessmentId}
        onChange={(e) => setAssessmentId(e.target.value)}
        className={className ?? 'w-[162px] 2xl:w-[190px]'}
      >
        {assessments.length === 0 ? (
          <option value={assessmentId}>{assessmentId}</option>
        ) : (
          assessments.map((a) => (
            <option key={a.id} value={a.id}>
              {a.id}
            </option>
          ))
        )}
      </NativeSelect>
    </label>
  );
}

export function SnapshotSelector({
  value,
  onChange,
  label = 'Snapshot',
  includeBaseline = false,
  className,
}: {
  value?: string;
  onChange?: (id: string) => void;
  label?: string;
  includeBaseline?: boolean;
  className?: string;
}) {
  const { snapshots, snapshotId, setSnapshotId } = useWorkspace();
  const activeValue = value ?? snapshotId;
  const handleChange = onChange ?? setSnapshotId;

  return (
    <label className="inline-flex items-center gap-2">
      <span className="hidden text-[13px] font-medium text-[#858585] 2xl:inline">{label}</span>
      <NativeSelect
        aria-label={`Select ${label}`}
        value={activeValue}
        onChange={(e) => handleChange(e.target.value)}
        className={className ?? 'w-[225px] 2xl:w-[245px]'}
      >
        {snapshots.length === 0 ? (
          <option value={activeValue}>Current Snapshot (0)</option>
        ) : (
          snapshots.map((s) => (
            <option key={s.id} value={s.id}>
              {s.label} ({s.assetCount})
            </option>
          ))
        )}
        {includeBaseline && <option value="baseline">Initial Empty Baseline (0 assets)</option>}
      </NativeSelect>
    </label>
  );
}
