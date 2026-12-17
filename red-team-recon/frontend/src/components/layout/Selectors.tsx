import { NativeSelect } from '@/components/ui/input';
import { useWorkspace } from '@/app/useWorkspace';

export function AssessmentSelector({
  className,
  showLabel = true,
}: {
  className?: string;
  showLabel?: boolean;
}) {
  const { assessments, assessmentId, setAssessmentId } = useWorkspace();
  return (
    <label className="inline-flex items-center gap-2" title="Active Assessment">
      {showLabel && (
        <span className="text-[13px] font-medium text-[#858585]">Assessment</span>
      )}
      <NativeSelect
        aria-label="Select Assessment"
        value={assessmentId}
        onChange={(e) => setAssessmentId(e.target.value)}
        className={className ?? 'h-9 w-[168px] text-[13px]'}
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
  showLabel = true,
}: {
  value?: string;
  onChange?: (id: string) => void;
  label?: string;
  includeBaseline?: boolean;
  className?: string;
  showLabel?: boolean;
}) {
  const { snapshots, snapshotId, setSnapshotId } = useWorkspace();
  const activeValue = value ?? snapshotId;
  const handleChange = onChange ?? setSnapshotId;

  return (
    <label className="inline-flex items-center gap-2" title={`Active ${label}`}>
      {showLabel && <span className="text-[13px] font-medium text-[#858585]">{label}</span>}
      <NativeSelect
        aria-label={`Select ${label}`}
        value={activeValue}
        onChange={(e) => handleChange(e.target.value)}
        className={className ?? 'h-9 w-[190px] text-[13px]'}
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
