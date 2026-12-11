import { useMemo, useState } from 'react';
import { zodResolver } from '@hookform/resolvers/zod';
import type { ColumnDef } from '@tanstack/react-table';
import { Archive, Edit3, Eye, Plus, Shield } from 'lucide-react';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { useWorkspace } from '@/app/useWorkspace';
import { DataTable } from '@/components/tables/DataTable';
import { DataSourceIndicator } from '@/components/security/SecurityIndicators';
import {
  ConfirmationDialog,
  DetailDrawer,
  ErrorState,
  FilterToolbar,
  LoadingSkeleton,
  PageHeader,
  SearchInput,
} from '@/components/security/SharedPrimitives';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input, NativeSelect, Textarea } from '@/components/ui/input';
import {
  useArchiveAssessmentMutation,
  useAssessmentsQuery,
  useCreateAssessmentMutation,
  useSegmentsQuery,
  useUpdateAssessmentMutation,
} from '@/hooks/useReconQueries';
import type { Assessment, DepartmentName, SegmentId } from '@/types/domain';

const ALL_DEPARTMENTS: DepartmentName[] = [
  'Software Development',
  'IT Infrastructure',
  'Security Operations',
  'Human Resources',
  'Finance',
  'Administration',
];

const assessmentSchema = z.object({
  name: z.string().min(4, 'Assessment name is required (min 4 chars)'),
  objective: z.string().min(10, 'Objective description is required'),
  status: z.enum(['Active', 'Scheduled', 'Completed', 'Archived']),
  startDate: z.string().min(1, 'Start date required'),
  endDate: z.string().min(1, 'End date required'),
  responsibleAnalyst: z.string().min(2, 'Responsible analyst required'),
  authorizedBoundary: z.string().min(4, 'Authorized IP/CIDR boundary required'),
  excludedNotes: z.string().optional(),
});

type AssessmentFormValues = z.infer<typeof assessmentSchema>;

export function AssessmentsPage() {
  const { setAssessmentId } = useWorkspace();
  const assessmentsQuery = useAssessmentsQuery();
  const segmentsQuery = useSegmentsQuery();
  const createMut = useCreateAssessmentMutation();
  const updateMut = useUpdateAssessmentMutation();
  const archiveMut = useArchiveAssessmentMutation();

  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [dialogMode, setDialogMode] = useState<'create' | 'edit' | null>(null);
  const [editingItem, setEditingItem] = useState<Assessment | null>(null);
  const [detailItem, setDetailItem] = useState<Assessment | null>(null);
  const [archiveTarget, setArchiveTarget] = useState<Assessment | null>(null);
  const [selectedDepts, setSelectedDepts] = useState<DepartmentName[]>(ALL_DEPARTMENTS);
  const [selectedSegs, setSelectedSegs] = useState<SegmentId[]>([
    'SEG-ENG-DEV',
    'SEG-CORP-WS',
    'SEG-INFRA-CORE',
    'SEG-SEC-OPS',
    'SEG-FIN-HR',
    'SEG-NET-MGMT',
  ]);

  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm<AssessmentFormValues>({
    resolver: zodResolver(assessmentSchema),
  });

  const openCreate = () => {
    setEditingItem(null);
    setSelectedDepts(ALL_DEPARTMENTS);
    setSelectedSegs((segmentsQuery.data?.data ?? []).map((s) => s.id) as SegmentId[]);
    reset({
      name: '',
      objective: '',
      status: 'Scheduled',
      startDate: '2026-12-10',
      endDate: '2026-12-24',
      responsibleAnalyst: 'M. Vance',
      authorizedBoundary: '192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737 Synthetic Enclave)',
      excludedNotes: 'Production billing systems excluded.',
    });
    setDialogMode('create');
  };

  const openEdit = (item: Assessment) => {
    setEditingItem(item);
    setSelectedDepts(item.scope.departments);
    setSelectedSegs(item.scope.segmentIds);
    reset({
      name: item.name,
      objective: item.objective,
      status: item.status,
      startDate: item.startDate,
      endDate: item.endDate,
      responsibleAnalyst: item.responsibleAnalyst,
      authorizedBoundary: item.scope.authorizedBoundary,
      excludedNotes: item.scope.excludedNotes,
    });
    setDialogMode('edit');
  };

  const onSubmit = async (values: AssessmentFormValues) => {
    const scope = {
      departments: selectedDepts,
      segmentIds: selectedSegs,
      includedAssetIds: editingItem?.scope.includedAssetIds ?? [],
      excludedNotes: values.excludedNotes ?? '',
      authorizedBoundary: values.authorizedBoundary,
    };

    if (dialogMode === 'create') {
      await createMut.mutateAsync({
        name: values.name,
        objective: values.objective,
        status: values.status,
        startDate: values.startDate,
        endDate: values.endDate,
        responsibleAnalyst: values.responsibleAnalyst,
        scope,
      });
    } else if (dialogMode === 'edit' && editingItem) {
      await updateMut.mutateAsync({
        id: editingItem.id,
        patch: {
          name: values.name,
          objective: values.objective,
          status: values.status,
          startDate: values.startDate,
          endDate: values.endDate,
          responsibleAnalyst: values.responsibleAnalyst,
          scope,
        },
      });
    }
    setDialogMode(null);
  };

  const assessments = useMemo(() => assessmentsQuery.data?.data ?? [], [assessmentsQuery.data]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return assessments.filter((a) => {
      if (statusFilter !== 'ALL' && a.status !== statusFilter) return false;
      if (!q) return true;
      return (
        a.id.toLowerCase().includes(q) ||
        a.name.toLowerCase().includes(q) ||
        a.responsibleAnalyst.toLowerCase().includes(q)
      );
    });
  }, [assessments, search, statusFilter]);

  const columns: ColumnDef<Assessment, unknown>[] = [
    {
      accessorKey: 'id',
      header: 'Assessment ID',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#D4D4D4]">{row.original.id}</span>
      ),
    },
    {
      accessorKey: 'name',
      header: 'Assessment Name',
      cell: ({ row }) => (
        <span className="font-medium text-[#F5F5F5]">{row.original.name}</span>
      ),
    },
    {
      id: 'scope',
      header: 'Authorized Scope',
      cell: ({ row }) => (
        <span className="text-[13px] text-[#A3A3A3]">
          {row.original.scope.segmentIds.length} segments · {row.original.scope.departments.length}{' '}
          departments
        </span>
      ),
    },
    {
      accessorKey: 'status',
      header: 'Status',
      cell: ({ row }) => {
        const s = row.original.status;
        const color =
          s === 'Active'
            ? '#22C55E'
            : s === 'Scheduled'
              ? '#FF6666'
              : s === 'Completed'
                ? '#A3A3A3'
                : '#858585';
        return (
          <span
            className="inline-flex rounded-[4px] border px-2 py-0.5 text-[12px] font-medium"
            style={{ borderColor: `${color}55`, backgroundColor: `${color}15`, color }}
          >
            {s}
          </span>
        );
      },
    },
    {
      accessorKey: 'startDate',
      header: 'Window',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[13px] text-[#A3A3A3]">
          {row.original.startDate} → {row.original.endDate}
        </span>
      ),
    },
    {
      id: 'snapshots',
      header: 'Snapshots',
      cell: ({ row }) => (
        <span className="font-mono-tech text-[14px] text-[#F5F5F5]">
          {row.original.snapshotIds.length}
        </span>
      ),
    },
    {
      accessorKey: 'responsibleAnalyst',
      header: 'Lead Analyst',
      cell: ({ row }) => (
        <span className="text-[14px] text-[#F5F5F5]">{row.original.responsibleAnalyst}</span>
      ),
    },
    {
      id: 'actions',
      header: 'Actions',
      enableSorting: false,
      cell: ({ row }) => (
        <div className="flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
          <Button
            size="icon"
            variant="ghost"
            onClick={() => setDetailItem(row.original)}
            title="Inspect assessment scope"
            aria-label={`Inspect ${row.original.id}`}
          >
            <Eye className="h-4 w-4" />
          </Button>
          <Button
            size="icon"
            variant="ghost"
            onClick={() => openEdit(row.original)}
            title="Edit assessment"
            aria-label={`Edit ${row.original.id}`}
          >
            <Edit3 className="h-4 w-4" />
          </Button>
          {row.original.status !== 'Archived' && (
            <Button
              size="icon"
              variant="ghost"
              onClick={() => setArchiveTarget(row.original)}
              title="Archive assessment"
              aria-label={`Archive ${row.original.id}`}
            >
              <Archive className="h-4 w-4 text-[#F59E0B]" />
            </Button>
          )}
        </div>
      ),
    },
  ];

  if (assessmentsQuery.isLoading) {
    return <LoadingSkeleton rows={5} />;
  }

  if (assessmentsQuery.isError) {
    return (
      <ErrorState
        title="Backend Unavailable"
        description={
          (assessmentsQuery.error as Error | undefined)?.message ??
          'Unable to load assessments from backend API.'
        }
        onRetry={() => void assessmentsQuery.refetch()}
      />
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Assessments"
        meta={<DataSourceIndicator compact label="SQLite Persisted" variant="success" />}
        actions={
          <Button variant="default" size="sm" onClick={openCreate}>
            <Plus className="h-4 w-4" />
            New Assessment
          </Button>
        }
      />

      <FilterToolbar>
        <SearchInput
          value={search}
          onChange={setSearch}
          placeholder="Search ID, assessment name, or analyst..."
          className="w-72"
        />
        <NativeSelect
          aria-label="Filter by status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="ALL">All Statuses</option>
          <option value="Active">Active</option>
          <option value="Scheduled">Scheduled</option>
          <option value="Completed">Completed</option>
          <option value="Archived">Archived</option>
        </NativeSelect>
      </FilterToolbar>

      <DataTable
        data={filtered}
        columns={columns}
        pageSize={10}
        initialColumnVisibility={{ scope: false, snapshots: false }}
        onRowClick={(row) => setDetailItem(row)}
      />

      <Dialog open={dialogMode !== null} onOpenChange={(open) => !open && setDialogMode(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {dialogMode === 'create'
                ? 'Create Assessment'
                : `Edit Assessment ${editingItem?.id}`}
            </DialogTitle>
            <DialogDescription>
              Scope definitions and authorized boundaries are persisted in the backend database.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleSubmit(onSubmit)} className="space-y-4 text-[14px]">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                  Assessment Name
                </label>
                <Input {...register('name')} placeholder="e.g. Q1 2027 Segmented Enclave Audit" />
                {errors.name && (
                  <p className="mt-1 text-[13px] text-[#EF4444]">{errors.name.message}</p>
                )}
              </div>
              <div>
                <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                  Status
                </label>
                <NativeSelect {...register('status')} className="w-full">
                  <option value="Active">Active</option>
                  <option value="Scheduled">Scheduled</option>
                  <option value="Completed">Completed</option>
                  <option value="Archived">Archived</option>
                </NativeSelect>
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                Objective
              </label>
              <Textarea {...register('objective')} rows={3} />
              {errors.objective && (
                <p className="mt-1 text-[13px] text-[#EF4444]">{errors.objective.message}</p>
              )}
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div>
                <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                  Start Date
                </label>
                <Input type="date" {...register('startDate')} />
              </div>
              <div>
                <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                  End Date
                </label>
                <Input type="date" {...register('endDate')} />
              </div>
              <div>
                <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                  Responsible Analyst
                </label>
                <Input {...register('responsibleAnalyst')} />
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-[14px] font-medium text-[#A3A3A3]">
                Authorized Scope Boundary
              </label>
              <Input {...register('authorizedBoundary')} />
            </div>

            <div className="grid grid-cols-1 gap-4 rounded-[8px] border border-[#303030] bg-[#111111] p-4 sm:grid-cols-2">
              <div>
                <p className="mb-2 text-[13px] font-semibold text-[#F5F5F5]">In-Scope Segments</p>
                <div className="space-y-2">
                  {(segmentsQuery.data?.data ?? []).map((seg) => (
                    <label
                      key={seg.id}
                      className="flex cursor-pointer items-center gap-2.5 text-[13px] text-[#A3A3A3]"
                    >
                      <input
                        type="checkbox"
                        checked={selectedSegs.includes(seg.id)}
                        onChange={(e) =>
                          setSelectedSegs((prev) =>
                            e.target.checked
                              ? [...prev, seg.id]
                              : prev.filter((id) => id !== seg.id),
                          )
                        }
                      />
                      <span className="font-mono-tech text-[#F5F5F5]">{seg.id}</span>
                      <span className="truncate">({seg.cidr})</span>
                    </label>
                  ))}
                </div>
              </div>
              <div>
                <p className="mb-2 text-[13px] font-semibold text-[#F5F5F5]">
                  In-Scope Departments
                </p>
                <div className="space-y-2">
                  {ALL_DEPARTMENTS.map((dept) => (
                    <label
                      key={dept}
                      className="flex cursor-pointer items-center gap-2.5 text-[13px] text-[#A3A3A3]"
                    >
                      <input
                        type="checkbox"
                        checked={selectedDepts.includes(dept)}
                        onChange={(e) =>
                          setSelectedDepts((prev) =>
                            e.target.checked ? [...prev, dept] : prev.filter((d) => d !== dept),
                          )
                        }
                      />
                      <span>{dept}</span>
                    </label>
                  ))}
                </div>
              </div>
            </div>

            <div className="flex justify-end gap-3 pt-2">
              <Button type="button" variant="secondary" onClick={() => setDialogMode(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="default">
                {dialogMode === 'create' ? 'Create Assessment' : 'Save Changes'}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>

      <DetailDrawer
        open={detailItem !== null}
        onClose={() => setDetailItem(null)}
        title={detailItem?.name ?? ''}
        subtitle={detailItem ? `${detailItem.id} · ${detailItem.responsibleAnalyst}` : ''}
        widthClass="max-w-[540px]"
        footer={
          detailItem && (
            <Button
              variant="secondary"
              className="w-full"
              onClick={() => {
                setAssessmentId(detailItem.id);
                setDetailItem(null);
              }}
            >
              Set as Active Workspace Assessment
            </Button>
          )
        }
      >
        {detailItem && (
          <div className="space-y-5 text-[14px]">
            <div className="rounded-[10px] border border-[#303030] bg-[#111111] p-4">
              <div className="mb-2 flex items-center gap-2 font-semibold text-[#F5F5F5]">
                <Shield className="h-4 w-4 text-[#EF4444]" />
                Objective & Window
              </div>
              <p className="leading-relaxed text-[#A3A3A3]">{detailItem.objective}</p>
              <div className="mt-3 grid grid-cols-2 gap-3 border-t border-[#303030] pt-3 text-[13px]">
                <div>
                  <span className="text-[#858585]">Start: </span>
                  <span className="font-mono-tech">{detailItem.startDate}</span>
                </div>
                <div>
                  <span className="text-[#858585]">End: </span>
                  <span className="font-mono-tech">{detailItem.endDate}</span>
                </div>
              </div>
            </div>

            <div className="space-y-3 rounded-[10px] border border-[#303030] bg-[#111111] p-4">
              <div className="font-semibold text-[#F5F5F5]">Authorized Scope Configuration</div>
              <div className="text-[13px]">
                <span className="text-[#858585]">Boundary: </span>
                <span className="font-mono-tech text-[#F5F5F5]">
                  {detailItem.scope.authorizedBoundary}
                </span>
              </div>
              <div className="text-[13px]">
                <span className="text-[#858585]">Excluded: </span>
                <span className="text-[#A3A3A3]">
                  {detailItem.scope.excludedNotes || 'None specified'}
                </span>
              </div>
              <div>
                <div className="mb-1.5 text-[13px] text-[#858585]">
                  Segments ({detailItem.scope.segmentIds.length})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {detailItem.scope.segmentIds.map((seg) => (
                    <span
                      key={seg}
                      className="rounded-[6px] border border-[#303030] bg-[#1C1C1C] px-2 py-1 font-mono-tech text-[12px]"
                    >
                      {seg}
                    </span>
                  ))}
                </div>
              </div>
              <div>
                <div className="mb-1.5 text-[13px] text-[#858585]">Departments</div>
                <div className="flex flex-wrap gap-1.5">
                  {detailItem.scope.departments.map((d) => (
                    <span
                      key={d}
                      className="rounded-[6px] border border-[#303030] bg-[#1C1C1C] px-2 py-1 text-[12px]"
                    >
                      {d}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </DetailDrawer>

      <ConfirmationDialog
        open={archiveTarget !== null}
        title={`Archive ${archiveTarget?.id}?`}
        description="Marks this assessment as Archived in the backend database."
        confirmLabel="Archive"
        destructive
        onCancel={() => setArchiveTarget(null)}
        onConfirm={() => {
          if (archiveTarget) {
            void archiveMut.mutateAsync(archiveTarget.id);
          }
          setArchiveTarget(null);
        }}
      />
    </div>
  );
}
