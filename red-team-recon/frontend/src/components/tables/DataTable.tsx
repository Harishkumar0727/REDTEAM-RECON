import React, { useState } from 'react';
import {
  flexRender,
  getCoreRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type RowSelectionState,
  type SortingState,
  type VisibilityState,
} from '@tanstack/react-table';
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Columns3 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { NativeSelect } from '@/components/ui/input';
import { useWorkspace, type TableDensity } from '@/app/useWorkspace';
import { cn } from '@/utils/formatters';

interface DataTableProps<TData> {
  data: TData[];
  columns: ColumnDef<TData, unknown>[];
  pageSize?: number;
  enableRowSelection?: boolean;
  enableColumnVisibility?: boolean;
  initialColumnVisibility?: VisibilityState;
  onRowClick?: (row: TData) => void;
  getRowId?: (row: TData, index: number) => string;
  emptyMessage?: string;
  toolbarExtra?: (selectedRows: TData[]) => React.ReactNode;
}

export function DataTable<TData>({
  data,
  columns,
  pageSize = 12,
  enableRowSelection = false,
  enableColumnVisibility = true,
  initialColumnVisibility = {},
  onRowClick,
  getRowId,
  emptyMessage = 'No matching records in the current snapshot.',
  toolbarExtra,
}: DataTableProps<TData>) {
  const { preferences, updatePreferences } = useWorkspace();
  const [sorting, setSorting] = useState<SortingState>([]);
  const [columnVisibility, setColumnVisibility] =
    useState<VisibilityState>(initialColumnVisibility);
  const [rowSelection, setRowSelection] = useState<RowSelectionState>({});
  const [colsOpen, setColsOpen] = useState(false);

  const table = useReactTable({
    data,
    columns,
    getRowId,
    state: {
      sorting,
      columnVisibility,
      rowSelection,
    },
    initialState: {
      pagination: { pageSize },
    },
    enableRowSelection,
    onSortingChange: setSorting,
    onColumnVisibilityChange: setColumnVisibility,
    onRowSelectionChange: setRowSelection,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
  });

  const selectedRows = table.getSelectedRowModel().rows.map((r) => r.original);
  const density = preferences.tableDensity;
  const cellPad =
    density === 'comfortable'
      ? 'px-3.5 py-4'
      : density === 'compact'
        ? 'px-2.5 py-2'
        : 'px-3 py-3';

  return (
    <div className="overflow-hidden rounded-[10px] border border-[#303030] bg-[#151515]">
      {(enableColumnVisibility || toolbarExtra) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#303030] px-4 py-3">
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-[13px] font-medium text-[#A3A3A3] tabular-nums">
              {data.length} record{data.length === 1 ? '' : 's'}
            </span>
            {enableRowSelection && selectedRows.length > 0 && (
              <span className="rounded-[6px] border border-[#DC2626]/50 bg-[#361010] px-2.5 py-1 text-[13px] font-medium text-[#FF6666]">
                {selectedRows.length} selected
              </span>
            )}
            {toolbarExtra?.(selectedRows)}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <label className="inline-flex items-center gap-2 text-[13px] text-[#858585]">
              <span className="hidden sm:inline">Density</span>
              <NativeSelect
                aria-label="Table row density"
                value={density}
                onChange={(e) =>
                  updatePreferences({ tableDensity: e.target.value as TableDensity })
                }
                className="h-9 text-[13px]"
              >
                <option value="comfortable">Comfortable</option>
                <option value="standard">Standard</option>
                <option value="compact">Compact</option>
              </NativeSelect>
            </label>

            {enableColumnVisibility && (
              <div className="relative">
                <Button size="sm" variant="outline" onClick={() => setColsOpen((o) => !o)}>
                  <Columns3 className="h-4 w-4" />
                  Columns
                </Button>
                {colsOpen && (
                  <div
                    className="absolute right-0 z-30 mt-2 max-h-72 w-56 overflow-y-auto rounded-[8px] border border-[#303030] bg-[#1C1C1C] p-3 shadow-xl"
                    onMouseLeave={() => setColsOpen(false)}
                  >
                    <p className="mb-2 text-[12px] font-semibold text-[#858585]">Toggle Columns</p>
                    {table
                      .getAllLeafColumns()
                      .filter((col) => col.getCanHide())
                      .map((column) => (
                        <label
                          key={column.id}
                          className="flex cursor-pointer items-center gap-2.5 rounded px-2 py-1.5 text-[13px] text-[#F5F5F5] hover:bg-[#242424]"
                        >
                          <input
                            type="checkbox"
                            checked={column.getIsVisible()}
                            onChange={column.getToggleVisibilityHandler()}
                          />
                          <span className="truncate">
                            {typeof column.columnDef.header === 'string'
                              ? column.columnDef.header
                              : column.id}
                          </span>
                        </label>
                      ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      <div className="w-full overflow-x-auto">
        <table className="w-full border-collapse text-left">
          <thead className="sticky top-0 z-10 border-b border-[#303030] bg-[#1C1C1C] text-[13px] font-semibold text-[#A3A3A3]">
            {table.getHeaderGroups().map((headerGroup) => (
              <tr key={headerGroup.id}>
                {headerGroup.headers.map((header) => {
                  const canSort = header.column.getCanSort();
                  const sorted = header.column.getIsSorted();
                  return (
                    <th
                      key={header.id}
                      className={cn(
                        'whitespace-nowrap',
                        cellPad,
                        canSort && 'cursor-pointer select-none hover:text-[#F5F5F5]',
                      )}
                      onClick={canSort ? header.column.getToggleSortingHandler() : undefined}
                    >
                      <div className="inline-flex items-center gap-1.5">
                        {header.isPlaceholder
                          ? null
                          : flexRender(header.column.columnDef.header, header.getContext())}
                        {canSort && (
                          <span className="text-[#858585]">
                            {sorted === 'asc' ? (
                              <ArrowUp className="h-3.5 w-3.5 text-[#EF4444]" />
                            ) : sorted === 'desc' ? (
                              <ArrowDown className="h-3.5 w-3.5 text-[#EF4444]" />
                            ) : (
                              <ArrowUpDown className="h-3.5 w-3.5 opacity-60" />
                            )}
                          </span>
                        )}
                      </div>
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody className="divide-y divide-[#242424] text-[14px] text-[#F5F5F5]">
            {table.getRowModel().rows.length === 0 ? (
              <tr>
                <td
                  colSpan={table.getVisibleLeafColumns().length}
                  className="px-6 py-10 text-center text-[14px] text-[#858585]"
                >
                  {emptyMessage}
                </td>
              </tr>
            ) : (
              table.getRowModel().rows.map((row) => (
                <tr
                  key={row.id}
                  onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                  className={cn(
                    'transition-colors hover:bg-[#242424]',
                    onRowClick && 'cursor-pointer',
                    row.getIsSelected() && 'bg-[#361010]',
                  )}
                >
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id} className={cn('align-middle', cellPad)}>
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#303030] px-4 py-3 text-[13px] text-[#A3A3A3]">
        <span className="tabular-nums">
          Page {table.getState().pagination.pageIndex + 1} of {Math.max(table.getPageCount(), 1)}
        </span>
        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() => table.previousPage()}
            disabled={!table.getCanPreviousPage()}
          >
            <ChevronLeft className="h-4 w-4" />
            Previous
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() => table.nextPage()}
            disabled={!table.getCanNextPage()}
          >
            Next
            <ChevronRight className="h-4 w-4" />
          </Button>
        </div>
      </div>
    </div>
  );
}
