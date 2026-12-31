import type { ComponentChildren, JSX } from "preact";
import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { ArrowDown, ArrowUp, ArrowUpDown, Check, ChevronLeft, ChevronRight, Copy, Search, X } from "lucide-preact";
import { tr } from "./language";

export type DataTableColumn<T> = {
  key: string;
  label: string;
  group?: string;
  render?: (row: T, index: number) => ComponentChildren;
  sortValue?: (row: T) => string | number | boolean | null | undefined;
  copyValue?: (row: T) => string | null | undefined;
  sortable?: boolean;
  align?: "left" | "right" | "center";
  className?: string;
  headerClassName?: string;
  headerClass?: string;
  width?: string;
};

export type DataTableProps<T> = {
  rows: readonly T[];
  columns: readonly DataTableColumn<T>[];
  rowKey?: (row: T, index: number) => string | number;
  rowClassName?: (row: T, index: number) => string;
  searchKeys?: readonly (keyof T | ((row: T) => string))[];
  filterFn?: (row: T, query: string) => boolean;
  searchPlaceholder?: string;
  initialQuery?: string;
  searchable?: boolean;
  pageSizeOptions?: readonly number[];
  defaultPageSize?: number;
  defaultSortKey?: string;
  defaultSortDir?: "asc" | "desc";
  selectable?: boolean;
  isRowSelectable?: (row: T) => boolean;
  bulkActions?: ComponentChildren | ((selectedRows: T[], clearSelection: () => void) => ComponentChildren);
  toolbarLeft?: ComponentChildren;
  toolbar?: ComponentChildren;
  footerBar?: ComponentChildren;
  compact?: boolean;
  emptyText?: string;
  empty?: ComponentChildren;
  onRowClick?: (row: T) => void;
  className?: string;
};

type HeaderGroupCell = {
  key: string;
  label: string | null;
  colSpan: number;
};

function defaultCellValue<T>(row: T, key: string): unknown {
  if (row && typeof row === "object" && key in row) {
    return (row as Record<string, unknown>)[key];
  }
  return "";
}

function compareValues(a: unknown, b: unknown): number {
  if (a === b) return 0;
  if (a == null || a === "") return 1;
  if (b == null || b === "") return -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  if (typeof a === "boolean" && typeof b === "boolean") return Number(a) - Number(b);
  const numA = typeof a === "number" ? a : Number(a);
  const numB = typeof b === "number" ? b : Number(b);
  if (Number.isFinite(numA) && Number.isFinite(numB) && String(a).trim() !== "" && String(b).trim() !== "") {
    return numA - numB;
  }
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
}

async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.className = "sr-only";
    area.setAttribute("readonly", "");
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    document.body.removeChild(area);
    return true;
  } catch {
    return false;
  }
}

export function DataTable<T>({
  rows,
  columns,
  rowKey,
  rowClassName,
  searchKeys,
  filterFn,
  searchPlaceholder,
  initialQuery = "",
  searchable,
  pageSizeOptions = [25, 50, 100],
  defaultPageSize = 25,
  defaultSortKey = "",
  defaultSortDir = "asc",
  selectable = false,
  isRowSelectable,
  bulkActions,
  toolbarLeft,
  toolbar,
  footerBar,
  compact = true,
  emptyText,
  empty,
  onRowClick,
  className = "",
}: DataTableProps<T>) {
  const [query, setQuery] = useState(initialQuery);
  useEffect(() => setQuery(initialQuery), [initialQuery]);
  const [sortKey, setSortKey] = useState(defaultSortKey);
  const [sortDir, setSortDir] = useState<"asc" | "desc">(defaultSortDir);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(
    pageSizeOptions.includes(defaultPageSize) ? defaultPageSize : (pageSizeOptions[0] ?? 25),
  );
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [copiedCellKey, setCopiedCellKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const showSearch = searchable ?? Boolean((searchKeys && searchKeys.length > 0) || filterFn);

  const keyFor = (row: T, idx: number): string => {
    if (rowKey) return String(rowKey(row, idx));
    return String(idx);
  };

  const hasGroupedHeaders = useMemo(
    () => columns.some(col => Boolean(col.group && col.group.trim())),
    [columns],
  );

  const headerGroups = useMemo<HeaderGroupCell[]>(() => {
    if (!hasGroupedHeaders) return [];
    const cells: HeaderGroupCell[] = [];
    for (let i = 0; i < columns.length; i++) {
      const grp = columns[i].group?.trim() || null;
      if (!grp) {
        cells.push({ key: `ungrouped:${i}:${columns[i].key}`, label: null, colSpan: 1 });
        continue;
      }
      const prev = cells[cells.length - 1];
      if (prev && prev.label === grp) {
        prev.colSpan += 1;
      } else {
        cells.push({ key: `group:${i}:${grp}`, label: grp, colSpan: 1 });
      }
    }
    return cells;
  }, [columns, hasGroupedHeaders]);

  const indexedRows = useMemo(
    () => rows.map((row, idx) => ({ row, idx, key: keyFor(row, idx) })),
    [rows, rowKey],
  );

  const filteredRows = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) return indexedRows;
    return indexedRows.filter(({ row }) => {
      if (filterFn) return filterFn(row, trimmed);
      if (searchKeys && searchKeys.length > 0) {
        return searchKeys.some(extractor => {
          const val = typeof extractor === "function"
            ? extractor(row)
            : (row && typeof row === "object" ? (row as Record<string, unknown>)[String(extractor)] : "");
          return val != null && String(val).toLowerCase().includes(trimmed);
        });
      }
      return columns.some(col => {
        const val = col.sortValue ? col.sortValue(row) : defaultCellValue(row, col.key);
        return val != null && String(val).toLowerCase().includes(trimmed);
      });
    });
  }, [indexedRows, query, filterFn, searchKeys, columns]);

  const sortedRows = useMemo(() => {
    if (!sortKey) return filteredRows;
    const col = columns.find(c => c.key === sortKey);
    if (!col) return filteredRows;
    const dir = sortDir === "asc" ? 1 : -1;
    return [...filteredRows].sort((a, b) => {
      const va = col.sortValue ? col.sortValue(a.row) : defaultCellValue(a.row, col.key);
      const vb = col.sortValue ? col.sortValue(b.row) : defaultCellValue(b.row, col.key);
      return compareValues(va, vb) * dir;
    });
  }, [filteredRows, sortKey, sortDir, columns]);

  const total = sortedRows.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(page, totalPages);
  const startIdx = total === 0 ? 0 : (safePage - 1) * pageSize;
  const endIdx = Math.min(total, startIdx + pageSize);

  const pageRows = useMemo(
    () => sortedRows.slice(startIdx, endIdx),
    [sortedRows, startIdx, endIdx],
  );

  const selectedRowObjects = useMemo(() => {
    if (!selectable || selectedKeys.size === 0) return [];
    return indexedRows.filter(item => selectedKeys.has(item.key)).map(item => item.row);
  }, [selectable, selectedKeys, indexedRows]);

  const selectablePageRows = isRowSelectable ? pageRows.filter(item => isRowSelectable(item.row)) : pageRows;
  const pageAllSelected = selectable && selectablePageRows.length > 0 && selectablePageRows.every(item => selectedKeys.has(item.key));
  const pageSomeSelected = selectable && selectablePageRows.some(item => selectedKeys.has(item.key)) && !pageAllSelected;

  function toggleSort(col: DataTableColumn<T>) {
    if (col.sortable === false) return;
    if (sortKey === col.key) {
      setSortDir(prev => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(col.key);
      setSortDir("asc");
    }
    setPage(1);
  }

  function toggleSelectAllPage() {
    setSelectedKeys(prev => {
      const next = new Set(prev);
      if (pageAllSelected) {
        for (const item of selectablePageRows) next.delete(item.key);
      } else {
        for (const item of selectablePageRows) next.add(item.key);
      }
      return next;
    });
  }

  function toggleSelectRow(key: string) {
    setSelectedKeys(prev => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function clearSelection() {
    setSelectedKeys(new Set());
  }

  async function handleCellCopy(cellId: string, text: string) {
    const ok = await copyTextToClipboard(text);
    if (ok && mountedRef.current) {
      setCopiedCellKey(cellId);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setCopiedCellKey(null);
      }, 1200);
    }
  }

  const showTopBar = showSearch || Boolean(toolbarLeft) || Boolean(toolbar) || (selectable && selectedRowObjects.length > 0);
  const rootClass = ["data-table", compact ? "data-table-compact" : "", className].filter(Boolean).join(" ");

  return (
    <div class={rootClass} data-compact={compact ? "true" : "false"}>
      {showTopBar && (
        <div class="data-table-toolbar">
          <div class="data-table-toolbar-left">
            {toolbarLeft}
            {showSearch && (
              <div class="data-table-search">
                <Search size={14} aria-hidden="true" class="data-table-search-icon" />
                <input
                  type="search"
                  class="data-table-search-input"
                  value={query}
                  aria-label={searchPlaceholder ? tr(searchPlaceholder) : tr("Search table")}
                  placeholder={searchPlaceholder ? tr(searchPlaceholder) : tr("Search...")}
                  onInput={e => {
                    setQuery((e.currentTarget as HTMLInputElement).value);
                    setPage(1);
                  }}
                />
                {query && (
                  <button
                    type="button"
                    class="data-table-search-clear"
                    aria-label={tr("Clear search")}
                    onClick={() => { setQuery(""); setPage(1); }}
                  >
                    <X size={13} aria-hidden="true" />
                  </button>
                )}
              </div>
            )}

            {selectable && selectedRowObjects.length > 0 && (
              <div class="data-table-bulk">
                <span>{selectedRowObjects.length} {tr("selected")}</span>
                {typeof bulkActions === "function" ? bulkActions(selectedRowObjects, clearSelection) : bulkActions}
                <button
                  type="button"
                  class="button sm data-table-bulk-clear"
                  onClick={clearSelection}
                >
                  {tr("Clear")}
                </button>
              </div>
            )}
          </div>

          {toolbar && (
            <div class="data-table-toolbar-right">
              {toolbar}
            </div>
          )}
        </div>
      )}

      {pageRows.length === 0 ? (
        empty ?? (
          <p class="empty">
            {query.trim()
              ? tr("No rows match your search.")
              : (emptyText ? tr(emptyText) : tr("No records available."))}
          </p>
        )
      ) : (
        <div class="table-wrap data-table-wrap">
          <table class="data-table-el">
            <thead>
              {hasGroupedHeaders && (
                <tr class="data-table-group-row">
                  {selectable && <th class="data-table-group-th data-table-check-col" aria-hidden="true" />}
                  {headerGroups.map(grp => (
                    <th
                      key={grp.key}
                      colSpan={grp.colSpan}
                      scope={grp.label ? "colgroup" : undefined}
                      class="data-table-group-th"
                      data-grouped={grp.label ? "true" : undefined}
                      aria-hidden={grp.label ? undefined : "true"}
                    >
                      {grp.label ? tr(grp.label) : ""}
                    </th>
                  ))}
                </tr>
              )}
              <tr>
                {selectable && (
                  <th class="data-table-check-col">
                    <input
                      type="checkbox"
                      aria-label={tr("Select all rows on page")}
                      checked={pageAllSelected}
                      ref={el => { if (el) el.indeterminate = pageSomeSelected; }}
                      onChange={toggleSelectAllPage}
                    />
                  </th>
                )}
                {columns.map(col => {
                  const isSortable = col.sortable !== false;
                  const isActive = sortKey === col.key;
                  const align = col.align ?? "left";
                  const isActions = col.key === "actions" || col.label.toLowerCase() === "actions";
                  const thClass = [
                    col.headerClassName,
                    col.headerClass,
                    align === "right" ? "col-right" : "",
                    isActions ? "col-actions" : "",
                    col.width ? "data-table-col-w" : "",
                  ].filter(Boolean).join(" ") || undefined;
                  const thStyle: JSX.CSSProperties | undefined =
                    col.width || col.align
                      ? ({
                          ...(col.width ? { "--col-w": col.width } : {}),
                          ...(col.align ? { textAlign: col.align } : {}),
                        } as JSX.CSSProperties)
                      : undefined;
                  return (
                    <th
                      key={col.key}
                      class={thClass}
                      data-align={align}
                      aria-sort={isActive ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
                      style={thStyle}
                    >
                      {isSortable ? (
                        <button
                          type="button"
                          class="data-table-sort-btn"
                          data-active={isActive ? "true" : undefined}
                          data-align={align}
                          onClick={() => toggleSort(col)}
                        >
                          <span>{tr(col.label)}</span>
                          {isActive ? (
                            sortDir === "asc"
                              ? <ArrowUp size={12} aria-hidden="true" />
                              : <ArrowDown size={12} aria-hidden="true" />
                          ) : (
                            <ArrowUpDown size={12} aria-hidden="true" class="data-table-sort-idle" />
                          )}
                        </button>
                      ) : (
                        tr(col.label)
                      )}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {pageRows.map(({ row, idx, key }) => {
                const isSelected = selectable && selectedKeys.has(key);
                const extraRowClass = rowClassName ? rowClassName(row, idx) : "";
                const trClass = [
                  "data-table-row",
                  onRowClick ? "data-table-row-clickable" : "",
                  isSelected ? "data-table-row-selected" : "",
                  extraRowClass,
                ].filter(Boolean).join(" ");

                const rowSelectable = !isRowSelectable || isRowSelectable(row);
                return (
                  <tr
                    key={key}
                    class={trClass}
                    tabIndex={onRowClick ? 0 : undefined}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                    onKeyDown={onRowClick ? (e: KeyboardEvent) => {
                      if (e.target !== e.currentTarget) return;
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onRowClick(row);
                      }
                    } : undefined}
                  >
                    {selectable && (
                      <td
                        class="data-table-check-col"
                        onClick={e => e.stopPropagation()}
                      >
                        {rowSelectable ? (
                          <input
                            type="checkbox"
                            aria-label={tr("Select row")}
                            checked={isSelected}
                            onChange={() => toggleSelectRow(key)}
                          />
                        ) : (
                          <span class="sr-only">{tr("Row not selectable")}</span>
                        )}
                      </td>
                    )}
                    {columns.map(col => {
                      const align = col.align ?? "left";
                      const isActions = col.key === "actions" || col.label.toLowerCase() === "actions";
                      const tdClass = [
                        col.className,
                        align === "right" ? "col-right" : "",
                        isActions ? "col-actions" : "",
                      ].filter(Boolean).join(" ") || undefined;
                      const tdStyle: JSX.CSSProperties | undefined = col.align
                        ? ({ textAlign: col.align } as JSX.CSSProperties)
                        : undefined;
                      const cellContent = col.render
                        ? col.render(row, idx)
                        : String(defaultCellValue(row, col.key) ?? "—");
                      const copyText = col.copyValue ? col.copyValue(row) : null;
                      const cellId = `${key}:${col.key}`;
                      const isCopied = copiedCellKey === cellId;

                      return (
                        <td
                          key={col.key}
                          class={tdClass}
                          data-align={align}
                          style={tdStyle}
                        >
                          {copyText ? (
                            <span class="data-table-copy-cell">
                              <span>{cellContent}</span>
                              <button
                                type="button"
                                class="data-table-copy-btn"
                                aria-label={isCopied ? tr("Copied") : tr("Copy")}
                                title={isCopied ? tr("Copied") : tr("Copy")}
                                data-copied={isCopied ? "true" : undefined}
                                onClick={e => {
                                  e.stopPropagation();
                                  void handleCellCopy(cellId, copyText);
                                }}
                              >
                                {isCopied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
                              </button>
                            </span>
                          ) : (
                            cellContent
                          )}
                        </td>
                      );
                    })}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {footerBar && (
        <div class="data-table-footer-bar">
          {footerBar}
        </div>
      )}

      {total > pageSize && (
        <div class="data-table-pagination">
          <span class="mono">
            {tr("Showing")} {startIdx + 1}–{endIdx} {tr("of")} {total}
          </span>
          <div class="data-table-page-controls">
            <label class="data-table-page-size">
              <span>{tr("Rows")}</span>
              <select
                value={pageSize}
                aria-label={tr("Rows per page")}
                onChange={e => {
                  const nextSize = Number((e.currentTarget as HTMLSelectElement).value) || 25;
                  setPageSize(nextSize);
                  setPage(1);
                }}
              >
                {pageSizeOptions.map(opt => (
                  <option key={opt} value={opt}>{opt}</option>
                ))}
              </select>
            </label>
            <div class="data-table-page-nav">
              <button
                type="button"
                class="button data-table-page-btn"
                disabled={safePage <= 1}
                aria-label={tr("Previous page")}
                onClick={() => setPage(p => Math.max(1, p - 1))}
              >
                <ChevronLeft size={13} aria-hidden="true" />
                <span>{tr("Prev")}</span>
              </button>
              <span class="mono data-table-page-indicator">
                {safePage} / {totalPages}
              </span>
              <button
                type="button"
                class="button data-table-page-btn"
                disabled={safePage >= totalPages}
                aria-label={tr("Next page")}
                onClick={() => setPage(p => Math.min(totalPages, p + 1))}
              >
                <span>{tr("Next")}</span>
                <ChevronRight size={13} aria-hidden="true" />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
