import type { ComponentChildren, VNode } from "preact";
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Check, Columns2, Columns3, GripVertical, LayoutGrid, Lock, RotateCcw, SlidersHorizontal } from "lucide-preact";
import { tr } from "./language";

export type LayoutMode = "auto" | 2 | 3;

export interface AdaptiveCardDef {
  id: string;
  title: string;
  rowWeight?: number;
  hideable?: boolean;
  render: (dragHandle: VNode | undefined) => VNode;
}

interface SavedPageLayout {
  v: 1;
  mode: LayoutMode;
  buckets?: {
    2?: string[][];
    3?: string[][];
  };
  hidden?: string[];
}

const STORAGE_PREFIX = "lapis.layout.v1.";

function storageKey(pageKey: string): string {
  return `${STORAGE_PREFIX}${pageKey}`;
}

function sanitizeBuckets(raw: unknown, cols: number): string[][] | undefined {
  if (!Array.isArray(raw) || raw.length !== cols) return undefined;
  const seen = new Set<string>();
  const result: string[][] = [];
  for (const col of raw) {
    if (!Array.isArray(col)) return undefined;
    const clean: string[] = [];
    for (const id of col) {
      if (typeof id === "string" && id.length > 0 && !seen.has(id)) {
        seen.add(id);
        clean.push(id);
      }
    }
    result.push(clean);
  }
  return result;
}

function parseSavedLayout(raw: string | null): SavedPageLayout | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || parsed.v !== 1) return null;
    const mode: LayoutMode = parsed.mode === 2 || parsed.mode === 3 || parsed.mode === "auto" ? parsed.mode : "auto";
    const bucketsObj = parsed.buckets && typeof parsed.buckets === "object"
      ? (parsed.buckets as Record<string, unknown>)
      : undefined;
    const b2 = bucketsObj ? sanitizeBuckets(bucketsObj["2"], 2) : undefined;
    const b3 = bucketsObj ? sanitizeBuckets(bucketsObj["3"], 3) : undefined;
    const hidden = Array.isArray(parsed.hidden)
      ? Array.from(new Set(parsed.hidden.filter((x): x is string => typeof x === "string" && x.length > 0)))
      : [];
    const out: SavedPageLayout = { v: 1, mode };
    if (b2 || b3) {
      out.buckets = {};
      if (b2) out.buckets[2] = b2;
      if (b3) out.buckets[3] = b3;
    }
    if (hidden.length > 0) out.hidden = hidden;
    return out;
  } catch {
    return null;
  }
}

function loadSavedLayout(pageKey: string): SavedPageLayout {
  try {
    const saved = parseSavedLayout(window.localStorage.getItem(storageKey(pageKey)));
    if (saved) return saved;
  } catch {
    // Ignore storage read errors (e.g. private browsing)
  }
  return { v: 1, mode: "auto" };
}

function persistLayout(pageKey: string, state: SavedPageLayout): void {
  try {
    const isDefault = state.mode === "auto"
      && !state.buckets?.[2]
      && !state.buckets?.[3]
      && (!state.hidden || state.hidden.length === 0);
    if (isDefault) {
      window.localStorage.removeItem(storageKey(pageKey));
    } else {
      window.localStorage.setItem(storageKey(pageKey), JSON.stringify(state));
    }
  } catch {
    // Ignore storage quota/access errors
  }
}

export function readHiddenCardIds(pageKeys: readonly string[]): Set<string> {
  const hidden = new Set<string>();
  for (const key of pageKeys) {
    const saved = loadSavedLayout(key);
    for (const id of saved.hidden ?? []) hidden.add(id);
  }
  return hidden;
}

export function packBalanced(cards: readonly AdaptiveCardDef[], cols: number): string[][] {
  const count = Math.max(1, cols);
  const buckets: string[][] = Array.from({ length: count }, () => []);
  const weights: number[] = Array.from({ length: count }, () => 0);
  for (const card of cards) {
    let bestCol = 0;
    for (let c = 1; c < count; c++) {
      if (weights[c] < weights[bestCol]) bestCol = c;
    }
    buckets[bestCol].push(card.id);
    weights[bestCol] += (card.rowWeight ?? 6) + 2;
  }
  return buckets;
}

function reconcileBuckets(
  saved: string[][] | undefined,
  visibleCards: readonly AdaptiveCardDef[],
  cols: number,
): string[][] {
  if (cols <= 1) return [visibleCards.map(c => c.id)];
  if (!saved || saved.length !== cols) return packBalanced(visibleCards, cols);
  const byId = new Map(visibleCards.map(c => [c.id, c]));
  const placed = new Set<string>();
  const buckets: string[][] = saved.map(col => {
    const next: string[] = [];
    for (const id of col) {
      if (byId.has(id) && !placed.has(id)) {
        placed.add(id);
        next.push(id);
      }
    }
    return next;
  });
  const weights = buckets.map(col =>
    col.reduce((sum, id) => sum + ((byId.get(id)?.rowWeight ?? 6) + 2), 0),
  );
  for (const card of visibleCards) {
    if (placed.has(card.id)) continue;
    let bestCol = 0;
    for (let c = 1; c < cols; c++) {
      if (weights[c] < weights[bestCol]) bestCol = c;
    }
    buckets[bestCol].push(card.id);
    weights[bestCol] += (card.rowWeight ?? 6) + 2;
  }
  return buckets;
}

export function useWorkspaceWidth(hostRef: { current: HTMLDivElement | null }): number {
  const measure = useCallback((): number => {
    const ws = document.getElementById("workspace");
    if (ws) {
      const style = window.getComputedStyle(ws);
      const padL = parseFloat(style.paddingLeft) || 0;
      const padR = parseFloat(style.paddingRight) || 0;
      const w = ws.clientWidth - padL - padR;
      if (w > 0) return Math.round(w);
    }
    if (hostRef.current) {
      const w = hostRef.current.clientWidth;
      if (w > 0) return Math.round(w);
    }
    return typeof window !== "undefined" ? window.innerWidth : 1280;
  }, [hostRef]);

  const [width, setWidth] = useState<number>(measure);

  useEffect(() => {
    const target = document.getElementById("workspace") ?? hostRef.current;
    if (!target) return;
    let rafId: number | null = null;
    const sync = () => {
      if (rafId !== null) return;
      rafId = window.requestAnimationFrame(() => {
        rafId = null;
        const next = measure();
        setWidth(prev => (Math.abs(prev - next) >= 2 ? next : prev));
      });
    };
    sync();
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(sync);
      ro.observe(target);
    }
    window.addEventListener("resize", sync);
    return () => {
      if (rafId !== null) window.cancelAnimationFrame(rafId);
      ro?.disconnect();
      window.removeEventListener("resize", sync);
    };
  }, [hostRef, measure]);

  return width;
}

export function AdaptiveCardGrid({
  pageKey,
  cards,
  toolbarLead,
  className = "",
  hideToolbar = false,
  panelProps,
}: {
  pageKey: string;
  cards: readonly AdaptiveCardDef[];
  toolbarLead?: ComponentChildren;
  className?: string;
  hideToolbar?: boolean;
  panelProps?: { id?: string; role?: "tabpanel"; "aria-labelledby"?: string };
}) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const wsWidth = useWorkspaceWidth(hostRef);
  const [saved, setSaved] = useState<SavedPageLayout>(() => loadSavedLayout(pageKey));
  const [cardsMenuOpen, setCardsMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const [draggingId, setDraggingId] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<{ col: number; index: number; cardId?: string; pos?: "before" | "after" } | null>(null);
  const [announcement, setAnnouncement] = useState("");

  useEffect(() => {
    setSaved(loadSavedLayout(pageKey));
  }, [pageKey]);

  useEffect(() => {
    const key = storageKey(pageKey);
    const onStorage = (e: StorageEvent) => {
      if (e.key === key) {
        setSaved(loadSavedLayout(pageKey));
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [pageKey]);

  useEffect(() => {
    if (!cardsMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setCardsMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setCardsMenuOpen(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [cardsMenuOpen]);

  const updateSaved = useCallback((updater: (prev: SavedPageLayout) => SavedPageLayout) => {
    setSaved(prev => {
      const next = updater(prev);
      persistLayout(pageKey, next);
      return next;
    });
  }, [pageKey]);

  const hiddenSet = useMemo(() => {
    const set = new Set(saved.hidden ?? []);
    // Safety guardrail: pinned (hideable === false) cards can never be hidden
    for (const card of cards) {
      if (card.hideable === false) set.delete(card.id);
    }
    return set;
  }, [saved.hidden, cards]);

  const visibleCards = useMemo(
    () => cards.filter(c => !hiddenSet.has(c.id)),
    [cards, hiddenSet],
  );

  // Container-width responsive engine (RFC-UI-015 Section 4)
  const maxCols: 1 | 2 | 3 = wsWidth < 760 ? 1 : wsWidth < 1320 ? 2 : 3;
  const canDrag = wsWidth >= 760 && visibleCards.length > 1;
  const autoCols = maxCols === 1 ? 1 : maxCols === 2 ? 2 : (visibleCards.length >= 3 ? 3 : 2);
  const desiredCols = saved.mode === "auto" ? autoCols : saved.mode;
  const renderCols = Math.max(1, Math.min(desiredCols, maxCols, Math.max(1, visibleCards.length))) as 1 | 2 | 3;

  const activeBuckets = useMemo(() => {
    if (renderCols === 1) return [visibleCards.map(c => c.id)];
    const savedForCols = renderCols === 2 ? saved.buckets?.[2] : saved.buckets?.[3];
    return reconcileBuckets(savedForCols, visibleCards, renderCols);
  }, [renderCols, saved.buckets, visibleCards]);

  const cardById = useMemo(() => new Map(cards.map(c => [c.id, c])), [cards]);

  const hiddenCount = cards.length - visibleCards.length;
  const isCustomized = saved.mode !== "auto"
    || Boolean(saved.buckets?.[2])
    || Boolean(saved.buckets?.[3])
    || hiddenCount > 0;

  const commitMove = useCallback((cardId: string, targetCol: number, targetIndex: number) => {
    if (renderCols !== 2 && renderCols !== 3) return;
    const cols = renderCols;
    const current = reconcileBuckets(
      cols === 2 ? saved.buckets?.[2] : saved.buckets?.[3],
      visibleCards,
      cols,
    ).map(c => [...c]);

    let srcCol = -1;
    let srcIdx = -1;
    for (let c = 0; c < current.length; c++) {
      const idx = current[c].indexOf(cardId);
      if (idx !== -1) {
        srcCol = c;
        srcIdx = idx;
        break;
      }
    }
    if (srcCol === -1) return;

    current[srcCol].splice(srcIdx, 1);
    const clampedCol = Math.max(0, Math.min(cols - 1, targetCol));
    let insertAt = targetIndex;
    if (srcCol === clampedCol && srcIdx < insertAt) {
      insertAt = Math.max(0, insertAt - 1);
    }
    insertAt = Math.max(0, Math.min(current[clampedCol].length, insertAt));
    current[clampedCol].splice(insertAt, 0, cardId);

    updateSaved(prev => ({
      ...prev,
      buckets: {
        ...prev.buckets,
        [cols]: current,
      },
    }));

    const cardTitle = tr(cardById.get(cardId)?.title ?? cardId);
    setAnnouncement(
      `${tr("Moved")} ${cardTitle} ${tr("to column")} ${clampedCol + 1}, ${tr("position")} ${insertAt + 1}.`,
    );
  }, [renderCols, saved.buckets, visibleCards, updateSaved, cardById]);

  const handleKeyboardReorder = useCallback((e: KeyboardEvent, cardId: string, colIdx: number, rowIdx: number) => {
    if (!e.altKey || !canDrag || renderCols === 1) return;
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (rowIdx > 0) commitMove(cardId, colIdx, rowIdx - 1);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      const colLen = activeBuckets[colIdx]?.length ?? 0;
      if (rowIdx < colLen - 1) commitMove(cardId, colIdx, rowIdx + 2);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      if (colIdx > 0) commitMove(cardId, colIdx - 1, activeBuckets[colIdx - 1]?.length ?? 0);
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      if (colIdx < renderCols - 1) commitMove(cardId, colIdx + 1, activeBuckets[colIdx + 1]?.length ?? 0);
    }
  }, [canDrag, renderCols, activeBuckets, commitMove]);

  const toggleCardVisibility = useCallback((card: AdaptiveCardDef) => {
    if (card.hideable === false) return;
    updateSaved(prev => {
      const nextHidden = new Set(prev.hidden ?? []);
      if (nextHidden.has(card.id)) {
        nextHidden.delete(card.id);
      } else {
        // Prevent hiding the last visible card
        const remaining = cards.filter(c => c.id !== card.id && !nextHidden.has(c.id)).length;
        if (remaining < 1) return prev;
        nextHidden.add(card.id);
      }
      const arr = Array.from(nextHidden);
      return { ...prev, hidden: arr.length > 0 ? arr : undefined };
    });
  }, [cards, updateSaved]);

  const selectColumnMode = useCallback((nextMode: LayoutMode) => {
    const hasEmptyBucket = (b?: string[][]) => Boolean(b && b.some(col => col.length === 0));
    let rebalancedCols: 2 | 3 | null = null;
    if (nextMode === 2) {
      if (saved.buckets?.[2] && (saved.mode === 2 || renderCols === 2 || hasEmptyBucket(saved.buckets[2]))) {
        rebalancedCols = 2;
      }
    } else if (nextMode === 3) {
      if (saved.buckets?.[3] && (saved.mode === 3 || renderCols === 3 || hasEmptyBucket(saved.buckets[3]))) {
        rebalancedCols = 3;
      }
    } else {
      const targetCols = renderCols === 2 || renderCols === 3 ? renderCols : null;
      if (targetCols && saved.buckets?.[targetCols] && (saved.mode === "auto" || hasEmptyBucket(saved.buckets[targetCols]))) {
        rebalancedCols = targetCols;
      }
    }

    updateSaved(prev => {
      const nextBuckets = prev.buckets ? { ...prev.buckets } : undefined;
      if (rebalancedCols && nextBuckets?.[rebalancedCols]) {
        delete nextBuckets[rebalancedCols];
      }
      const cleanedBuckets = nextBuckets && (nextBuckets[2] || nextBuckets[3]) ? nextBuckets : undefined;
      return { ...prev, mode: nextMode, buckets: cleanedBuckets };
    });

    if (rebalancedCols) {
      setAnnouncement(`${tr("Rebalanced layout into")} ${rebalancedCols} ${tr("columns")}.`);
    }
  }, [saved, renderCols, updateSaved]);

  const resetLayout = useCallback(() => {
    updateSaved(() => ({ v: 1, mode: "auto" }));
    setAnnouncement(tr("Layout reset to default."));
  }, [updateSaved]);

  const showSwitcher = maxCols > 1 && cards.length > 1;
  const showToolbar = !hideToolbar && (Boolean(toolbarLead) || cards.length > 1);
  const capTwoCol = renderCols === 2 && wsWidth > 1440;

  return (
    <div ref={hostRef} class={`adaptive-workspace${className ? ` ${className}` : ""}`}>
      <div class="sr-only" role="status" aria-live="polite">{announcement}</div>

      {showToolbar && (
        <div class="adaptive-toolbar-row">
          <div class="adaptive-toolbar-lead">{toolbarLead}</div>
          {cards.length > 1 && (
            <div class="adaptive-toolbar" role="toolbar" aria-label={tr("Workspace layout controls")}>
              {showSwitcher && (
                <div class="adaptive-col-pills" role="group" aria-label={tr("Column layout")}>
                  <button
                    type="button"
                    class={`adaptive-pill${saved.mode === "auto" ? " is-active" : ""}`}
                    aria-pressed={saved.mode === "auto"}
                    onClick={() => selectColumnMode("auto")}
                    title={tr("Automatic responsive columns")}
                  >
                    <LayoutGrid size={12} aria-hidden="true" />
                    <span>{tr("Auto")}</span>
                  </button>
                  <button
                    type="button"
                    class={`adaptive-pill${saved.mode === 2 ? " is-active" : ""}`}
                    aria-pressed={saved.mode === 2}
                    onClick={() => selectColumnMode(2)}
                    title={
                      saved.buckets?.[2] && (saved.mode === 2 || renderCols === 2)
                        ? tr("Click again to rebalance 2 columns")
                        : tr("2 columns")
                    }
                  >
                    <Columns2 size={12} aria-hidden="true" />
                    <span>2</span>
                  </button>
                  <button
                    type="button"
                    class={`adaptive-pill${saved.mode === 3 ? " is-active" : ""}`}
                    aria-pressed={saved.mode === 3}
                    disabled={maxCols < 3 || visibleCards.length < 3}
                    onClick={() => selectColumnMode(3)}
                    title={
                      maxCols < 3
                        ? tr("Needs wider workspace")
                        : visibleCards.length < 3
                          ? tr("Needs at least 3 visible cards")
                          : saved.buckets?.[3] && (saved.mode === 3 || renderCols === 3)
                            ? tr("Click again to rebalance 3 columns")
                            : tr("3 columns")
                    }
                  >
                    <Columns3 size={12} aria-hidden="true" />
                    <span>3</span>
                  </button>
                </div>
              )}

              <div class="adaptive-cards-menu-wrap" ref={menuRef}>
                <button
                  type="button"
                  class={`adaptive-tool-btn${cardsMenuOpen ? " is-open" : ""}`}
                  aria-expanded={cardsMenuOpen}
                  aria-haspopup="menu"
                  onClick={() => setCardsMenuOpen(o => !o)}
                >
                  <SlidersHorizontal size={12} aria-hidden="true" />
                  <span>{tr("Cards")}</span>
                  {hiddenCount > 0 && (
                    <span class="adaptive-cards-count mono tabular-nums">
                      {visibleCards.length}/{cards.length}
                    </span>
                  )}
                </button>
                {cardsMenuOpen && (
                  <div class="adaptive-cards-popover" role="menu" aria-label={tr("Visible cards")}>
                    <div class="adaptive-cards-popover-head">
                      <span>{tr("Show or hide cards")}</span>
                      {hiddenCount > 0 && (
                        <button
                          type="button"
                          class="adaptive-cards-showall"
                          onClick={() => updateSaved(prev => ({ ...prev, hidden: undefined }))}
                        >
                          {tr("Show all")}
                        </button>
                      )}
                    </div>
                    <div class="adaptive-cards-list">
                      {cards.map(card => {
                        const pinned = card.hideable === false;
                        const visible = !hiddenSet.has(card.id);
                        const isLastVisible = visible && visibleCards.length <= 1;
                        return (
                          <button
                            key={card.id}
                            type="button"
                            role="menuitemcheckbox"
                            aria-checked={visible}
                            disabled={pinned || isLastVisible}
                            class={`adaptive-cards-item${visible ? " is-checked" : ""}${pinned ? " is-pinned" : ""}`}
                            title={pinned ? tr("Pinned critical card") : undefined}
                            onClick={() => toggleCardVisibility(card)}
                          >
                            <span class="adaptive-cards-check" aria-hidden="true">
                              {pinned ? <Lock size={11} /> : visible ? <Check size={12} /> : null}
                            </span>
                            <span class="adaptive-cards-label">{tr(card.title)}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              {isCustomized && (
                <button
                  type="button"
                  class="adaptive-tool-btn adaptive-reset-btn"
                  onClick={resetLayout}
                  title={tr("Reset layout to default")}
                >
                  <RotateCcw size={12} aria-hidden="true" />
                  <span>{tr("Reset")}</span>
                </button>
              )}
            </div>
          )}
        </div>
      )}

      <div
        {...panelProps}
        class="adaptive-grid"
        data-cols={String(renderCols)}
        data-cap-2col={capTwoCol ? "true" : undefined}
        data-single-card={visibleCards.length === 1 ? "true" : undefined}
        data-dragging={draggingId ? "true" : undefined}
      >
        {activeBuckets.map((colIds, colIdx) => {
          const isColTarget = Boolean(dropTarget && dropTarget.col === colIdx && !dropTarget.cardId);
          return (
          <div
            key={`col-${colIdx}`}
            data-col-idx={String(colIdx)}
            class={`adaptive-col-stack${isColTarget ? " is-col-drop-target" : ""}`}
            onDragOver={e => {
              if (!draggingId || !canDrag) return;
              e.preventDefault();
              if (e.dataTransfer) e.dataTransfer.dropEffect = "move";
              if (colIds.length === 0) {
                setDropTarget(prev =>
                  prev && prev.col === colIdx && prev.index === 0 && !prev.cardId
                    ? prev
                    : { col: colIdx, index: 0 },
                );
                return;
              }
              // Resolve insertion index across the entire column height (no e.target === e.currentTarget trap)
              const wraps = Array.from((e.currentTarget as HTMLElement).querySelectorAll<HTMLElement>(":scope > .adaptive-card-wrap"));
              let chosen: { col: number; index: number; cardId?: string; pos?: "before" | "after" } = {
                col: colIdx,
                index: colIds.length,
              };
              for (let i = 0; i < wraps.length; i++) {
                const cid = wraps[i].getAttribute("data-card-id") || "";
                const rect = wraps[i].getBoundingClientRect();
                const midY = rect.top + rect.height / 2;
                if (e.clientY < midY) {
                  chosen = cid && cid !== draggingId
                    ? { col: colIdx, index: i, cardId: cid, pos: "before" }
                    : { col: colIdx, index: i };
                  break;
                }
                if (i === wraps.length - 1) {
                  chosen = cid && cid !== draggingId
                    ? { col: colIdx, index: i + 1, cardId: cid, pos: "after" }
                    : { col: colIdx, index: i + 1 };
                }
              }
              setDropTarget(prev =>
                prev && prev.col === chosen.col && prev.index === chosen.index
                  && prev.cardId === chosen.cardId && prev.pos === chosen.pos
                  ? prev
                  : chosen,
              );
            }}
            onDrop={e => {
              if (!canDrag) return;
              e.preventDefault();
              const id = draggingId || e.dataTransfer?.getData("text/plain") || "";
              if (id) {
                if (dropTarget && dropTarget.col === colIdx) {
                  commitMove(id, dropTarget.col, dropTarget.index);
                } else {
                  commitMove(id, colIdx, colIds.length);
                }
              }
              setDraggingId(null);
              setDropTarget(null);
            }}
          >
            {colIds.length === 0 && draggingId && (
              <div class="adaptive-empty-dropzone" aria-hidden="true">
                {tr("Drop card here")}
              </div>
            )}
            {colIds.map((cardId, rowIdx) => {
              const card = cardById.get(cardId);
              if (!card) return null;
              const isDragging = draggingId === card.id;
              const isDropBefore = dropTarget?.cardId === card.id && dropTarget.pos === "before";
              const isDropAfter = dropTarget?.cardId === card.id && dropTarget.pos === "after";
              const startDrag = (e: DragEvent, sourceEl: HTMLElement) => {
                setDraggingId(card.id);
                if (e.dataTransfer) {
                  e.dataTransfer.effectAllowed = "move";
                  e.dataTransfer.setData("text/plain", card.id);
                  const wrap = sourceEl.closest(".adaptive-card-wrap") ?? sourceEl;
                  if (wrap && typeof e.dataTransfer.setDragImage === "function") {
                    e.dataTransfer.setDragImage(wrap, 24, 18);
                  }
                }
              };
              const handle = canDrag ? (
                <button
                  type="button"
                  class="adaptive-drag-handle"
                  draggable
                  aria-label={`${tr("Reorder")} ${tr(card.title)} (${tr("Alt + Arrow keys")})`}
                  title={tr("Drag to reorder (or focus + Alt + Arrow keys)")}
                  onKeyDown={e => handleKeyboardReorder(e, card.id, colIdx, rowIdx)}
                  onDragStart={e => {
                    e.stopPropagation();
                    startDrag(e, e.currentTarget as HTMLElement);
                  }}
                  onDragEnd={() => {
                    setDraggingId(null);
                    setDropTarget(null);
                  }}
                >
                  <GripVertical size={13} aria-hidden="true" />
                </button>
              ) : undefined;

              return (
                <div
                  key={card.id}
                  data-card-id={card.id}
                  data-header-draggable={canDrag ? "true" : undefined}
                  draggable={canDrag}
                  class={[
                    "adaptive-card-wrap",
                    isDragging ? "is-dragging" : "",
                    isDropBefore ? "drop-before" : "",
                    isDropAfter ? "drop-after" : "",
                  ].filter(Boolean).join(" ")}
                  onDragStart={e => {
                    if (!canDrag) return;
                    const target = e.target as HTMLElement | null;
                    if (
                      !target ||
                      !target.closest(".panel-head, .card-head, .summary-head, .adaptive-drag-handle") ||
                      target.closest("button:not(.adaptive-drag-handle), a, input, select, textarea")
                    ) {
                      e.preventDefault();
                      return;
                    }
                    startDrag(e, e.currentTarget as HTMLElement);
                  }}
                  onDragEnd={() => {
                    setDraggingId(null);
                    setDropTarget(null);
                  }}
                >
                  {card.render(handle)}
                </div>
              );
            })}
          </div>
          );
        })}
      </div>
    </div>
  );
}
