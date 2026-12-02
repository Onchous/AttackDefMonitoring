<template>
  <div ref="layout" class="search-layout">
    <div
      v-if="!isExpanded"
      tabindex="0"
      :class="['top-pane', 'overflow-auto', { 'stream-open': streamOpen }]"
    >
      <Results />
    </div>
    <div
      v-if="streamOpen && !isExpanded"
      class="pane-resizer"
      :class="{ resizing }"
      role="separator"
      aria-label="Resize search results and request details"
      aria-orientation="horizontal"
      :aria-valuemin="Math.round(sizeLimits().min)"
      :aria-valuemax="Math.round(sizeLimits().max)"
      :aria-valuenow="Math.round(bottomPanePercent)"
      tabindex="0"
      title="Drag to resize request details. Double-click to reset."
      @pointerdown="startResize"
      @pointermove="continueResize"
      @pointerup="finishResize"
      @pointercancel="finishResize"
      @lostpointercapture="finishResize"
      @dblclick="resetSize"
      @keydown.up.prevent="resizeBy(5)"
      @keydown.down.prevent="resizeBy(-5)"
      @keydown.home.prevent="setToSmallestSize"
      @keydown.end.prevent="setToLargestSize"
    >
      <span class="resize-grip" />
    </div>
    <v-scroll-y-reverse-transition>
      <div
        v-if="streamOpen"
        :class="[
          'bottom-pane',
          'elevation-4',
          'border-t',
          'overflow-auto',
          { split: !isExpanded },
        ]"
        :style="bottomPaneStyle"
      >
        <router-view />
      </div>
    </v-scroll-y-reverse-transition>
  </div>
</template>

<script lang="ts" setup>
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { useRoute } from "vue-router";

const DEFAULT_BOTTOM_PERCENT = 70;
const MIN_TOP_PX = 140;
const MIN_BOTTOM_PX = 220;
const RESIZER_PX = 12;
const STORAGE_KEY = "streamDetailsPanePercent";

const route = useRoute();
const layout = ref<HTMLElement | null>(null);
const resizing = ref(false);

function storedBottomPercent() {
  try {
    const stored = Number.parseFloat(localStorage.getItem(STORAGE_KEY) ?? "");
    return Number.isFinite(stored) ? stored : DEFAULT_BOTTOM_PERCENT;
  } catch {
    return DEFAULT_BOTTOM_PERCENT;
  }
}

const bottomPanePercent = ref(storedBottomPercent());
const streamOpen = computed(() => route.name === "stream");
const isExpanded = computed(
  () => streamOpen.value && route.query.expand === "true",
);
const bottomPaneStyle = computed(() =>
  isExpanded.value
    ? undefined
    : { flexBasis: `calc(${bottomPanePercent.value}% - ${RESIZER_PX / 2}px)` },
);

function sizeLimits() {
  const height = Math.max(
    (layout.value?.clientHeight ?? window.innerHeight) - RESIZER_PX,
    MIN_TOP_PX + MIN_BOTTOM_PX,
  );
  return {
    min: (MIN_BOTTOM_PX / height) * 100,
    max: ((height - MIN_TOP_PX) / height) * 100,
  };
}

function setSize(value: number, persist = false) {
  const limits = sizeLimits();
  bottomPanePercent.value = Math.min(limits.max, Math.max(limits.min, value));
  if (!persist) return;
  try {
    localStorage.setItem(STORAGE_KEY, bottomPanePercent.value.toFixed(2));
  } catch {
    // Resizing still works when browser storage is unavailable.
  }
}

function updateFromPointer(event: PointerEvent) {
  const bounds = layout.value?.getBoundingClientRect();
  if (!bounds) return;
  setSize(((bounds.bottom - event.clientY) / bounds.height) * 100);
}

function startResize(event: PointerEvent) {
  if (event.button !== 0) return;
  resizing.value = true;
  document.body.classList.add("resizing-stream-pane");
  (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
  updateFromPointer(event);
  event.preventDefault();
}

function continueResize(event: PointerEvent) {
  if (resizing.value) updateFromPointer(event);
}

function finishResize() {
  if (!resizing.value) return;
  resizing.value = false;
  document.body.classList.remove("resizing-stream-pane");
  setSize(bottomPanePercent.value, true);
}

function resizeBy(delta: number) {
  setSize(bottomPanePercent.value + delta, true);
}

function resetSize() {
  setSize(DEFAULT_BOTTOM_PERCENT, true);
}

function setToLargestSize() {
  setSize(sizeLimits().max, true);
}

function setToSmallestSize() {
  setSize(sizeLimits().min, true);
}

onBeforeUnmount(() => document.body.classList.remove("resizing-stream-pane"));
onMounted(() => setSize(bottomPanePercent.value));
</script>

<style scoped>
.search-layout {
  display: flex;
  flex-direction: column;
  height: calc(100vh - 64px);
}
.top-pane {
  flex: 1 1 auto;
  min-height: 0;
}
.top-pane.stream-open {
  min-height: 140px;
}
.bottom-pane {
  flex: 1 1 auto;
  min-height: 0;
}
.bottom-pane.split {
  flex-grow: 0;
  flex-shrink: 0;
  min-height: 220px;
}
.pane-resizer {
  position: relative;
  z-index: 3;
  display: flex;
  flex: 0 0 12px;
  align-items: center;
  justify-content: center;
  cursor: row-resize;
  touch-action: none;
  outline: none;
}
.pane-resizer::before {
  position: absolute;
  inset: 0;
  content: "";
  background: rgba(var(--v-theme-on-surface), 0.04);
  border-top: 1px solid rgba(var(--v-theme-on-surface), 0.16);
  border-bottom: 1px solid rgba(var(--v-theme-on-surface), 0.16);
}
.pane-resizer:hover::before,
.pane-resizer:focus-visible::before,
.pane-resizer.resizing::before {
  background: rgba(var(--v-theme-primary), 0.16);
  border-color: rgb(var(--v-theme-primary));
}
.resize-grip {
  z-index: 1;
  width: 52px;
  height: 4px;
  background: rgba(var(--v-theme-on-surface), 0.5);
  border-radius: 999px;
}
.pane-resizer:hover .resize-grip,
.pane-resizer:focus-visible .resize-grip,
.pane-resizer.resizing .resize-grip {
  background: rgb(var(--v-theme-primary));
}
:global(body.resizing-stream-pane) {
  cursor: row-resize !important;
  user-select: none;
}
</style>
