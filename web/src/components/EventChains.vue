<template>
  <div>
    <v-progress-linear
      v-if="cookieLoading"
      indeterminate
      color="primary"
      height="2"
    />
    <v-alert v-if="cookieError" type="warning" density="compact">
      Cookie-группировка недоступна: {{ cookieError }}
    </v-alert>
    <v-alert
      v-else-if="grouping === 'cookie' && results.length > MAX_COOKIE_STREAMS"
      type="info"
      density="compact"
    >
      Cookie проверены у {{ MAX_COOKIE_STREAMS }} самых новых соединений;
      остальные показаны отдельно.
    </v-alert>
    <v-table density="compact" hover>
      <thead>
        <tr>
          <th class="text-left">Tags</th>
          <th class="text-left">Client</th>
          <th>Сессии</th>
          <th class="text-left">Bytes</th>
          <th class="text-left">Server</th>
          <th class="text-left">Bytes</th>
          <th class="text-right">Duration</th>
          <th class="text-right">Time</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="chain in chains"
          :key="chain.key"
          class="chain-row"
          :class="{
            selected: chain.streams.some(
              (s) => String(s.Stream.ID) === route.params.streamId,
            ),
          }"
          tabindex="0"
          role="link"
          @mouseenter="ensureCount(chain)"
          @focus="ensureCount(chain)"
          @click="open(chain)"
          @keydown.enter="open(chain)"
        >
          <td>
            <v-chip
              v-for="tag in [...new Set(chain.streams.flatMap((s) => s.Tags))]"
              :key="tag"
              size="small"
              variant="flat"
              :color="tagColors[tag]"
              :style="{
                color: tagColors[tag]
                  ? getContrastTextColor(tagColors[tag])
                  : undefined,
              }"
              >{{ tagify(tag, "name") }}</v-chip
            >
          </td>
          <td>{{ chain.client }}:{{ chain.streams[0].Stream.Client.Port }}</td>
          <td>
            <v-chip
              size="x-small"
              variant="tonal"
              :title="sessionCountTitle(chain)"
              >{{ sessionCountLabel(chain) }}</v-chip
            >
          </td>
          <td>
            {{
              prettyBytes(total(chain, "Client"), {
                binary: true,
                maximumFractionDigits: 1,
              })
            }}
          </td>
          <td :title="servers(chain).join(', ')">{{ serverLabel(chain) }}</td>
          <td>
            {{
              prettyBytes(total(chain, "Server"), {
                binary: true,
                maximumFractionDigits: 1,
              })
            }}
          </td>
          <td class="text-right">
            {{
              formatDateDifference(
                new Date(chain.end).toISOString(),
                new Date(chain.start).toISOString(),
              )
            }}
          </td>
          <td
            class="text-right"
            :title="formatDateLong(new Date(chain.start).toISOString())"
          >
            {{ formatDate(new Date(chain.start).toISOString()) }}
          </td>
          <td><v-icon size="small">mdi-chevron-right</v-icon></td>
        </tr>
      </tbody>
    </v-table>
  </div>
</template>
<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { useRootStore } from "@/stores";
import APIClient, { type Result } from "@/apiClient";
import { groupChains, type Chain, type ChainGrouping } from "@/lib/chains";
import { completeChainStreams } from "@/lib/chainLoader";
import { extractCookieKeys } from "@/lib/cookies";
import {
  formatDate,
  formatDateLong,
  formatDateDifference,
  tagify,
} from "@/filters";
import { getContrastTextColor } from "@/lib/colors";
import prettyBytes from "pretty-bytes";
const props = defineProps<{
  results: Result[];
  grouping: Exclude<ChainGrouping, "connection">;
}>();
const route = useRoute();
const router = useRouter();
const store = useRootStore();
const cookieKeys = ref(new Map<number, string[]>());
const cookieLoading = ref(false);
const cookieError = ref("");
let cookieGeneration = 0;
const MAX_COOKIE_STREAMS = 200;

watch(
  () =>
    [
      props.grouping,
      props.results.map((result) => result.Stream.ID).join(","),
    ] as const,
  async () => {
    const current = ++cookieGeneration;
    cookieKeys.value = new Map();
    cookieError.value = "";
    if (props.grouping !== "cookie") {
      cookieLoading.value = false;
      return;
    }
    cookieLoading.value = true;
    try {
      const loaded = new Map<number, string[]>();
      const bounded = props.results.slice(0, MAX_COOKIE_STREAMS);
      for (let index = 0; index < bounded.length; index += 6) {
        const details = await Promise.all(
          bounded
            .slice(index, index + 6)
            .map((result) => APIClient.getStream(result.Stream.ID, "none")),
        );
        if (current !== cookieGeneration) return;
        for (const detail of details)
          loaded.set(detail.Stream.ID, extractCookieKeys(detail));
      }
      if (current === cookieGeneration) cookieKeys.value = loaded;
    } catch (error) {
      if (current === cookieGeneration)
        cookieError.value =
          error instanceof Error ? error.message : String(error);
    } finally {
      if (current === cookieGeneration) cookieLoading.value = false;
    }
  },
  { immediate: true },
);

const chains = computed(() => {
  if (props.grouping === "cookie" && cookieLoading.value) return [];
  return groupChains(props.results, props.grouping, 1_000, cookieKeys.value);
});

type CountCacheEntry = {
  count: number;
  exact: boolean;
  expiresAt: number;
  touchedAt: number;
};
type CountTask = {
  seed: Result;
  localCount: number;
  grouping: "client-port" | "client-ip";
};

const CACHE_TTL = 15_000;
const ERROR_TTL = 5_000;
const MAX_CACHE_ENTRIES = 2_000;
const MAX_CONCURRENT_LOADS = 4;
const countCache = reactive(new Map<string, CountCacheEntry>());
const queued = new Set<string>();
const active = new Set<string>();
let queue: CountTask[] = [];
let disposed = false;

function chainSeed(chain: Chain): Result {
  return chain.streams[0];
}

function chainCacheKey(chain: Chain): string {
  return `${props.grouping}:${chainSeed(chain).Stream.ID}`;
}

function sessionCount(chain: Chain): number {
  if (props.grouping === "cookie") return chain.streams.length;
  const cached = countCache.get(chainCacheKey(chain));
  return Math.max(chain.streams.length, cached?.count ?? 0);
}

function sessionCountLabel(chain: Chain): string {
  if (props.grouping === "cookie") return String(chain.streams.length);
  const cached = countCache.get(chainCacheKey(chain));
  return cached?.exact
    ? String(sessionCount(chain))
    : `≥${chain.streams.length}`;
}

function sessionCountTitle(chain: Chain): string {
  if (props.grouping === "cookie")
    return `${chain.streams.length} соединений с общей Cookie среди загруженных результатов`;
  const key = chainCacheKey(chain);
  const cached = countCache.get(key);
  if (queued.has(key) || active.has(key))
    return `${sessionCount(chain)} соединений; уточняется по полной цепочке`;
  if (cached?.exact)
    return `${sessionCount(chain)} соединений в полной цепочке`;
  if (cached)
    return `${sessionCount(chain)} соединений на этой странице; полную цепочку загрузить не удалось`;
  return `Не меньше ${sessionCount(chain)} соединений; наведите, чтобы уточнить полную цепочку`;
}

function pruneCountCache() {
  if (countCache.size <= MAX_CACHE_ENTRIES) return;
  const removable = [...countCache.entries()]
    .filter(([id]) => !active.has(id))
    .sort((a, b) => a[1].touchedAt - b[1].touchedAt);
  for (const [id] of removable) {
    if (countCache.size <= MAX_CACHE_ENTRIES) break;
    countCache.delete(id);
  }
}

function cacheCount(
  grouping: "client-port" | "client-ip",
  ids: number[],
  count: number,
  exact: boolean,
  ttl: number,
) {
  const now = Date.now();
  const entry = { count, exact, expiresAt: now + ttl, touchedAt: now };
  for (const id of ids) countCache.set(`${grouping}:${id}`, entry);
  pruneCountCache();
}

async function resolveCount(task: CountTask) {
  const seedID = task.seed.Stream.ID;
  try {
    const results = await completeChainStreams(task.seed.Stream, task.grouping);
    if (!results.some((result) => result.Stream.ID === seedID))
      results.push(task.seed);
    const fullChain = groupChains(results, task.grouping).find((chain) =>
      chain.streams.some((result) => result.Stream.ID === seedID),
    );
    if (!fullChain) throw new Error("Chain not found");
    cacheCount(
      task.grouping,
      fullChain.streams.map((result) => result.Stream.ID),
      fullChain.streams.length,
      true,
      CACHE_TTL,
    );
    // Keep the visible seed cached even if a very large chain was pruned.
    cacheCount(
      task.grouping,
      [seedID],
      fullChain.streams.length,
      true,
      CACHE_TTL,
    );
  } catch {
    cacheCount(task.grouping, [seedID], task.localCount, false, ERROR_TTL);
  }
}

function pumpCountQueue() {
  while (!disposed && active.size < MAX_CONCURRENT_LOADS && queue.length) {
    const task = queue.shift();
    if (!task) return;
    const key = `${task.grouping}:${task.seed.Stream.ID}`;
    queued.delete(key);
    active.add(key);
    void resolveCount(task).finally(() => {
      active.delete(key);
      pumpCountQueue();
    });
  }
}

function enqueueCount(chain: Chain) {
  if (props.grouping === "cookie") return;
  const seed = chainSeed(chain);
  const key = chainCacheKey(chain);
  if (queued.has(key) || active.has(key)) return;
  queued.add(key);
  queue.push({
    seed,
    localCount: chain.streams.length,
    grouping: props.grouping,
  });
  pumpCountQueue();
}

function ensureCount(chain: Chain) {
  if (props.grouping === "cookie") return;
  const cached = countCache.get(chainCacheKey(chain));
  if (cached && cached.expiresAt > Date.now()) {
    cached.touchedAt = Date.now();
    return;
  }
  enqueueCount(chain);
}

onBeforeUnmount(() => {
  disposed = true;
  queue = [];
  queued.clear();
});

const tagColors = computed(() =>
  Object.fromEntries((store.tags ?? []).map((t) => [t.Name, t.Color])),
);
function total(chain: Chain, side: "Client" | "Server") {
  return chain.streams.reduce((sum, s) => sum + s.Stream[side].Bytes, 0);
}
function servers(chain: Chain): string[] {
  return [
    ...new Set(
      chain.streams.map(
        (item) => `${item.Stream.Server.Host}:${item.Stream.Server.Port}`,
      ),
    ),
  ];
}
function serverLabel(chain: Chain): string {
  const values = servers(chain);
  return (
    values.slice(0, 2).join(", ") +
    (values.length > 2 ? ` · ещё ${values.length - 2}` : "")
  );
}
function open(chain: Chain) {
  if (window.getSelection()?.type === "Range") return;
  const query: Record<string, string | undefined> = {
    ...route.query,
    chain: "1",
    chainBy: props.grouping,
    chainIds:
      props.grouping === "cookie"
        ? chain.streams.map((item) => item.Stream.ID).join(",")
        : undefined,
  };
  void router.push({
    name: "stream",
    params: { streamId: chain.streams[0].Stream.ID },
    query,
  });
}
</script>
<style scoped>
.chain-row {
  cursor: pointer;
}
.chain-row.selected td {
  background: rgba(var(--v-theme-primary), var(--v-border-opacity));
}
</style>
