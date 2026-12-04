<template>
  <div class="pa-4 cleanup-page">
    <v-card>
      <v-card-title class="d-flex align-center ga-2">
        <v-icon>mdi-broom</v-icon>
        Чистка данных мониторинга
      </v-card-title>
      <v-card-text>
        <v-alert type="warning" variant="tonal" class="mb-5">
          Очистка запускается только вручную и необратимо удаляет старые PCAP и
          их индекс. Настройки сервисов и обычные теги сохранятся. Ручные
          отметки потоков будут очищены, потому что потоки переиндексируются.
        </v-alert>

        <div class="text-subtitle-1 mb-2">Оставить данные за:</div>
        <v-radio-group v-model="retention" inline :disabled="cleaning">
          <v-radio label="последние 15 минут" :value="15" />
          <v-radio label="последний час" :value="60" />
          <v-radio label="последние 2 часа" :value="120" />
        </v-radio-group>

        <v-skeleton-loader
          v-if="loadingPreview && preview === null"
          type="table-row@3"
        />
        <v-table v-else-if="preview" density="compact" class="mb-5">
          <tbody>
            <tr>
              <th scope="row">Порог хранения</th>
              <td>{{ formatDateLong(new Date(preview.Cutoff)) }}</td>
            </tr>
            <tr>
              <th scope="row">Будет удалено</th>
              <td>
                {{ preview.RemovedPcaps }} PCAP ·
                {{ formatBytes(preview.RemovedBytes) }}
              </td>
            </tr>
            <tr>
              <th scope="row">Останется</th>
              <td>
                {{ preview.RetainedPcaps }} PCAP ·
                {{ formatBytes(preview.RetainedBytes) }}
              </td>
            </tr>
          </tbody>
        </v-table>

        <v-alert v-if="lastResult" type="success" variant="tonal" class="mb-4">
          Удалено {{ lastResult.RemovedPcaps }} PCAP ({{
            formatBytes(lastResult.RemovedBytes)
          }}). Осталось {{ lastResult.StreamCount }} потоков и
          {{ lastResult.PacketCount }} пакетов.
        </v-alert>
        <v-alert
          v-if="lastResult?.Warnings.length"
          type="warning"
          variant="outlined"
          class="mb-4"
        >
          <div v-for="warning in lastResult.Warnings" :key="warning">
            {{ warning }}
          </div>
        </v-alert>

        <v-btn
          color="error"
          prepend-icon="mdi-delete-sweep-outline"
          :loading="cleaning"
          :disabled="
            loadingPreview || preview === null || preview.RemovedPcaps === 0
          "
          @click="confirmDialog = true"
        >
          Очистить старые данные
        </v-btn>
        <span v-if="preview?.RemovedPcaps === 0" class="text-body-2 ml-3">
          Для выбранного окна старых данных нет.
        </span>
      </v-card-text>
    </v-card>

    <v-dialog v-model="confirmDialog" width="520" persistent>
      <v-card>
        <v-card-title>Подтвердите очистку</v-card-title>
        <v-card-text>
          Будет безвозвратно удалено {{ preview?.RemovedPcaps ?? 0 }} PCAP ({{
            formatBytes(preview?.RemovedBytes ?? 0)
          }}). Останутся только данные за {{ selectedLabel }}. Во время
          переиндексации поиск может временно отвечать медленнее.
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn
            variant="text"
            :disabled="cleaning"
            @click="confirmDialog = false"
          >
            Отмена
          </v-btn>
          <v-btn color="error" :loading="cleaning" @click="runCleanup">
            Удалить
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </div>
</template>

<script lang="ts" setup>
import { computed, onMounted, ref, watch } from "vue";
import prettyBytes from "pretty-bytes";
import APIClient, { type CleanupResult } from "@/apiClient";
import { formatDateLong } from "@/filters";
import { EventBus } from "./EventBus";
import { useRootStore } from "@/stores";

const store = useRootStore();
const retention = ref(15);
const preview = ref<CleanupResult | null>(null);
const lastResult = ref<CleanupResult | null>(null);
const loadingPreview = ref(false);
const cleaning = ref(false);
const confirmDialog = ref(false);

const labels: Record<number, string> = {
  15: "последние 15 минут",
  60: "последний час",
  120: "последние 2 часа",
};
const selectedLabel = computed(() => labels[retention.value]);
const formatBytes = (bytes: number) =>
  prettyBytes(bytes, { maximumFractionDigits: 1, binary: true });
const errorMessage = (error: unknown) =>
  error instanceof Error ? error.message : String(error);

async function loadPreview() {
  loadingPreview.value = true;
  try {
    preview.value = await APIClient.getCleanupPreview(retention.value);
  } catch (error) {
    EventBus.emit(
      "showError",
      `Не удалось получить расчёт очистки: ${errorMessage(error)}`,
    );
  } finally {
    loadingPreview.value = false;
  }
}

async function runCleanup() {
  cleaning.value = true;
  try {
    lastResult.value = await APIClient.cleanup(retention.value);
    confirmDialog.value = false;
    await Promise.all([
      store.updateStatus(),
      store.updatePcaps(),
      store.updateTags(),
      store.updateConverters(),
    ]);
    await loadPreview();
  } catch (error) {
    EventBus.emit("showError", `Очистка не выполнена: ${errorMessage(error)}`);
  } finally {
    cleaning.value = false;
  }
}

watch(retention, () => {
  lastResult.value = null;
  void loadPreview();
});
onMounted(() => void loadPreview());
</script>

<style scoped>
.cleanup-page {
  max-width: 900px;
}
</style>
