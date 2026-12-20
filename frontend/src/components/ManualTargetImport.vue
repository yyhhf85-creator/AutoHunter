<script setup>
import { computed, ref } from "vue";

const props = defineProps({
  count: { type: Number, default: 0 },
  meta: { type: Object, default: null },
  error: { type: String, default: "" },
  busy: { type: Boolean, default: false },
});
const emit = defineEmits(["pick", "clear"]);

const inputEl = ref(null);

const label = computed(() => {
  const source = props.meta?.source;
  const prefix = source === "task" ? "已载入现有" : "已导入";
  return `${prefix} ${props.count} 条`;
});
const tip = computed(() => {
  const m = props.meta || {};
  const bits = [];
  if (m.fileName) bits.push(m.fileName);
  if (m.format && m.format !== "task") bits.push(String(m.format).toUpperCase());
  if (m.column) bits.push(`列：${m.column}`);
  if (m.note) bits.push(m.note);
  return bits.join(" · ");
});

function openPicker() {
  if (props.busy) return;
  inputEl.value?.click();
}
function onChange(e) {
  const f = e.target.files?.[0];
  // 清空 value，保证同一个文件改完还能再次选择导入
  e.target.value = "";
  if (f) emit("pick", f);
}
function clear() {
  emit("clear");
}
</script>

<template>
  <div class="manual-import-bar">
    <input
      ref="inputEl"
      class="manual-import-input"
      type="file"
      accept=".csv,.tsv,.json,.txt,text/csv,text/plain,application/json"
      tabindex="-1"
      aria-hidden="true"
      @change="onChange"
    />
    <button type="button" class="mini-action manual-import-btn" :disabled="busy" @click="openPicker">
      {{ busy ? "解析中…" : "导入 CSV / JSON" }}
    </button>
    <span v-if="count" class="manual-import-info" :title="tip">
      {{ label }}
      <small v-if="meta?.fileName">（{{ meta.fileName }}）</small>
      <button type="button" class="linkish-danger" @click="clear">移除</button>
    </span>
    <span v-else class="manual-import-tip">大批量清单建议用文件导入，不占文本框、不卡顿（支持 CSV / TSV / JSON / TXT）</span>
  </div>
  <p v-if="error" class="field-hint warn-hint">{{ error }}</p>
</template>
