// 手动清单导入状态：文件解析出来的大批量目标单独存放在 importedTargets（不塞进 textarea），
// 避免几万行文本被 Vue 响应式绑定到 textarea 导致页面卡顿。
import { computed, ref } from "vue";
import { parseTargetFile } from "../manualImport.js";

const keyOf = (s) => String(s ?? "").trim().toLowerCase();

export function useManualImport(getText, options = {}) {
  const imported = ref([]);
  const meta = ref(null);
  const error = ref("");
  const busy = ref(false);

  const textLines = computed(() =>
    String(getText?.() ?? "")
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const textCount = computed(() => textLines.value.length);
  const totalCount = computed(() => textLines.value.length + imported.value.length);
  const allTargets = computed(() => [...textLines.value, ...imported.value]);

  async function importFile(file) {
    if (!file || busy.value) return;
    error.value = "";
    busy.value = true;
    try {
      let text;
      if (typeof file.text === "function") {
        text = await file.text();
      } else {
        text = await new Promise((resolve, reject) => {
          const fr = new FileReader();
          fr.onload = () => resolve(String(fr.result || ""));
          fr.onerror = () => reject(fr.error || new Error("读取文件失败"));
          fr.readAsText(file);
        });
      }
      const parsed = parseTargetFile(file.name || "file", text);
      const seen = new Set([...textLines.value, ...imported.value].map(keyOf));
      const fresh = [];
      let duplicates = 0;
      for (const raw of parsed.targets) {
        const s = String(raw ?? "").trim();
        const k = keyOf(s);
        if (!k) continue;
        if (seen.has(k)) {
          duplicates++;
          continue;
        }
        seen.add(k);
        fresh.push(s);
      }
      imported.value = [...imported.value, ...fresh];
      meta.value = {
        format: parsed.format,
        column: parsed.column,
        skipped: parsed.skipped || 0,
        fileName: file.name || "file",
        source: "file",
        added: fresh.length,
        duplicates,
      };
      const note = [];
      if (duplicates) note.push(`重复跳过 ${duplicates} 条`);
      if (parsed.skipped) note.push(`空/注释 ${parsed.skipped} 条`);
      meta.value.note = note.join("，");
      if (!fresh.length) {
        error.value = `文件里的 ${parsed.targets.length} 条目标已全部存在，没有新增`;
      }
    } catch (e) {
      error.value = String(e?.message || e || "导入失败");
    } finally {
      busy.value = false;
    }
  }

  function loadImported(lines, extra = {}) {
    imported.value = (lines || []).map((s) => String(s ?? "").trim()).filter(Boolean);
    meta.value = {
      format: "task",
      column: "",
      source: "task",
      fileName: "",
      count: imported.value.length,
      ...extra,
    };
    error.value = "";
  }

  function clearImported() {
    imported.value = [];
    meta.value = null;
    error.value = "";
  }

  function reset() {
    clearImported();
    busy.value = false;
  }

  return {
    importedTargets: imported,
    importMeta: meta,
    importError: error,
    importBusy: busy,
    textCount,
    totalCount,
    allTargets,
    importFile,
    loadImported,
    clearImported,
    reset,
  };
}
