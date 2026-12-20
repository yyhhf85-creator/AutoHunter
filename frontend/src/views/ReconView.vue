<script setup>
import { computed, onMounted, onUnmounted, reactive, ref } from "vue";
import { api, authRoleRef } from "../api.js";

const writable = computed(() => authRoleRef.value === "full");
const overview = ref({ total: 0, taken: 0, available: 0, pools: {}, audit_pending: 0, tasks: {} });
const health = ref(null);
const tasks = ref([]);
const config = ref({ default_engine: "fofa", max_pages: 20, page_size: 100, default_intent_mode: "", engines: {}, available_engines: [] });
const assets = ref([]);
const total = ref(0);
const page = ref(1);
const limit = 30;
const loadingAssets = ref(false);
const toastMsg = ref("");
const busyIds = ref(new Set());

function toast(m, ms = 2600) {
  toastMsg.value = m;
  setTimeout(() => { if (toastMsg.value === m) toastMsg.value = ""; }, ms);
}

const POOL_META = {
  standard: { label: "待挖池", hint: "按评分排序，高分优先挖" },
  pending_audit: { label: "疑似静态待审", hint: "疑似静态，人工确认" },
  unreachable: { label: "不可达", hint: "连接失败/超时，单独放" },
  rejected: { label: "纯静态淘汰", hint: "两轮快测确认无攻击面" },
};
const SITE_META = {
  static_showcase: "静态展示",
  spa: "前端 SPA",
  dynamic_app: "动态应用",
  exposed: "暴露点命中",
  unknown: "未知/待确认",
};
const TASK_STATUS = { created: "未启动", running: "运行中", paused: "已暂停", done: "已完成" };
const AUDIT_LABEL = { pending: "待人工审计", accepted: "人工已通过", rejected: "人工已淘汰" };

const filters = reactive({ pool: "", q: "", task_id: "", sort: "score" });
const showCreate = ref(false);
const creating = ref(false);
const form = reactive({
  name: "", src_type: "edusrc", engine: "", query: "", intent_mode: "",
  max_pages: 20, page_size: 100,
});
const editingTask = ref(null);
const savingEdit = ref(false);
const editRunning = computed(() => !!editingTask.value && (editingTask.value.running || editingTask.value.status === "running"));
const editForm = reactive({ name: "", query: "", max_pages: 20, page_size: 100 });
const showConfig = ref(false);
const savingCfg = ref(false);
const cfgForm = reactive({ default_engine: "fofa", max_pages: 20, page_size: 100, default_intent_mode: "", engines: {} });
const detail = ref(null);
const auditTarget = ref(null);
const auditNote = ref("");
const auditPreset = ref("");

const pageCount = computed(() => Math.max(1, Math.ceil(total.value / limit)));
const hasRunning = computed(() => tasks.value.some((t) => t.running || t.status === "running"));
const poolCount = (p) => Number(overview.value?.pools?.[p] || 0);

async function refreshOverview() {
  try { overview.value = await api.reconOverview(); } catch { /* ignore */ }
}
async function refreshTasks() {
  try { const r = await api.reconTasks(); tasks.value = r?.items || []; } catch { /* ignore */ }
}
async function refreshHealth() {
  try { health.value = await api.reconHealth(); } catch { /* ignore */ }
}
async function refreshConfig() {
  try {
    const c = await api.reconConfig();
    config.value = c;
    if (!form.engine) { form.max_pages = c.max_pages ?? 20; form.page_size = c.page_size ?? 100; }
  } catch { /* ignore */ }
}
async function loadAssets(p = page.value, background = false) {
  if (!background) loadingAssets.value = true;
  try {
    const res = await api.reconAssets({
      pool: filters.pool, q: filters.q.trim(), task_id: filters.task_id,
      sort: filters.sort, page: p, limit,
    });
    assets.value = res?.items || [];
    total.value = res?.total || 0;
    page.value = p;
  } catch (e) {
    if (!background) toast("资产库加载失败：" + String(e.message || e).replace(/^\d+\s*/, ""));
  } finally {
    loadingAssets.value = false;
  }
}
async function loadAll() {
  await Promise.all([refreshOverview(), refreshTasks(), refreshConfig(), refreshHealth()]);
  await loadAssets(1);
}
function setPool(p) {
  filters.pool = p;
  loadAssets(1);
}
function taskName(id) {
  const t = tasks.value.find((x) => x.id === id);
  return t ? t.name : "—";
}

async function createTask() {
  if (!form.query.trim()) { toast("请填写查询语法或搜集意图"); return; }
  creating.value = true;
  try {
    await api.reconCreateTask({
      name: form.name.trim(), src_type: form.src_type, engine: form.engine,
      query: form.query.trim(), intent_mode: form.intent_mode,
      max_pages: Number(form.max_pages) || 20, page_size: Number(form.page_size) || 100,
      auto_start: true,
    });
    toast("测绘任务已创建并开始运行");
    form.name = ""; form.query = "";
    showCreate.value = false;
    await loadAll();
  } catch (e) {
    toast("创建失败：" + String(e.message || e).replace(/^\d+\s*/, ""));
  } finally {
    creating.value = false;
  }
}
async function startTask(t) {
  try { await api.reconStartTask(t.id); toast("已启动"); await loadAll(); }
  catch (e) { toast("启动失败：" + String(e.message || e).replace(/^\d+\s*/, "")); }
}
async function pauseTask(t) {
  try { await api.reconPauseTask(t.id); toast("已暂停"); await loadAll(); }
  catch (e) { toast("暂停失败：" + String(e.message || e).replace(/^\d+\s*/, "")); }
}
async function removeTask(t) {
  if (!confirm(`确认删除测绘任务「${t.name}」？\n该任务发现且尚未被 Hunter 取走的资产会一并删除。`)) return;
  try { await api.reconDeleteTask(t.id); toast("已删除"); await loadAll(); }
  catch (e) { toast("删除失败：" + String(e.message || e).replace(/^\d+\s*/, "")); }
}
function openEdit(t) {
  editingTask.value = t;
  editForm.name = t.name || "";
  editForm.query = t.query || "";
  editForm.max_pages = t.max_pages ?? 20;
  editForm.page_size = t.page_size ?? 100;
}
async function saveEdit() {
  const t = editingTask.value;
  if (!t) return;
  if (!editForm.query.trim()) { toast("查询语法/意图不能为空"); return; }
  savingEdit.value = true;
  try {
    const payload = {
      name: editForm.name.trim(),
      max_pages: Number(editForm.max_pages) || 20,
    };
    if (!editRunning.value) {
      payload.query = editForm.query.trim();
      payload.page_size = Number(editForm.page_size) || 100;
    }
    await api.reconUpdateTask(t.id, payload);
    toast(editRunning.value ? "任务已更新（运行中只应用名称/最大页数）" : "任务已更新");
    editingTask.value = null;
    await loadAll();
  } catch (e) {
    toast("保存失败：" + String(e.message || e).replace(/^\d+\s*/, ""));
  } finally {
    savingEdit.value = false;
  }
}

function openConfig() {
  const c = config.value || {};
  cfgForm.default_engine = c.default_engine || "fofa";
  cfgForm.max_pages = c.max_pages ?? 20;
  cfgForm.page_size = c.page_size ?? 100;
  cfgForm.default_intent_mode = c.default_intent_mode || "";
  const eng = {};
  for (const meta of (c.available_engines || [])) {
    const cur = (c.engines || {})[meta.name] || {};
    eng[meta.name] = {
      display_name: cur.display_name || meta.display_name || meta.name,
      key: "", key_set: !!cur.key_set,
      base_url: cur.base_url || "",
      default_base_url: cur.default_base_url || "",
    };
  }
  cfgForm.engines = eng;
  showConfig.value = true;
}
async function saveConfig() {
  savingCfg.value = true;
  try {
    const engines = {};
    for (const [name, e] of Object.entries(cfgForm.engines || {})) {
      const patch = { base_url: (e.base_url || "").trim() };
      if ((e.key || "").trim().length >= 4) patch.key = e.key.trim();
      engines[name] = patch;
    }
    const res = await api.reconSaveConfig({
      default_engine: cfgForm.default_engine,
      max_pages: Number(cfgForm.max_pages) || 20,
      page_size: Number(cfgForm.page_size) || 100,
      default_intent_mode: cfgForm.default_intent_mode || "",
      engines,
    });
    config.value = res;
    toast("测绘配置已保存");
    showConfig.value = false;
  } catch (e) {
    toast("保存失败：" + String(e.message || e).replace(/^\d+\s*/, ""));
  } finally {
    savingCfg.value = false;
  }
}

async function openDetail(a) {
  try { detail.value = await api.reconAsset(a.id); }
  catch (e) { toast("加载详情失败：" + String(e.message || e).replace(/^\d+\s*/, "")); }
}
function openAudit(a) {
  auditTarget.value = a;
  auditNote.value = "";
}
async function submitAudit(action) {
  const a = auditTarget.value;
  if (!a) return;
  const s = new Set(busyIds.value); s.add(a.id); busyIds.value = s;
  try {
    await api.reconAudit(a.id, action, auditNote.value.trim());
    toast({ standard: "已通过并放入待挖池（按评分排序）", reject: "已人工淘汰", reopen: "已放回待审计" }[action] || "已处理");
    auditTarget.value = null;
    await Promise.all([refreshOverview(), loadAssets(page.value)]);
  } catch (e) {
    toast("操作失败：" + String(e.message || e).replace(/^\d+\s*/, ""));
  } finally {
    const t = new Set(busyIds.value); t.delete(a.id); busyIds.value = t;
  }
}

function prettyTs(v) { return v ? String(v).slice(0, 19).replace("T", " ") : ""; }
function scoreCls(v) { return v >= 5 ? "hot" : v >= 1 ? "mid" : "low"; }
function hostHref(a) { return a.url || ("http://" + a.host); }
function shortText(v, n = 160) { const s = String(v || ""); return s.length > n ? s.slice(0, n) + "…" : s; }

let pollTimer = null;
onMounted(async () => {
  await loadAll();
  pollTimer = setInterval(async () => {
    await Promise.all([refreshOverview(), refreshTasks(), refreshHealth()]);
    if (hasRunning.value) loadAssets(page.value, true);
  }, 4000);
});
onUnmounted(() => { clearInterval(pollTimer); pollTimer = null; });
</script>

<template>
  <section class="view recon-view">
    <header class="page-head">
      <div>
        <h2>资产测绘</h2>
        <p class="page-sub">独立测绘 Agent：多引擎搜集 → 画像与两轮静态快测 → 评分分流 → 资产库供 Hunter 取用</p>
      </div>
      <div class="head-actions">
        <button v-if="writable" type="button" class="head-action" @click="openConfig">测绘设置</button>
        <button v-if="writable" type="button" class="head-action recon-new-btn" @click="showCreate = !showCreate">
          {{ showCreate ? "收起" : "+ 新建测绘任务" }}
        </button>
      </div>
    </header>

    <div v-if="health" class="recon-health" :class="{ warn: (health.llm?.quota_errors || 0) > 0 || (health.llm?.error_rate || 0) >= 0.2 }">
      <b>运行健康</b>
      <span>模型 {{ health.llm?.window_minutes || 15 }} 分钟：{{ health.llm?.rounds || 0 }} 轮 · 错误 {{ health.llm?.errors || 0 }}（{{ Math.round((health.llm?.error_rate || 0) * 100) }}%）</span>
      <span>强制收敛 {{ health.llm?.forced_finish || 0 }}</span>
      <span>挖掘扫描 {{ health.targets?.scanning || 0 }} · 排队 {{ health.targets?.queued || 0 }}</span>
      <span v-if="(health.llm?.quota_errors || 0) > 0" class="rh-bad">额度/余额错误 {{ health.llm.quota_errors }}</span>
      <span v-for="(w, i) in (health.warnings || [])" :key="i" class="rh-bad">{{ w }}</span>
    </div>

    <div class="recon-stats">
      <button type="button" class="recon-stat" :class="{ active: filters.pool === '' }" @click="setPool('')">
        <span class="rs-label">全部资产</span>
        <b>{{ overview.total || 0 }}</b>
        <small>可用 {{ overview.available || 0 }} · 已被取走 {{ overview.taken || 0 }}</small>
      </button>
      <button v-for="(meta, key) in POOL_META" :key="key" type="button" class="recon-stat"
        :class="[`pool-${key}`, { active: filters.pool === key }]" @click="setPool(key)">
        <span class="rs-label">{{ meta.label }}</span>
        <b>{{ poolCount(key) }}</b>
        <small>{{ meta.hint }}</small>
      </button>
    </div>

    <section v-if="showCreate" class="recon-panel">
      <header class="recon-panel-head">
        <b>新建测绘任务</b>
        <small>先选引擎和写法；语法模式原样请求，意图模式由 LLM 转成语法并逐轮演化</small>
      </header>
      <div class="recon-form-grid">
        <label>任务名称
          <input v-model="form.name" placeholder="例：某高校统一身份认证资产测绘" />
        </label>
        <label>SRC 口径
          <select v-model="form.src_type">
            <option value="edusrc">EduSRC</option>
            <option value="enterprise">企业 SRC</option>
          </select>
        </label>
        <label>测绘引擎
          <select v-model="form.engine">
            <option value="">系统默认（{{ config.default_engine || "fofa" }}）</option>
            <option v-for="eng in (config.available_engines || [])" :key="eng.name" :value="eng.name">
              {{ eng.display_name || eng.name }}
            </option>
          </select>
        </label>
        <label>查询写法
          <select v-model="form.intent_mode">
            <option value="">自动判断</option>
            <option value="syntax">查询语法（引擎官网语法）</option>
            <option value="intent">大白话意图（LLM 演化）</option>
          </select>
        </label>
        <label class="span2">查询语法 / 搜集意图
          <textarea v-model="form.query" rows="3" :placeholder="form.intent_mode === 'intent'
            ? '例：找全国高校带管理后台的资产，优先能直接打进的暴露面'
            : '例：title=&quot;统一身份认证&quot; && domain=&quot;edu.cn&quot;'"></textarea>
        </label>
        <label>最大页数
          <input v-model.number="form.max_pages" type="number" min="1" max="5000" />
        </label>
        <label>每页条数
          <input v-model.number="form.page_size" type="number" min="1" max="1000" />
        </label>
      </div>
      <p class="field-hint">
        测绘所需引擎 Key 在「测绘设置」中独立配置，Hunter 侧不再保存任何测绘 Key。
        每个资产会经过探活画像 + 两轮静态快测（页面资源测绘 / 潜在漏洞点探测）后分流到
        待挖池（standard）、pending_audit、unreachable 或 rejected。
      </p>
      <div class="recon-form-actions">
        <button type="button" class="primary" :disabled="creating" @click="createTask">
          {{ creating ? "创建中…" : "创建并开始测绘" }}
        </button>
      </div>
    </section>

    <section class="recon-section">
      <header class="recon-section-head">
        <b>测绘任务</b>
        <small>{{ tasks.length }} 个 · 运行中 {{ overview.running_tasks || 0 }}</small>
      </header>
      <div v-if="!tasks.length" class="empty">
        还没有测绘任务
        <span class="hint">点右上角「新建测绘任务」，或先到「测绘设置」配置引擎 Key</span>
      </div>
      <div v-else class="recon-task-list">
        <div v-for="t in tasks" :key="t.id" class="recon-task-card" :class="{ live: t.status === 'running' }">
          <div class="rt-main">
            <div class="rt-title">
              <span v-if="t.status === 'running'" class="pulse"></span>
              <b>{{ t.name }}</b>
              <span class="badge" :class="t.status">{{ TASK_STATUS[t.status] || t.status }}</span>
              <span class="recon-chip">{{ t.src_type === "enterprise" ? "企业SRC" : "EduSRC" }}</span>
              <span class="recon-chip">{{ t.engine }}</span>
            </div>
            <div class="rt-query">{{ t.query }}</div>
            <div class="rt-progress">{{ t.progress_text || "等待启动" }}</div>
            <div v-if="t.current_query && t.current_query !== t.query" class="rt-query current">
              当前语法：{{ t.current_query }}
            </div>
            <div class="rt-meta">
              <span>页数 {{ t.pages_fetched }}/{{ t.max_pages }}</span>
              <span>候选 {{ t.total_candidates }}</span>
              <span>新入库 {{ t.total_new }}</span>
              <span v-if="t.last_error" class="rt-err">最近错误：{{ shortText(t.last_error, 120) }}</span>
            </div>
          </div>
          <div v-if="writable" class="rt-actions">
            <button type="button" class="mini-action" @click="openEdit(t)">编辑</button>
            <button v-if="t.status === 'running'" type="button" class="mini-action" @click="pauseTask(t)">暂停</button>
            <button v-else type="button" class="mini-action" @click="startTask(t)">{{ t.status === "done" ? "重新测绘" : "启动" }}</button>
            <button type="button" class="mini-action danger" @click="removeTask(t)">删除</button>
          </div>
        </div>
      </div>
    </section>

    <section class="recon-section">
      <header class="recon-section-head">
        <b>资产库</b>
        <small>共 {{ total }} 条{{ filters.pool ? `（${POOL_META[filters.pool]?.label}）` : "" }} · 点行首查看探测详情</small>
      </header>
      <div class="recon-filters">
        <input v-model="filters.q" placeholder="搜索 host / 标题 / 单位 / 评分原因" @keyup.enter="loadAssets(1)" />
        <select v-model="filters.task_id" @change="loadAssets(1)">
          <option value="">全部测绘任务</option>
          <option v-for="t in tasks" :key="t.id" :value="t.id">{{ t.name }}</option>
        </select>
        <select v-model="filters.sort" @change="loadAssets(1)">
          <option value="score">按评分排序</option>
          <option value="created">按入库时间</option>
        </select>
        <button type="button" class="mini-action" @click="loadAssets(1)">刷新</button>
      </div>
      <div class="recon-pool-tabs" role="tablist">
        <button type="button" :class="{ active: filters.pool === '' }" @click="setPool('')">全部</button>
        <button v-for="(meta, key) in POOL_META" :key="key" type="button"
          :class="[`tab-${key}`, { active: filters.pool === key }]" @click="setPool(key)">
          {{ meta.label }} <i>{{ poolCount(key) }}</i>
        </button>
      </div>

      <div v-if="loadingAssets && !assets.length" class="empty sm">正在加载资产库…</div>
      <div v-else-if="!assets.length" class="empty sm">当前筛选条件下没有资产</div>
      <div v-else class="recon-table-wrap">
        <table class="recon-table">
          <thead>
            <tr>
              <th>资产</th>
              <th>评分</th>
              <th>站点类型</th>
              <th>归属</th>
              <th>池 / 状态</th>
              <th class="col-actions">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="a in assets" :key="a.id" :class="`row-${a.pool}`">
              <td class="col-asset">
                <a class="asset-host" :href="hostHref(a)" target="_blank" rel="noopener noreferrer">{{ a.host }}</a>
                <div class="asset-title" :title="a.title">{{ shortText(a.title || "（无标题）", 60) }}</div>
                <div v-if="a.org" class="asset-org">{{ shortText(a.org, 50) }}</div>
              </td>
              <td class="col-score">
                <b class="score-num" :class="scoreCls(a.score)">{{ Number(a.score).toFixed(1) }}</b>
                <div class="score-reason" :title="a.reason">{{ shortText(a.reason, 70) }}</div>
              </td>
              <td class="col-type">
                <span class="site-type" :class="`st-${a.site_type || 'unknown'}`">{{ SITE_META[a.site_type] || a.site_type || "未知" }}</span>
                <div class="type-conf">{{ a.confidence }} · {{ a.static_verdict }}</div>
              </td>
              <td class="col-owner">
                <div>{{ a.school || "—" }}</div>
                <small>{{ a.is_edu === true ? "教育" : a.is_edu === false ? "非教育" : "归属待定" }}</small>
              </td>
              <td class="col-pool">
                <span class="pool-badge" :class="`pb-${a.pool}`">{{ POOL_META[a.pool]?.label || a.pool }}</span>
                <div v-if="a.pool === 'pending_audit'" class="pool-sub">{{ AUDIT_LABEL[a.audit_status] || "待人工审计" }}</div>
                <div v-else-if="a.taken_by" class="pool-sub taken">已被 Hunter 取走</div>
                <div v-else class="pool-sub">未取走</div>
                <div class="pool-reason" :title="a.pool_reason">{{ shortText(a.pool_reason, 60) }}</div>
              </td>
              <td class="col-actions">
                <button type="button" class="mini-action" @click="openDetail(a)">详情</button>
                <template v-if="writable && a.pool === 'pending_audit'">
                  <button type="button" class="mini-action ok" :disabled="busyIds.has(a.id)" @click="openAudit(a)">人工审计</button>
                </template>
                <template v-else-if="writable">
                  <button type="button" class="mini-action" :disabled="busyIds.has(a.id)" @click="openAudit(a)">调整</button>
                </template>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="total > limit" class="recon-pager">
        <button type="button" class="mini-action" :disabled="page <= 1" @click="loadAssets(page - 1)">上一页</button>
        <span>第 {{ page }} / {{ pageCount }} 页</span>
        <button type="button" class="mini-action" :disabled="page >= pageCount" @click="loadAssets(page + 1)">下一页</button>
      </div>
    </section>

    <!-- 详情弹窗 -->
    <Teleport to="body">
      <div v-if="detail" class="modal-mask" @click.self="detail = null">
        <div class="recon-detail" role="dialog" aria-modal="true">
          <header class="rd-head">
            <div>
              <h3>{{ detail.host }}</h3>
              <p>
                <span class="pool-badge" :class="`pb-${detail.pool}`">{{ POOL_META[detail.pool]?.label || detail.pool }}</span>
                <span class="recon-chip">评分 {{ Number(detail.score).toFixed(1) }}</span>
                <span class="recon-chip">{{ SITE_META[detail.site_type] || detail.site_type }}</span>
                <span class="recon-chip">置信度 {{ detail.confidence || "—" }}</span>
              </p>
            </div>
            <button type="button" class="icon-btn" @click="detail = null">×</button>
          </header>
          <div class="rd-body">
            <section class="rd-block">
              <h4>分流结论</h4>
              <p class="rd-line"><b>池：</b>{{ POOL_META[detail.pool]?.label || detail.pool }} · {{ detail.pool_reason }}</p>
              <p class="rd-line"><b>评分原因：</b>{{ detail.reason }}</p>
              <p class="rd-line"><b>归属：</b>{{ detail.school || "—" }}（is_edu={{ detail.is_edu === null ? "未知" : detail.is_edu }}） · 发现任务：{{ taskName(detail.recon_task_id) }}</p>
              <p v-if="detail.audit_note" class="rd-line"><b>人工审计备注：</b>{{ detail.audit_note }}（{{ prettyTs(detail.audited_at) }}）</p>
              <p v-if="detail.taken_by" class="rd-line"><b>已被 Hunter 取走：</b>任务 {{ detail.taken_by }} · {{ prettyTs(detail.taken_at) }}</p>
              <p v-if="detail.signals?.discovered_via" class="rd-line"><b>发现方式：</b>由已淘汰静态页跳转跟进（{{ detail.signals.discovered_via.replace("jump:", "") }}）</p>
            </section>

            <section class="rd-block">
              <h4>探活与页面信号（Round 1）</h4>
              <div class="rd-kv">
                <span>HTTP</span><b>{{ detail.signals?.fetch?.status ?? "—" }}</b>
                <span>Server</span><b>{{ detail.signals?.fetch?.server || "—" }}</b>
                <span>标题</span><b>{{ detail.signals?.round1?.title || "—" }}</b>
                <span>表单 / 密码框</span><b>{{ detail.signals?.round1?.forms ?? 0 }} / {{ detail.signals?.round1?.password_inputs ?? 0 }}</b>
                <span>JS 拉取 / 失败</span><b>{{ detail.signals?.round1?.js_fetched ?? 0 }} / {{ detail.signals?.round1?.js_failed ?? 0 }}</b>
                <span>框架指纹</span><b>{{ (detail.signals?.round1?.frameworks || []).join("、") || "—" }}</b>
                <span>SPA 特征</span><b>{{ detail.signals?.round1?.spa_detected ? "是" : "否" }}</b>
                <span>robots / sitemap</span><b>{{ detail.signals?.round1?.robots?.exists ? "有" : "无" }} / {{ detail.signals?.round1?.sitemap?.exists ? "有" : "无" }}</b>
              </div>
              <p v-if="(detail.signals?.round1?.fingerprints || []).length" class="rd-line">
                <b>指纹库匹配：</b>
                <span v-for="f in detail.signals.round1.fingerprints" :key="f.id" class="rd-code" :title="f.evidence">
                  {{ f.name }} · {{ f.category }} · +{{ f.score }}
                </span>
              </p>
              <p v-if="(detail.signals?.round1?.api_paths || []).length" class="rd-line">
                <b>接口/后台路径：</b><code v-for="p in detail.signals.round1.api_paths.slice(0, 15)" :key="p" class="rd-code">{{ p }}</code>
              </p>
              <p v-if="(detail.signals?.round1?.secrets || []).length" class="rd-line">
                <b>疑似密钥/凭据：</b>
                <span v-for="(s, i) in detail.signals.round1.secrets" :key="i" class="rd-code">{{ s.type }} @ {{ s.source }}（{{ s.sample }}）</span>
              </p>
              <p v-if="(detail.signals?.surface_signals || []).length" class="rd-line">
                <b>攻击面信号：</b>
                <span v-for="(s, i) in detail.signals.surface_signals" :key="i" class="rd-signal">{{ s.detail }}</span>
              </p>
              <p v-if="detail.signals?.round1?.redirected_to" class="rd-line">
                <b>跳转目标：</b><code class="rd-code">{{ detail.signals.round1.redirected_to }}</code>
              </p>
              <p v-if="(detail.signals?.round1?.jump_candidates || []).length" class="rd-line">
                <b>页面中的跳转/外链候选：</b>
                <span v-for="(j, i) in detail.signals.round1.jump_candidates" :key="i" class="rd-code" :title="j.url">{{ j.host }}（{{ j.via }}）</span>
              </p>
            </section>

            <section class="rd-block">
              <h4>潜在漏洞点探测（Round 2）</h4>
              <p v-if="detail.signals?.round2?.skipped" class="rd-line muted">{{ detail.signals?.round2?.skip_reason }}</p>
              <template v-else>
                <p v-if="(detail.signals?.confirmed_hits || []).length" class="rd-line">
                  <b>确认命中：</b>
                  <span v-for="(c, i) in detail.signals.confirmed_hits" :key="i" class="rd-hit">{{ c.label }}（{{ c.path }}）{{ c.evidence }}</span>
                </p>
                <table v-if="(detail.signals?.round2?.checks || []).length" class="rd-checks">
                  <thead><tr><th>探测点</th><th>HTTP</th><th>结论</th><th>证据</th></tr></thead>
                  <tbody>
                    <tr v-for="c in detail.signals.round2.checks" :key="c.path" :class="{ hit: c.hit }">
                      <td><code>{{ c.path }}</code></td>
                      <td>{{ c.status || "—" }}</td>
                      <td>{{ c.hit ? "命中" : (c.error ? "请求异常" : "无") }}</td>
                      <td>{{ c.evidence || c.error || "—" }}</td>
                    </tr>
                  </tbody>
                </table>
              </template>
              <p v-if="detail.signals?.uncertain_reason" class="rd-line"><b>不确定原因：</b>{{ detail.signals.uncertain_reason }}</p>
            </section>
          </div>
          <footer class="rd-foot">
            <button type="button" class="mini-action" @click="detail = null">关闭</button>
            <template v-if="writable">
              <button type="button" class="mini-action ok" @click="openAudit(detail); detail = null">人工调整分流</button>
            </template>
          </footer>
        </div>
      </div>
    </Teleport>

    <!-- 编辑测绘任务弹窗 -->
    <Teleport to="body">
      <div v-if="editingTask" class="modal-mask" @click.self="editingTask = null">
        <div class="del-modal recon-edit-modal" role="dialog" aria-modal="true">
          <h3 class="del-title">编辑测绘任务 · {{ editingTask.name }}</h3>
          <label class="recon-edit-field">
            <span>任务名称</span>
            <input v-model="editForm.name" />
          </label>
          <label class="recon-edit-field">
            <span>查询语法 / 搜集意图</span>
            <textarea v-model="editForm.query" rows="3" :disabled="editRunning"></textarea>
          </label>
          <div class="recon-edit-grid">
            <label class="recon-edit-field">
              <span>最大页数</span>
              <input v-model.number="editForm.max_pages" type="number" min="1" max="5000" />
            </label>
            <label class="recon-edit-field">
              <span>每页条数</span>
              <input v-model.number="editForm.page_size" type="number" min="1" max="1000" :disabled="editRunning" />
            </label>
          </div>
          <p class="field-hint">{{ editRunning ? "任务运行中只能修改名称/最大页数；查询语法与每页条数请先暂停。" : "修改查询或每页条数会从第 1 页重新翻页（已入库 host 自动跳过）。" }}</p>
          <div class="recon-audit-actions">
            <button type="button" class="mini-action ok" :disabled="savingEdit" @click="saveEdit">{{ savingEdit ? "保存中…" : "保存" }}</button>
            <button type="button" class="mini-action" @click="editingTask = null">取消</button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- 人工审计弹窗 -->
    <Teleport to="body">
      <div v-if="auditTarget" class="modal-mask" @click.self="auditTarget = null">
        <div class="del-modal recon-audit-modal" role="dialog" aria-modal="true">
          <h3 class="del-title">人工审计 · {{ auditTarget.host }}</h3>
          <p class="del-desc">
            当前池：<b>{{ POOL_META[auditTarget.pool]?.label || auditTarget.pool }}</b><br />
            <span class="recon-audit-reason">{{ auditTarget.pool_reason }}</span>
          </p>
          <p class="del-warn">待审计资产只做人工处置，不做自动复测。通过后进入 Hunter 可取的池；淘汰则永不入队。</p>
          <label class="del-field">
            <span>审计备注（可选）</span>
            <textarea v-model="auditNote" rows="2" placeholder="例：登录页背后是自研认证，值得挖；或：确认纯静态官网，淘汰"></textarea>
          </label>
          <div class="recon-audit-actions">
            <button type="button" class="mini-action ok" :disabled="busyIds.has(auditTarget.id)" @click="submitAudit('standard')">通过 · 进入待挖池</button>
            <button type="button" class="mini-action danger" :disabled="busyIds.has(auditTarget.id)" @click="submitAudit('reject')">淘汰</button>
            <button v-if="auditTarget.pool !== 'pending_audit'" type="button" class="mini-action" :disabled="busyIds.has(auditTarget.id)" @click="submitAudit('reopen')">放回待审计</button>
            <button type="button" class="mini-action" @click="auditTarget = null">取消</button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- 测绘设置弹窗 -->
    <Teleport to="body">
      <div v-if="showConfig" class="modal-mask" @click.self="showConfig = false">
        <div class="recon-detail recon-config-modal" role="dialog" aria-modal="true">
          <header class="rd-head">
            <div>
              <h3>测绘设置</h3>
              <p class="rd-sub">测绘 Agent 独立配置，与 Hunter 设置分离；Key 只存在测绘侧</p>
            </div>
            <button type="button" class="icon-btn" @click="showConfig = false">×</button>
          </header>
          <div class="rd-body">
            <div class="recon-form-grid">
              <label>默认引擎
                <select v-model="cfgForm.default_engine">
                  <option v-for="eng in (config.available_engines || [])" :key="eng.name" :value="eng.name">
                    {{ eng.display_name || eng.name }}
                  </option>
                </select>
              </label>
              <label>默认搜集方式
                <select v-model="cfgForm.default_intent_mode">
                  <option value="">自动判断</option>
                  <option value="syntax">查询语法</option>
                  <option value="intent">自然语言意图</option>
                </select>
              </label>
              <label>默认最大页数 <input v-model.number="cfgForm.max_pages" type="number" min="1" max="5000" /></label>
              <label>默认每页条数 <input v-model.number="cfgForm.page_size" type="number" min="1" max="1000" /></label>
            </div>
            <h4 class="rd-subhead">各引擎 Key / 端点</h4>
            <div v-for="(eng, name) in cfgForm.engines" :key="name" class="recon-engine-card">
              <div class="re-head">
                <b>{{ eng.display_name || name }}</b>
                <i :class="{ on: eng.key_set }">{{ eng.key_set ? "已配置" : "未配置" }}</i>
              </div>
              <div class="recon-engine-grid">
                <label>API Key
                  <input v-model="eng.key" type="password" autocomplete="off"
                    :placeholder="eng.key_set ? '已配置，留空不修改' : '填写 API Key'" />
                </label>
                <label>API 端点（可选）
                  <input v-model="eng.base_url" :placeholder="eng.default_base_url || '留空用官方默认'" />
                </label>
              </div>
            </div>
          </div>
          <footer class="rd-foot">
            <button type="button" class="mini-action" @click="showConfig = false">取消</button>
            <button type="button" class="primary" :disabled="savingCfg" @click="saveConfig">{{ savingCfg ? "保存中…" : "保存配置" }}</button>
          </footer>
        </div>
      </div>
    </Teleport>

    <div v-if="toastMsg" class="toast app-toast">{{ toastMsg }}</div>
  </section>
</template>
