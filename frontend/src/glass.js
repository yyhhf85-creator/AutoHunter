/**
 * 玻璃表面自动识别。
 *
 * 手工列类名永远漏（设置页、新建页、各种弹层……），所以改成运行时扫一遍 DOM：
 * 凡是「自己带背景色 + 够大 + 不是输入/按钮/图片」的容器，都打上 .ah-glass，
 * 由 CSS 统一给它玻璃质感。这样新增页面/组件也自动被覆盖。
 *
 * 只在 glassMode = liquid/solid 时工作；关闭时把标记清掉，零残留。
 */

const CANDIDATES = [
  "section", "article", "aside", "div", "form", "header", "nav",
  "ul", "ol", "li", "table", "thead", "tbody", "tfoot", "tr", "td", "th",
  "figure", "details", "dialog", "fieldset",
];

const SKIP_TAGS = new Set([
  "INPUT", "TEXTAREA", "SELECT", "BUTTON", "IMG", "SVG", "CANVAS",
  "VIDEO", "IFRAME", "CODE", "PRE", "LABEL", "A", "SPAN", "SMALL",
  "STRONG", "B", "I", "P", "H1", "H2", "H3", "H4", "H5", "H6",
]);

const MIN_W = 130;
const MIN_H = 34;

function alphaOf(color) {
  if (!color) return 0;
  const m = String(color).match(/\/\s*([\d.]+)\s*\)|rgba?\([^)]*?,\s*([\d.]+)\s*\)/);
  if (m) return Number(m[1] || m[2]);
  return 1;
}

function isTransparent(color) {
  if (!color) return true;
  const c = color.replace(/\s+/g, "");
  return c === "" || c === "transparent" || c === "rgba(0,0,0,0)" || c.endsWith("/0)");
}

/** 控件（按钮/输入框）：只要底色是透明或半透（即"中性"），就按玻璃控件处理。
 *  带品牌色的按钮（启动/通过/不通过）保留自己的颜色，只统一动效。 */
const CONTROLS = "button, input, select, textarea, a.navbtn, .mini-action";

/** 带语义色的按钮：保留自己的颜色，只统一动效 */
const SEMANTIC_CLASSES = new Set([
  "ok", "no", "go", "deep", "danger", "primary", "run", "stop", "pause",
  "ks-retry", "copy", "close", "danger-btn", "warn", "is-on", "active",
]);

function tagControls() {
  for (const el of document.querySelectorAll(CONTROLS)) {
    if (el.classList.contains("ah-glass-ctl")) continue;
    if (el.tagName === "INPUT" && ["range", "checkbox", "radio", "file"].includes(el.type)) continue;
    // 分段开关（暗色/亮色、液态玻璃/玻璃砖/关闭）自己用 .active 表示选中态，
    // 套玻璃底会把选中态盖掉，直接不动它们。
    if (el.closest(".llm-mode-switch")) continue;
    // 标签页按钮自己维护选中态（白底胶囊），打标会把选中色盖掉
    if (el.closest(".tabs")) continue;
    if (el.classList.contains("active") || el.classList.contains("is-on")) continue;
    const cs = getComputedStyle(el);
    if (cs.display === "none") continue;
    if (el.getBoundingClientRect().width < 12) continue;

    // 内联上色的控件（主题色圆点等）不要动，否则颜色会被玻璃底盖掉
    if (el.style && (el.style.background || el.style.backgroundColor)) continue;
    // 靠 CSS 变量上色的色块（主题色圆点 / 等级标签）也不能套玻璃底
    if (el.matches(".appearance-swatch, .accent-swatch, .sev-pill, .write-flag, .arch-tag, [class*='tag-']")) continue;
    // 输入类控件：一律玻璃化（它们本来就是中性底色）
    const isField = el.tagName === "INPUT" || el.tagName === "SELECT" || el.tagName === "TEXTAREA";
    if (!isField) {
      // 按钮：带语义色的（启动/通过/不通过/停止…）保留原色，只吃通用动效
      const hasSemantic = [...el.classList].some((c) => SEMANTIC_CLASSES.has(c));
      if (hasSemantic) continue;
      const bg = cs.backgroundColor;
      const neutral = isTransparent(bg) || alphaOf(bg) < 0.55;
      // 中性底色，或是不带语义色的普通按钮（如左侧分组导航），都要玻璃化
      if (!neutral && !(el.tagName === "BUTTON" || el.classList.contains("navbtn"))) continue;
    }
    el.classList.add("ah-glass-ctl");
  }
}

function tagOnce() {
  const mode = document.documentElement.getAttribute("data-glass");
  if (mode !== "liquid" && mode !== "solid") {
    for (const el of document.querySelectorAll(".ah-glass")) {
      el.classList.remove("ah-glass", "ah-glass-sm", "ah-glass-ctl");
    }
    return;
  }
  const vw = window.innerWidth || 1;
  const vh = window.innerHeight || 1;
  for (const el of document.querySelectorAll(CANDIDATES.join(","))) {
    if (el.classList.contains("ah-glass")) continue;
    if (SKIP_TAGS.has(el.tagName)) continue;
    if (el.dataset.noGlass === "1") continue;
    // 队列/列表的容器层：用户希望外框全透、只有每张卡片是玻璃，
    // 所以这些包装层不打标（CSS 里也做了兜底）。
    if (el.matches(".list-panel, .queue-panel, .finding-list")) continue;
    // 顶栏区域内一律不玻璃化：里面的导航胶囊是满宽小元件，会被 hover 的
    // translateY 命中，鼠标在头帘上进出就上下弹一下（用户实测"卡一下"）。
    // 顶栏本来就有自己的毛玻璃，不需要这层。
    if (el.closest(".topbar")) continue;
    const cs = getComputedStyle(el);
    // 只跳过「没有布局」的元素。visibility:hidden 的（比如未打开的抽屉）
    // 仍有真实尺寸，要照常打标，否则抽屉打开后永远是实心底色。
    if (cs.display === "none") continue;
    if (isTransparent(cs.backgroundColor)) continue;
    const rect = el.getBoundingClientRect();
    if (rect.width < MIN_W || rect.height < MIN_H) continue;
    // 跳过整页级的大壳子（它们只是背景容器，玻璃上去会整屏糊）
    if (rect.width > vw * 0.97 && rect.height > vh * 0.85) continue;
    // 跳过纯色块（没有可见内容的空盒子）
    if (!el.firstElementChild && !el.textContent.trim()) continue;
    // 玻璃的颗粒层是 ::after，需要定位上下文；静态元素补 relative，
    // fixed/sticky/absolute 保持原样（改了会破坏抽屉、粘性表头）
    if (cs.position === "static") el.style.position = "relative";
    el.classList.add("ah-glass");
    // 矮元件（列表行、小卡）用小圆角，避免 32px 圆角把行压扁
    if (rect.height < 96) el.classList.add("ah-glass-sm");
  }
  tagControls();
}

let scheduled = false;

let retryTimer = 0;

export function refreshGlassSurfaces() {
  if (scheduled) return;
  scheduled = true;
  // 同步打标（不放到下一帧）：MutationObserver 回调属于 microtask，
  // 在这里改 class 会在浏览器绘制前完成，按钮不会"先渲染旧样式、再跳成玻璃"。
  try {
    tagOnce();
  } finally {
    scheduled = false;
  }
  // 切分组时有些块初次布局尺寸还是 0（会被尺寸过滤掉），
  // 补一次延迟扫描，避免"切过去以后那块永远没玻璃"。
  if (retryTimer) clearTimeout(retryTimer);
  retryTimer = setTimeout(() => {
    retryTimer = 0;
    tagOnce();
  }, 140);
}

export function startGlassSurfaces() {
  refreshGlassSurfaces();
  window.addEventListener("ah-ui-changed", refreshGlassSurfaces);
  window.addEventListener("resize", refreshGlassSurfaces, { passive: true });

  // 内容变化（列表加载、开抽屉）→ 同步补标
  const mo = new MutationObserver(refreshGlassSurfaces);
  mo.observe(document.body, { childList: true, subtree: true });

  // 属性变化（切分组用的是 v-show 改 style/class，不会产生 childList 事件）
  // → 用属性观察 + 去抖补标，否则"切过去的那一块永远没玻璃"。
  let debounce = 0;
  const moAttr = new MutationObserver(() => {
    if (debounce) return;
    debounce = setTimeout(() => {
      debounce = 0;
      tagOnce();
    }, 120);
  });
  moAttr.observe(document.body, {
    attributes: true,
    subtree: true,
    attributeFilter: ["style", "class", "hidden"],
  });

  // 兜底：任何点击后补一次（分页/切 tab/展开详情都覆盖）
  document.addEventListener(
    "click",
    () => {
      setTimeout(tagOnce, 200);
    },
    true,
  );

  return mo;
}
