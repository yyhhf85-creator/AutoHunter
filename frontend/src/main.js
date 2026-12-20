import { createApp } from "vue";
import { createRouter, createWebHashHistory } from "vue-router";
import App from "./App.vue";
import TasksView from "./views/TasksView.vue";
import ReconView from "./views/ReconView.vue";
import CreateView from "./views/CreateView.vue";
import BoardView from "./views/BoardView.vue";
import SettingsView from "./views/SettingsView.vue";
import HardTargetsView from "./views/HardTargetsView.vue";
import IntelView from "./views/IntelView.vue";
import VulnsView from "./views/VulnsView.vue";
import RuntimeLogsView from "./views/RuntimeLogsView.vue";
import { authReadyRef, authRoleRef, loadAuthRole } from "./api.js";
import "./style.css";
import { startGlassSurfaces } from "./glass.js";

const router = createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: "/", component: TasksView },
    { path: "/recon", component: ReconView },
    { path: "/create", component: CreateView },
    { path: "/hard-targets", component: HardTargetsView },
    { path: "/intel", component: IntelView },
    { path: "/vulns", component: VulnsView },
    { path: "/runtime-logs", component: RuntimeLogsView },
    { path: "/settings", component: SettingsView },
    { path: "/task/:id", component: BoardView, props: true },
  ],
});

router.beforeEach(async (to) => {
  if (!authReadyRef.value) await loadAuthRole();
  if (authRoleRef.value === "observer" && ["/create", "/settings", "/intel", "/vulns", "/runtime-logs", "/recon"].includes(to.path)) {
    return "/";
  }
  return true;
});

// 液态玻璃的「动态光影」：把指针位置写进 CSS 变量，卡片高光跟着鼠标走（rAF 节流）。
(() => {
  let raf = 0;
  let mx = "50%";
  let my = "0%";
  const flush = () => {
    raf = 0;
    const root = document.documentElement;
    root.style.setProperty("--mx", mx);
    root.style.setProperty("--my", my);
  };
  window.addEventListener(
    "pointermove",
    (e) => {
      mx = ((e.clientX / Math.max(1, window.innerWidth)) * 100).toFixed(2) + "%";
      my = ((e.clientY / Math.max(1, window.innerHeight)) * 100).toFixed(2) + "%";
      if (!raf) raf = requestAnimationFrame(flush);
    },
    { passive: true },
  );
  // 设备倾斜（移动端）也能带一点光影位移
  window.addEventListener(
    "deviceorientation",
    (e) => {
      if (e.gamma == null || e.beta == null) return;
      mx = Math.min(100, Math.max(0, 50 + e.gamma)).toFixed(2) + "%";
      my = Math.min(100, Math.max(0, 50 + (e.beta - 45) * 0.6)).toFixed(2) + "%";
      if (!raf) raf = requestAnimationFrame(flush);
    },
    { passive: true },
  );
})();

createApp(App).use(router).mount("#app");
startGlassSurfaces();
