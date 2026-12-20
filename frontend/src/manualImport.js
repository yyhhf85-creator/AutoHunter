// 手动目标清单文件解析：CSV / TSV / JSON / TXT → 目标字符串数组。
// 只负责把用户文件里的“目标 URL/host”列挑出来，规范化和最终去重仍交给后端
// clean_manual_target_list 统一处理（补协议、去行尾备注、括号 IP 等）。

const MAX_FILE_CHARS = 80 * 1024 * 1024; // 80MB 文本上限，防止误选超大文件卡死页面

const EN_HEADER_RE = /^(url|uri|link|href|target|host|hostname|hostport|host_port|host:port|domain|site|website|web|homepage|address|addr|endpoint|ip|asset|assets)$/i;
const CN_HEADER_RE = /(网址|链接|地址|域名|目标|资产|站点|主机)/;

const JSON_TARGET_KEYS = [
  "url", "URL", "Url", "uri", "URI", "link", "href",
  "target", "target_url", "targetUrl", "host", "hostname", "host_port", "hostPort", "hostport",
  "domain", "site", "website", "homepage", "address", "addr", "endpoint", "ip",
  "网址", "链接", "目标", "目标地址", "地址", "域名", "资产", "站点", "主机",
];
// JSON 常见外层容器字段
const JSON_CONTAINER_KEYS = [
  "data", "results", "items", "list", "targets", "urls", "assets", "records", "rows", "hosts",
];
// 这些 key 不是目标，兜底按值猜时要跳过
const NON_TARGET_KEYS = new Set([
  "id", "name", "title", "port", "status", "code", "msg", "message", "error", "desc", "description",
  "time", "created_at", "updated_at", "date", "source", "note", "remark", "type", "count", "total",
]);

function looksLikeTargetValue(v) {
  const s = String(v ?? "").trim();
  if (!s || s.length > 600) return false;
  if (s.startsWith("#")) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$/.test(s)) return true; // IPv4[:port]
  if (/^https?:\/\//i.test(s)) return true;
  if (/\s/.test(s)) return false;
  const host = s.split(/[/?#]/)[0].split(":")[0];
  return host.includes(".") && /^[a-z0-9.-]+$/i.test(host) && /[a-z]/i.test(host)
    && !host.startsWith(".") && !host.endsWith(".") && !host.includes("..");
}

function isTargetHeader(cell) {
  const s = String(cell ?? "").trim();
  if (!s) return false;
  if (EN_HEADER_RE.test(s)) return true;
  return CN_HEADER_RE.test(s) && s.length <= 30;
}

function headerPriority(cell) {
  const s = String(cell ?? "").trim().toLowerCase();
  if (/(url|uri|link|href|网址|链接)/i.test(s)) return 0;
  if (/(host|domain|hostname|website|homepage|site|主机|域名|站点)/i.test(s)) return 1;
  if (/(target|address|addr|endpoint|asset|目标|地址|资产)/i.test(s)) return 2;
  if (/(^|[^a-z])ip([^a-z]|$)/i.test(s) || /ip地址/.test(s)) return 3;
  return 9;
}

function pickHeaderColumn(headerRow) {
  let best = -1;
  let bestPri = 99;
  for (let i = 0; i < headerRow.length; i++) {
    if (!isTargetHeader(headerRow[i])) continue;
    const pri = headerPriority(headerRow[i]);
    if (pri < bestPri) {
      bestPri = pri;
      best = i;
    }
  }
  return best;
}

function countDelimiter(line, delim) {
  let n = 0;
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') quoted = !quoted;
    else if (!quoted && ch === delim) n++;
  }
  return n;
}

function detectDelimiter(lines) {
  const sample = lines.filter((l) => l.trim()).slice(0, 5);
  if (!sample.length) return ",";
  let best = ",";
  let bestScore = 0;
  for (const d of ["\t", ",", ";"]) {
    let score = 0;
    for (const ln of sample) score += countDelimiter(ln, d);
    // 制表符优先（TSV 里逗号常出现在备注列）
    if (score > bestScore || (d === "\t" && score > 0 && score >= bestScore)) {
      best = d;
      bestScore = score;
    }
  }
  return bestScore > 0 ? best : ",";
}

// RFC4180 风格解析（支持引号、双引号转义、CRLF、字段内换行）
function parseDelimited(text, delim) {
  const rows = [];
  let row = [];
  let cell = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        cell += ch;
      }
      continue;
    }
    if (ch === '"' && cell === "") {
      inQuotes = true;
    } else if (ch === delim) {
      row.push(cell);
      cell = "";
    } else if (ch === "\n") {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
    } else if (ch === "\r") {
      // 跳过，\r\n 的 \n 在下一轮收尾
    } else {
      cell += ch;
    }
  }
  if (cell.length || row.length) {
    row.push(cell);
    rows.push(row);
  }
  return rows
    .map((r) => r.map((c) => c.trim()))
    .filter((r) => r.some((c) => c));
}

function resolveCsvColumn(rows) {
  if (!rows.length) return { col: -1, hasHeader: false, columnName: "" };
  const first = rows[0];
  // 1) 首行有目标类表头（url/host/域名/网址…）→ 用它，跳过表头行
  if (first.length >= 1) {
    const hdrCol = pickHeaderColumn(first);
    if (hdrCol >= 0) {
      return { col: hdrCol, hasHeader: true, columnName: first[hdrCol] || `第 ${hdrCol + 1} 列` };
    }
  }
  // 2) 没有可识别表头（或无表头导出）→ 按“像目标的比例”选列
  const sample = rows.slice(0, 300);
  const maxCols = Math.max(...sample.map((r) => r.length), 1);
  let bestCol = -1;
  let bestScore = 0;
  for (let c = 0; c < maxCols; c++) {
    let nonEmpty = 0;
    let targetLike = 0;
    for (const r of sample) {
      const v = (r[c] ?? "").trim();
      if (!v) continue;
      nonEmpty++;
      if (looksLikeTargetValue(v)) targetLike++;
    }
    const score = nonEmpty ? targetLike / nonEmpty : 0;
    if (score > bestScore + 1e-6) {
      bestScore = score;
      bestCol = c;
    }
  }
  if (bestCol < 0 || bestScore < 0.5) return { col: -1, hasHeader: false, columnName: "" };
  return { col: bestCol, hasHeader: false, columnName: `第 ${bestCol + 1} 列` };
}

function parseCsvTargets(text) {
  const lines = text.split(/\r?\n/);
  const delim = detectDelimiter(lines);
  const rows = parseDelimited(text, delim);
  const { col, hasHeader, columnName } = resolveCsvColumn(rows);
  if (col < 0) {
    throw new Error("CSV 里没有识别到目标列：请确认包含 url / host / 网址 / 域名 等列，或第一列直接是目标地址");
  }
  const out = [];
  let skipped = 0;
  for (let i = hasHeader ? 1 : 0; i < rows.length; i++) {
    const raw = (rows[i][col] ?? "").trim();
    if (!raw || raw === "-" || raw === "—" || /^null$/i.test(raw) || raw.startsWith("#")) {
      skipped++;
      continue;
    }
    out.push(raw);
  }
  return { targets: out, format: delim === "\t" ? "tsv" : "csv", column: columnName, skipped };
}

function pickJsonObjectTarget(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return "";
  for (const k of JSON_TARGET_KEYS) {
    const v = obj[k];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  // 大小写不敏感再找一轮
  const lower = new Map();
  for (const [k, v] of Object.entries(obj)) lower.set(String(k).toLowerCase(), v);
  for (const k of JSON_TARGET_KEYS) {
    const v = lower.get(k.toLowerCase());
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  // 兜底：扫一遍值，取第一个像 URL/host 的字符串（跳过 title/note 等明显非目标字段）
  for (const [k, v] of Object.entries(obj)) {
    if (NON_TARGET_KEYS.has(String(k).toLowerCase())) continue;
    if (typeof v === "string" && looksLikeTargetValue(v)) return v.trim();
  }
  return "";
}

function collectJsonTargets(node, out, depth = 0) {
  if (node == null || depth > 4) return;
  if (typeof node === "string") {
    const s = node.trim();
    if (s) out.push(s);
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      if (typeof item === "string") {
        const s = item.trim();
        if (s) out.push(s);
      } else if (Array.isArray(item)) {
        // 行数组（如 FOFA results: [["host","ip",...]]）取第一个像目标的单元
        const hit = item.find((cell) => typeof cell === "string" && looksLikeTargetValue(cell));
        if (hit) out.push(String(hit).trim());
      } else if (item && typeof item === "object") {
        const v = pickJsonObjectTarget(item);
        if (v) out.push(v);
      }
    }
    return;
  }
  if (typeof node === "object") {
    for (const key of JSON_CONTAINER_KEYS) {
      if (key in node) {
        const before = out.length;
        collectJsonTargets(node[key], out, depth + 1);
        if (out.length > before) return;
      }
    }
    const v = pickJsonObjectTarget(node);
    if (v) out.push(v);
  }
}

function parseJsonTargets(text, fileName) {
  const trimmed = text.replace(/^\uFEFF/, "").trim();
  let data;
  try {
    data = JSON.parse(trimmed);
  } catch (err) {
    // JSON Lines（每行一个对象）兜底
    const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length > 1) {
      const out = [];
      let ok = true;
      for (const ln of lines) {
        try {
          collectJsonTargets(JSON.parse(ln), out);
        } catch {
          ok = false;
          break;
        }
      }
      if (ok && out.length) {
        return { targets: out, format: "jsonl", column: "JSON 字段", skipped: 0 };
      }
    }
    throw new Error(`JSON 解析失败：${String(err?.message || err).slice(0, 120)}`);
  }
  const out = [];
  collectJsonTargets(data, out);
  if (!out.length) {
    throw new Error("JSON 里没有识别到目标：支持字符串数组，或对象里的 url/host/domain/网址 等字段");
  }
  return { targets: out, format: "json", column: "JSON 字段", skipped: 0 };
}

function parseTextTargets(text) {
  const out = [];
  let skipped = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\u3000/g, " ").trim();
    if (!line) continue;
    if (line.startsWith("#")) {
      skipped++;
      continue;
    }
    out.push(line);
  }
  return { targets: out, format: "txt", column: "整行", skipped };
}

/**
 * 解析上传的手动清单文件。
 * @param {string} fileName
 * @param {string} text
 * @returns {{targets: string[], format: string, column: string, skipped: number}}
 */
export function parseTargetFile(fileName, text) {
  const raw = String(text ?? "");
  if (raw.length > MAX_FILE_CHARS) {
    throw new Error("文件过大（超过 80MB），请拆分后再导入");
  }
  if (!raw.trim()) throw new Error("文件是空的");
  const clean = raw.replace(/^\uFEFF/, "");
  const lower = String(fileName || "").toLowerCase();
  let res;
  if (lower.endsWith(".json")) {
    res = parseJsonTargets(clean, fileName);
  } else if (lower.endsWith(".csv") || lower.endsWith(".tsv")) {
    res = parseCsvTargets(clean);
  } else if (lower.endsWith(".txt")) {
    // .txt 可能是纯行清单，也可能是被改了后缀的 CSV：有分隔符就按 CSV 试一次
    const lines = clean.split(/\r?\n/);
    const delim = detectDelimiter(lines);
    const sampleRows = parseDelimited(lines.slice(0, 200).join("\n"), delim);
    const hasStructure = sampleRows.some((r) => r.length >= 2);
    if (hasStructure) {
      try {
        res = parseCsvTargets(clean);
      } catch {
        res = parseTextTargets(clean);
      }
    } else {
      res = parseTextTargets(clean);
    }
  } else {
    // 未知后缀：看内容嗅探 JSON / CSV / 文本
    const first = clean.trimStart()[0];
    if (first === "[" || first === "{") {
      res = parseJsonTargets(clean, fileName);
    } else {
      const lines = clean.split(/\r?\n/);
      const delim = detectDelimiter(lines);
      const sampleRows = parseDelimited(lines.slice(0, 200).join("\n"), delim);
      if (sampleRows.some((r) => r.length >= 2)) res = parseCsvTargets(clean);
      else res = parseTextTargets(clean);
    }
  }
  const targets = [];
  const seen = new Set();
  for (const t of res.targets || []) {
    const s = String(t ?? "").trim();
    if (!s) continue;
    const key = s.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    targets.push(s);
  }
  if (!targets.length) throw new Error("文件里没有可用目标（都是空行/注释/无效内容）");
  return { ...res, targets, total: targets.length };
}
