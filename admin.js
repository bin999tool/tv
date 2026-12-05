"use strict";
/* 电视直播网页管理台
   口令：与手机管理端同一机制（auth.dart）——本地存 盐 + SHA-256(盐:口令)，连错 5 次锁 30 分钟；
   手机端没有远程口令哈希可复用，故网页端首次使用时在本设备设置口令。
   令牌：只存 localStorage；口令只是页面门锁，真正决定写权限的是令牌。
   数据双源：读取同时查 tv-data 小仓库与旧仓库（jsDelivr 三节点 + raw 并行，取版本最高）；
   保存先写旧仓库，再尝试同步 tv-data（令牌未开通 tv-data 时不挡保存，只提示「tv-data 同步待授权」）。 */

var OWNER = "bin999tool";
var REPO = "shenghuogongjuxiang-update";
var TV_REPO = "tv-data";
var DATA_PATH = "channels.json";
var API = "https://api.github.com";
var SPLASH_DEFAULT = "https://cdn.jsdelivr.net/gh/" + OWNER + "/" + TV_REPO + "@main/assets/tv-splash/splash-mountain.jpg";
var PRESETS = [
  { name: "山峦晨光", url: SPLASH_DEFAULT },
  { name: "湖畔黄昏", url: "https://cdn.jsdelivr.net/gh/" + OWNER + "/" + TV_REPO + "@main/assets/tv-splash/splash-lake.jpg" },
  { name: "蓝色波浪", url: "https://cdn.jsdelivr.net/gh/" + OWNER + "/" + TV_REPO + "@main/assets/tv-splash/splash-waves.jpg" },
  { name: "城市夜色", url: "https://cdn.jsdelivr.net/gh/" + OWNER + "/" + TV_REPO + "@main/assets/tv-splash/splash-city.jpg" }
];
var LS_PASS = "tvadmin.pass.v1";
var LS_TOKEN = "tvadmin.token.v1";
var LS_CACHE = "tvadmin.cache.v1";
var LS_DRAFT = "tvadmin.draft.v1";
var LS_REGISTRY = "tvadmin.registry.v1";
var LS_VOD = "tvadmin.vod.v1";
var LS_MANIFESTS = "tvadmin.manifests.v1";
var SS_UNLOCK = "tvadmin.unlocked.v1";

var S = { data: null, dirty: false, editingId: null, tokenOk: false, baseline: null, manifests: null };

function $(id) { return document.getElementById(id); }
function esc(s) { return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
function lsGet(k) { try { var v = localStorage.getItem(k); return v ? JSON.parse(v) : null; } catch (e) { return null; } }
function lsSet(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} }
function clone(o) { return JSON.parse(JSON.stringify(o)); }
function uid(prefix) { return prefix + "-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6); }

/* ---------- 口令（镜像 auth.dart） ---------- */
function sha256Hex(text) {
  return crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(function (buf) {
    return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  });
}
function newSalt() {
  var a = new Uint8Array(16); crypto.getRandomValues(a);
  return Array.from(a).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
}
function passRecord() { return lsGet(LS_PASS) || {}; }
function lockRemainSec() {
  var until = passRecord().lockUntilMs || 0;
  var n = Date.now();
  return until <= n ? 0 : Math.ceil((until - n) / 1000);
}
function setPasscode(pass) {
  var salt = newSalt();
  return sha256Hex(salt + ":" + pass).then(function (hash) {
    lsSet(LS_PASS, { salt: salt, hash: hash, fails: 0, lockUntilMs: 0 });
  });
}
function verifyPasscode(pass) {
  if (lockRemainSec() > 0) return Promise.resolve("locked");
  var m = passRecord();
  return sha256Hex((m.salt || "") + ":" + pass).then(function (hash) {
    if (m.hash && hash === m.hash) { m.fails = 0; m.lockUntilMs = 0; lsSet(LS_PASS, m); return "ok"; }
    m.fails = (m.fails || 0) + 1;
    if (m.fails >= 5) { m.lockUntilMs = Date.now() + 30 * 60000; m.fails = 0; }
    lsSet(LS_PASS, m);
    return lockRemainSec() > 0 ? "locked" : "wrong";
  });
}
function initLock() {
  var isSet = !!(passRecord().hash);
  $("lockHint").textContent = isSet ? "请输入管理口令" : "第一次使用，请先设置一个管理口令（只保存在这台设备）";
  $("passInput2").classList.toggle("hidden", isSet);
  $("unlockBtn").textContent = isSet ? "进入管理台" : "设置口令并进入";
  if (sessionStorage.getItem(SS_UNLOCK) === "1" && isSet) { enterAdmin(); return; }
  $("unlockBtn").addEventListener("click", function () {
    var p = $("passInput").value;
    var msg = $("lockMsg");
    if (!p) { msg.textContent = "请先输入口令"; return; }
    if (!isSet) {
      if (p !== $("passInput2").value) { msg.textContent = "两次输入不一致，请重输"; return; }
      if (p.length < 4) { msg.textContent = "口令至少 4 位"; return; }
      setPasscode(p).then(function () { sessionStorage.setItem(SS_UNLOCK, "1"); enterAdmin(); });
      return;
    }
    verifyPasscode(p).then(function (r) {
      if (r === "ok") { sessionStorage.setItem(SS_UNLOCK, "1"); enterAdmin(); }
      else if (r === "locked") msg.textContent = "输错太多次，已锁定，请 " + Math.ceil(lockRemainSec() / 60) + " 分钟后再试";
      else msg.textContent = "口令不对，请重试";
    });
  });
  $("passInput").addEventListener("keydown", function (e) { if (e.key === "Enter") $("unlockBtn").click(); });
}
function enterAdmin() {
  $("lockScreen").classList.add("hidden");
  $("adminMain").classList.remove("hidden");
  initAdmin();
}

/* ---------- GitHub API ---------- */
function token() { return localStorage.getItem(LS_TOKEN) || ""; }
function gh(path, opts) {
  opts = opts || {};
  var headers = { "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
  if (token()) headers["Authorization"] = "Bearer " + token();
  if (opts.body) headers["Content-Type"] = "application/json";
  return fetch(API + path, { method: opts.method || "GET", headers: headers, body: opts.body ? JSON.stringify(opts.body) : undefined })
    .then(function (r) {
      return r.text().then(function (t) {
        var j = null; try { j = JSON.parse(t); } catch (e) {}
        if (!r.ok) {
          var e2 = new Error((j && j.message) || t.slice(0, 200) || ("HTTP " + r.status));
          e2.status = r.status; e2.ghMessage = (j && j.message) || "";
          throw e2;
        }
        return j;
      });
    });
}
function ghErrText(e) {
  var s = e.status ? ("HTTP " + e.status) : "网络错误";
  var m = e.ghMessage || e.message || "";
  var hint = "";
  if (e.status === 401) hint = "令牌无效或已过期，请重新生成令牌。";
  else if (e.status === 403) hint = "令牌权限不足：需要对该仓库的 Contents 读写权限。";
  else if (e.status === 404) hint = "找不到文件或令牌没有这个仓库的权限。";
  else if (e.status === 409 || e.status === 422) hint = "网上数据刚被改过，请点「重新读取网上数据」后再保存。";
  return s + (m ? "：" + m : "") + (hint ? "。" + hint : "");
}
function b64EncodeUtf8(str) {
  var bytes = new TextEncoder().encode(str);
  var bin = ""; bytes.forEach(function (b) { bin += String.fromCharCode(b); });
  return btoa(bin);
}
function b64DecodeUtf8(b64) {
  var bin = atob(String(b64).replace(/\s/g, ""));
  var bytes = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder("utf-8").decode(bytes);
}

/* ---------- 双源读取与同步（tv-data + 旧仓库） ---------- */
/* DUAL_PURE_START */
/* 双源地址：两个仓库各 4 条（raw 源站 + jsDelivr cdn/gcore/testingcf 三节点）。 */
function dualUrlsFor(path) {
  var out = [];
  [{ repo: TV_REPO, isTvData: true }, { repo: REPO, isTvData: false }].forEach(function (r) {
    out.push({ url: "https://raw.githubusercontent.com/" + OWNER + "/" + r.repo + "/main/" + path, repo: r.repo, isTvData: r.isTvData, node: "raw" });
    ["cdn", "gcore", "testingcf"].forEach(function (n) {
      out.push({ url: "https://" + n + ".jsdelivr.net/gh/" + OWNER + "/" + r.repo + "@main/" + path, repo: r.repo, isTvData: r.isTvData, node: n });
    });
  });
  return out;
}
/* 版本取值：channels/source-lists 用顶层 version，manifest 用 versionCode；缺字段时互为兜底。 */
function dualVersionOf(data, versionKey) {
  if (!data || typeof data !== "object") return -1;
  var v = parseInt(data[versionKey], 10);
  if (!isNaN(v)) return v;
  v = parseInt(data.version, 10);
  if (!isNaN(v)) return v;
  v = parseInt(data.versionCode, 10);
  return isNaN(v) ? 0 : v;
}
/* 选优：版本最高优先；同版本 tv-data 优先；再同则先完成（completedSeq 小）的优先。 */
function pickBestDual(results) {
  var ok = (results || []).filter(function (r) { return r && r.ok && r.data && typeof r.data === "object"; });
  if (!ok.length) return null;
  ok.sort(function (a, b) {
    if (b.version !== a.version) return b.version - a.version;
    if (!!b.isTvData !== !!a.isTvData) return b.isTvData ? 1 : -1;
    return (a.completedSeq || 0) - (b.completedSeq || 0);
  });
  return ok[0];
}
/* 缓存守卫：后台读到的版本低于本机缓存时不许覆盖缓存和界面。 */
function shouldApplyDual(cachedVersion, remoteVersion) {
  if (cachedVersion == null || isNaN(cachedVersion)) return true;
  return remoteVersion >= cachedVersion;
}
/* 8 条地址全部并行请求（单条 9 秒超时），全部落定后按 pickBestDual 取最优。 */
function fetchDualJson(path, versionKey, fetchImpl) {
  var f = fetchImpl || fetch;
  var seq = 0;
  var jobs = dualUrlsFor(path).map(function (u) {
    var ctrl = null;
    try { ctrl = new AbortController(); } catch (e) {}
    var timer = null;
    var timeoutP = new Promise(function (_, rej) {
      timer = setTimeout(function () { if (ctrl) { try { ctrl.abort(); } catch (e) {} } rej(new Error("timeout")); }, 9000);
    });
    var reqP = Promise.resolve().then(function () {
      return f(u.url + "?t=" + Date.now(), { cache: "no-store", signal: ctrl ? ctrl.signal : undefined });
    }).then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    }).then(function (d) {
      return { ok: true, data: d, version: dualVersionOf(d, versionKey), repo: u.repo, isTvData: u.isTvData, node: u.node, url: u.url, completedSeq: ++seq };
    }).catch(function (e) {
      return { ok: false, error: String((e && e.message) || e), repo: u.repo, isTvData: u.isTvData, node: u.node, url: u.url, completedSeq: ++seq };
    });
    return Promise.race([reqP, timeoutP]).catch(function (e) {
      return { ok: false, error: String((e && e.message) || e), repo: u.repo, isTvData: u.isTvData, node: u.node, url: u.url, completedSeq: ++seq };
    }).then(function (r) { clearTimeout(timer); return r; });
  });
  return Promise.all(jobs).then(function (results) {
    var best = pickBestDual(results);
    if (!best) { var err = new Error("dual nodes failed"); err.results = results; throw err; }
    best.results = results;
    return best;
  });
}
/* 旧仓库保存成功后把同一份内容同步到 tv-data：先 GET sha 再 PUT。
   令牌还没开通 tv-data 时（401/403/404）不抛错、不挡保存，只返回 pendingAuth 标记。 */
function syncToTvData(path, text, message) {
  var apiPath = "/repos/" + OWNER + "/" + TV_REPO + "/contents/" + path;
  return gh(apiPath + "?ref=main").then(function (cur) {
    return cur && cur.sha ? cur.sha : null;
  }).catch(function (e) {
    if (e && e.status === 404) return null;
    throw e;
  }).then(function (sha) {
    var body = { message: message, content: b64EncodeUtf8(text), branch: "main" };
    if (sha) body.sha = sha;
    return gh(apiPath, { method: "PUT", body: body });
  }).then(function (res) {
    return { ok: true, pendingAuth: false, res: res };
  }).catch(function (e) {
    var st = e && e.status ? e.status : 0;
    console.log("tv-data sync failed for " + path + ": HTTP " + st + " " + String((e && e.message) || e));
    return { ok: false, pendingAuth: true, status: st, error: String((e && e.message) || e) };
  });
}
function tvSyncNote(sync) { return sync && sync.pendingAuth ? " tv-data 同步待授权" : ""; }
/* 已保存数据里旧仓库的开屏预设图地址，换成 tv-data 的 CDN 地址（自定义上传图不动）。 */
function mapSplashPresetUrl(url) {
  var u = String(url || "");
  var m = /assets\/tv-splash\/(splash-(?:mountain|lake|waves|city)\.jpg)/.exec(u);
  if (!m) return u;
  if (u.indexOf("/" + TV_REPO + "@") >= 0) return u;
  return "https://cdn.jsdelivr.net/gh/" + OWNER + "/" + TV_REPO + "@main/assets/tv-splash/" + m[1];
}
/* DUAL_PURE_END */
function purgeDual(path) {
  [TV_REPO, REPO].forEach(function (repo) {
    fetch("https://purge.jsdelivr.net/gh/" + OWNER + "/" + repo + "@main/" + path).catch(function () {});
  });
}

/* ---------- 数据 ---------- */
function normalize(d) {
  d = d || {};
  var out = {
    version: parseInt(d.version, 10) || 1,
    updatedAt: typeof d.updatedAt === "string" ? d.updatedAt : "",
    splash: { enabled: true, imageUrl: SPLASH_DEFAULT, durationSec: 3 },
    epgUrls: [], subscriptions: [], groups: [], channels: []
  };
  if (d.splash && typeof d.splash === "object") {
    out.splash.enabled = d.splash.enabled !== false;
    out.splash.imageUrl = mapSplashPresetUrl(d.splash.imageUrl || SPLASH_DEFAULT);
    var dur = parseInt(d.splash.durationSec, 10) || 3;
    out.splash.durationSec = Math.max(1, Math.min(10, dur));
  }
  (d.epgUrls || []).forEach(function (u) { if (typeof u === "string" && u.trim()) out.epgUrls.push(u.trim()); });
  (d.subscriptions || []).forEach(function (s) {
    if (!s || !s.url) return;
    out.subscriptions.push({
      id: s.id || uid("sub"), name: s.name || "订阅", url: s.url,
      type: ["m3u", "txt", "xmltv"].indexOf(s.type) >= 0 ? s.type : detectType(s.url),
      enabled: s.enabled !== false, sort: parseInt(s.sort, 10) || 0
    });
  });
  (d.groups || []).forEach(function (g) {
    if (!g || !g.id) return;
    out.groups.push({ id: g.id, name: g.name || g.id, sort: parseInt(g.sort, 10) || 0 });
  });
  if (!out.groups.length) out.groups = [{ id: "cctv", name: "央视", sort: 1 }, { id: "weishi", name: "卫视", sort: 2 }, { id: "custom", name: "自定义", sort: 3 }];
  (d.channels || []).forEach(function (c) {
    if (!c || !c.id) return;
    out.channels.push({
      id: c.id, name: c.name || c.id, groupId: c.groupId || "custom", logo: c.logo || "",
      epgId: c.epgId || "", sort: parseInt(c.sort, 10) || 0, hidden: !!c.hidden,
      lines: (c.lines || []).filter(function (l) { return l && l.url; }).map(function (l) { var o = { name: l.name || "线路", url: l.url }; if (typeof l.codec === "string" && l.codec) o.codec = l.codec; var lh = parseInt(l.height, 10); if (lh > 0) o.height = lh; return o; })
    });
  });
  out.groups.sort(function (a, b) { return a.sort - b.sort; });
  out.subscriptions.sort(function (a, b) { return a.sort - b.sort; });
  return out;
}
function detectType(url) {
  var u = String(url).trim().toLowerCase().split("?")[0].split("#")[0];
  if (u.endsWith(".txt")) return "txt";
  if (u.endsWith(".xml") || u.endsWith(".xmltv") || u.endsWith(".xml.gz") || u.indexOf("xmltv") >= 0) return "xmltv";
  return "m3u";
}
function fetchRemote() {
  return fetchDualJson(DATA_PATH, "version").then(function (best) { return best.data; });
}
function markDirty() {
  S.dirty = true;
  lsSet(LS_DRAFT, S.data);
  $("dirtyState").textContent = "有未保存的修改（已暂存在本机）";
  $("dirtyState").className = "state err";
  renderCounts();
}
function setData(d, fromDraft) {
  S.data = normalize(d);
  S.dirty = !!fromDraft;
  if (!fromDraft) S.baseline = clone(S.data);
  $("dirtyState").textContent = fromDraft ? "已恢复上次未保存的修改" : "没有未保存的修改";
  $("dirtyState").className = fromDraft ? "state err" : "state ok";
  renderAll();
}
function loadData() {
  var draft = lsGet(LS_DRAFT);
  var cache = lsGet(LS_CACHE);
  if (cache && cache.data) S.baseline = normalize(cache.data);
  if (draft) setData(draft, true);
  else if (cache && cache.data) setData(cache.data, false);
  fetchRemote().then(function (remote) {
    var remoteVer = dualVersionOf(remote, "version");
    var cachedVer = null;
    if (cache && cache.data) cachedVer = dualVersionOf(cache.data, "version");
    if (S.baseline) cachedVer = cachedVer == null ? S.baseline.version : Math.max(cachedVer, S.baseline.version);
    if (!shouldApplyDual(cachedVer, remoteVer)) {
      console.log("channels: remote v" + remoteVer + " older than cache v" + cachedVer + ", kept cache");
      return;
    }
    lsSet(LS_CACHE, { at: Date.now(), data: remote });
    if (S.dirty) {
      S.baseline = normalize(remote);
      setSaveMsg("网上数据已更新，但你有未保存的修改，保留你的修改。保存时会把你的修改合并到网上最新数据上，不会盖掉别人刚补的线路。", false);
      return;
    }
    setData(remote, false);
  }).catch(function () {
    if (!S.data) {
      fetch("channels.fallback.json").then(function (r) { return r.json(); }).then(function (d) { setData(d, false); setSaveMsg("网上数据暂时读不到，已显示内置频道。", true); })
        .catch(function () { setData({}, false); setSaveMsg("数据加载失败，请检查网络。", true); });
    }
  });
}

/* ---------- 版本信息（tv / 管理端 manifest，双源读取，只读展示） ---------- */
function manifestLabel(m) {
  if (!m) return "未知";
  var code = dualVersionOf(m, "versionCode");
  var name = m.versionName || m.version || "";
  return name ? (name + "（code " + code + "）") : ("code " + code);
}
function renderManifestInfo() {
  var el = $("manifestInfo");
  if (!el) return;
  var ms = S.manifests || {};
  var parts = [];
  if (ms.tv) parts.push("电视版最新 " + manifestLabel(ms.tv));
  if (ms.admin) parts.push("管理端最新 " + manifestLabel(ms.admin));
  el.textContent = parts.join(" · ");
}
function loadManifestVersions() {
  var cache = lsGet(LS_MANIFESTS);
  if (cache && (cache.tv || cache.admin)) {
    S.manifests = { tv: cache.tv || null, admin: cache.admin || null };
    renderManifestInfo();
  }
  [["tv", "tv-manifest.json"], ["admin", "admin-manifest.json"]].forEach(function (pair) {
    var key = pair[0];
    fetchDualJson(pair[1], "versionCode").then(function (best) {
      var cur = S.manifests && S.manifests[key];
      var curVer = cur ? dualVersionOf(cur, "versionCode") : null;
      if (!shouldApplyDual(curVer, best.version)) return;
      S.manifests = S.manifests || {};
      S.manifests[key] = best.data;
      lsSet(LS_MANIFESTS, { at: Date.now(), tv: S.manifests.tv || null, admin: S.manifests.admin || null });
      renderManifestInfo();
    }).catch(function () {});
  });
}

/* ---------- 渲染 ---------- */
function groupName(gid) { var g = S.data.groups.find(function (x) { return x.id === gid; }); return g ? g.name : gid; }
function renderCounts() {
  var ch = S.data.channels;
  var nosrc = ch.filter(function (c) { return !c.lines.length && !c.hidden; }).length;
  var hid = ch.filter(function (c) { return c.hidden; }).length;
  $("counts").textContent = "共 " + ch.length + " 个频道 · 有线路 " + ch.filter(function (c) { return c.lines.length; }).length + " 个 · 待添加源 " + nosrc + " 个 · 已隐藏 " + hid + " 个 · 数据版本 v" + S.data.version;
}
function sortedChannelsOf(gid) {
  return S.data.channels.filter(function (c) { return c.groupId === gid; }).sort(function (a, b) { return a.sort - b.sort; });
}
function renderChannels() {
  var q = $("chSearch").value.trim();
  var f = $("chFilter").value;
  var html = "";
  S.data.groups.forEach(function (g) {
    var list = sortedChannelsOf(g.id).filter(function (c) {
      if (q && c.name.indexOf(q) < 0) return false;
      if (f === "nosrc" && (c.lines.length || c.hidden)) return false;
      if (f === "hidden" && !c.hidden) return false;
      if (f === "playable" && !c.lines.length) return false;
      return true;
    });
    if (!list.length && (q || f !== "all")) return;
    html += '<div class="group-head">' + esc(g.name) + "（" + list.length + "）</div>";
    list.forEach(function (c) {
      var badge = c.hidden ? '<span class="badge hid">已隐藏</span>' : (c.lines.length ? '<span class="badge ok">' + c.lines.length + " 条线路</span>" : '<span class="badge nosrc">待添加源</span>');
      html += '<div class="ch-row" draggable="true" data-ch="' + esc(c.id) + '" data-group="' + esc(g.id) + '">' +
        '<span class="nm">' + esc(c.name) + "</span>" + badge +
        '<button type="button" data-up="' + esc(c.id) + '">上移</button>' +
        '<button type="button" data-down="' + esc(c.id) + '">下移</button>' +
        '<button type="button" data-hide="' + esc(c.id) + '">' + (c.hidden ? "取消隐藏" : "隐藏") + "</button>" +
        '<button type="button" class="primary" data-edit="' + esc(c.id) + '">编辑</button></div>';
    });
  });
  $("channelList").innerHTML = html || '<p class="note">没有符合条件的频道。</p>';
  bindChannelButtons();
}
function moveChannel(id, dir) {
  var c = S.data.channels.find(function (x) { return x.id === id; });
  if (!c) return;
  var sibs = sortedChannelsOf(c.groupId);
  var idx = sibs.findIndex(function (x) { return x.id === id; });
  var j = idx + dir;
  if (j < 0 || j >= sibs.length) return;
  var t = sibs[idx].sort; sibs[idx].sort = sibs[j].sort; sibs[j].sort = t;
  if (sibs[idx].sort === sibs[j].sort) { sibs.forEach(function (x, i) { x.sort = i + 1; }); var u = sibs[idx].sort; sibs[idx].sort = sibs[j].sort; sibs[j].sort = u; }
  markDirty(); renderChannels();
}
function bindChannelButtons() {
  var box = $("channelList");
  box.querySelectorAll("[data-edit]").forEach(function (b) { b.addEventListener("click", function () { openEditor(b.getAttribute("data-edit")); }); });
  box.querySelectorAll("[data-up]").forEach(function (b) { b.addEventListener("click", function () { moveChannel(b.getAttribute("data-up"), -1); }); });
  box.querySelectorAll("[data-down]").forEach(function (b) { b.addEventListener("click", function () { moveChannel(b.getAttribute("data-down"), 1); }); });
  box.querySelectorAll("[data-hide]").forEach(function (b) {
    b.addEventListener("click", function () {
      var c = S.data.channels.find(function (x) { return x.id === b.getAttribute("data-hide"); });
      if (c) { c.hidden = !c.hidden; markDirty(); renderChannels(); }
    });
  });
  var dragId = null;
  box.querySelectorAll(".ch-row").forEach(function (row) {
    row.addEventListener("dragstart", function () { dragId = row.getAttribute("data-ch"); row.classList.add("dragging"); });
    row.addEventListener("dragend", function () { row.classList.remove("dragging"); });
    row.addEventListener("dragover", function (e) { e.preventDefault(); });
    row.addEventListener("drop", function (e) {
      e.preventDefault();
      var targetId = row.getAttribute("data-ch");
      if (!dragId || dragId === targetId) return;
      var drag = S.data.channels.find(function (x) { return x.id === dragId; });
      var target = S.data.channels.find(function (x) { return x.id === targetId; });
      if (!drag || !target || drag.groupId !== target.groupId) return;
      var sibs = sortedChannelsOf(drag.groupId);
      var from = sibs.findIndex(function (x) { return x.id === dragId; });
      var to = sibs.findIndex(function (x) { return x.id === targetId; });
      var moved = sibs.splice(from, 1)[0];
      sibs.splice(to, 0, moved);
      sibs.forEach(function (x, i) { x.sort = i + 1; });
      markDirty(); renderChannels();
    });
  });
}
function groupOptions(selected) {
  return S.data.groups.map(function (g) { return '<option value="' + esc(g.id) + '"' + (g.id === selected ? " selected" : "") + ">" + esc(g.name) + "</option>"; }).join("");
}
function renderGroups() {
  $("groupList").innerHTML = S.data.groups.map(function (g, i) {
    var n = S.data.channels.filter(function (c) { return c.groupId === g.id; }).length;
    return '<div class="list-row"><input type="text" value="' + esc(g.name) + '" data-gname="' + esc(g.id) + '" aria-label="分类名"><span class="badge">' + n + ' 个频道</span>' +
      '<button type="button" data-gup="' + i + '">上移</button><button type="button" data-gdown="' + i + '">下移</button>' +
      '<button type="button" data-grename="' + esc(g.id) + '">改名</button>' +
      '<button type="button" class="danger" data-gdel="' + esc(g.id) + '">删除分类</button></div>';
  }).join("");
  $("groupList").querySelectorAll("[data-gup]").forEach(function (b) { b.addEventListener("click", function () { moveGroup(parseInt(b.getAttribute("data-gup"), 10), -1); }); });
  $("groupList").querySelectorAll("[data-gdown]").forEach(function (b) { b.addEventListener("click", function () { moveGroup(parseInt(b.getAttribute("data-gdown"), 10), 1); }); });
  $("groupList").querySelectorAll("[data-grename]").forEach(function (b) {
    b.addEventListener("click", function () {
      var id = b.getAttribute("data-grename");
      var input = $("groupList").querySelector('[data-gname="' + id + '"]');
      var g = S.data.groups.find(function (x) { return x.id === id; });
      if (g && input.value.trim()) { g.name = input.value.trim(); markDirty(); renderAll(); }
    });
  });
  $("groupList").querySelectorAll("[data-gdel]").forEach(function (b) {
    b.addEventListener("click", function () {
      var id = b.getAttribute("data-gdel");
      if (S.data.groups.length <= 1) { alert("至少保留一个分类。"); return; }
      var n = S.data.channels.filter(function (c) { return c.groupId === id; }).length;
      var fallback = S.data.groups.find(function (x) { return x.id === "custom"; }) || S.data.groups.find(function (x) { return x.id !== id; });
      if (!confirm("删除分类「" + groupName(id) + "」？里面的 " + n + " 个频道会移到「" + fallback.name + "」，频道本身不会被删。")) return;
      S.data.channels.forEach(function (c) { if (c.groupId === id) c.groupId = fallback.id; });
      S.data.groups = S.data.groups.filter(function (x) { return x.id !== id; });
      markDirty(); renderAll();
    });
  });
  var defG = S.data.groups.some(function (g) { return g.id === "custom"; }) ? "custom" : (S.data.groups.some(function (g) { return g.id === "other"; }) ? "other" : (S.data.groups[0] || {}).id);
  $("batchGroup").innerHTML = groupOptions(defG);
  $("edGroup").innerHTML = groupOptions($("edGroup").value || defG);
}
function moveGroup(idx, dir) {
  var j = idx + dir;
  if (j < 0 || j >= S.data.groups.length) return;
  var t = S.data.groups[idx]; S.data.groups[idx] = S.data.groups[j]; S.data.groups[j] = t;
  S.data.groups.forEach(function (g, i) { g.sort = i + 1; });
  markDirty(); renderAll();
}
function renderSplash() {
  var sp = S.data.splash;
  $("splashEnabled").checked = sp.enabled;
  $("durVal").textContent = sp.durationSec + " 秒";
  $("splashPreview").src = sp.imageUrl;
  $("presetGrid").innerHTML = PRESETS.map(function (p) {
    return '<button type="button" class="preset' + (sp.imageUrl === p.url ? " sel" : "") + '" data-preset="' + esc(p.url) + '"><img src="' + esc(p.url) + '" alt=""><span>' + esc(p.name) + "</span></button>";
  }).join("");
  $("presetGrid").querySelectorAll("[data-preset]").forEach(function (b) {
    b.addEventListener("click", function () { S.data.splash.imageUrl = b.getAttribute("data-preset"); markDirty(); renderSplash(); });
  });
}
function renderSubs() {
  $("subList").innerHTML = S.data.subscriptions.map(function (s, i) {
    return '<div class="list-row"><span class="grow"><b>' + esc(s.name) + "</b><br>" + esc(s.url) + '</span>' +
      '<span class="badge">' + esc(s.type === "xmltv" ? "XMLTV 节目单" : s.type === "txt" ? "TXT 列表" : "M3U 列表") + "</span>" +
      '<button type="button" data-sup="' + i + '">上移</button><button type="button" data-sdown="' + i + '">下移</button>' +
      '<button type="button" data-stoggle="' + esc(s.id) + '">' + (s.enabled ? "停用" : "启用") + "</button>" +
      '<button type="button" data-srename="' + esc(s.id) + '">改名</button>' +
      '<button type="button" class="danger" data-sdel="' + esc(s.id) + '">删除</button></div>';
  }).join("") || '<p class="note">还没有订阅。</p>';
  function move(i, dir) {
    var j = i + dir; if (j < 0 || j >= S.data.subscriptions.length) return;
    var t = S.data.subscriptions[i]; S.data.subscriptions[i] = S.data.subscriptions[j]; S.data.subscriptions[j] = t;
    S.data.subscriptions.forEach(function (x, k) { x.sort = k + 1; }); markDirty(); renderSubs();
  }
  $("subList").querySelectorAll("[data-sup]").forEach(function (b) { b.addEventListener("click", function () { move(parseInt(b.getAttribute("data-sup"), 10), -1); }); });
  $("subList").querySelectorAll("[data-sdown]").forEach(function (b) { b.addEventListener("click", function () { move(parseInt(b.getAttribute("data-sdown"), 10), 1); }); });
  $("subList").querySelectorAll("[data-stoggle]").forEach(function (b) {
    b.addEventListener("click", function () { var s = S.data.subscriptions.find(function (x) { return x.id === b.getAttribute("data-stoggle"); }); if (s) { s.enabled = !s.enabled; markDirty(); renderSubs(); } });
  });
  $("subList").querySelectorAll("[data-srename]").forEach(function (b) {
    b.addEventListener("click", function () {
      var s = S.data.subscriptions.find(function (x) { return x.id === b.getAttribute("data-srename"); });
      if (!s) return;
      var name = prompt("订阅名称", s.name);
      if (name && name.trim()) { s.name = name.trim(); markDirty(); renderSubs(); }
    });
  });
  $("subList").querySelectorAll("[data-sdel]").forEach(function (b) {
    b.addEventListener("click", function () {
      var s = S.data.subscriptions.find(function (x) { return x.id === b.getAttribute("data-sdel"); });
      if (s && confirm("删除订阅「" + s.name + "」？")) { S.data.subscriptions = S.data.subscriptions.filter(function (x) { return x.id !== s.id; }); markDirty(); renderSubs(); }
    });
  });
}
function renderEpg() {
  $("epgList").innerHTML = S.data.epgUrls.map(function (u, i) {
    return '<div class="list-row"><span class="grow">' + (i + 1) + ". " + esc(u) + '</span>' +
      '<button type="button" data-eup="' + i + '">上移</button><button type="button" data-edown="' + i + '">下移</button>' +
      '<button type="button" class="danger" data-edel="' + i + '">删除</button></div>';
  }).join("") || '<p class="note">还没有节目单来源。</p>';
  function move(i, dir) {
    var j = i + dir; if (j < 0 || j >= S.data.epgUrls.length) return;
    var t = S.data.epgUrls[i]; S.data.epgUrls[i] = S.data.epgUrls[j]; S.data.epgUrls[j] = t; markDirty(); renderEpg();
  }
  $("epgList").querySelectorAll("[data-eup]").forEach(function (b) { b.addEventListener("click", function () { move(parseInt(b.getAttribute("data-eup"), 10), -1); }); });
  $("epgList").querySelectorAll("[data-edown]").forEach(function (b) { b.addEventListener("click", function () { move(parseInt(b.getAttribute("data-edown"), 10), 1); }); });
  $("epgList").querySelectorAll("[data-edel]").forEach(function (b) {
    b.addEventListener("click", function () { S.data.epgUrls.splice(parseInt(b.getAttribute("data-edel"), 10), 1); markDirty(); renderEpg(); });
  });
}
function renderTokenState() {
  var has = !!token();
  $("readonlyBanner").classList.toggle("hidden", has);
  $("saveBtn").disabled = !has;
  $("saveBtn").textContent = has ? "保存到 GitHub" : "保存到 GitHub（先填令牌）";
  $("tokenState").textContent = has ? (S.tokenOk ? "令牌已保存并验证通过" : "令牌已保存") : "未填令牌（只读）";
  $("tokenState").className = "state" + (has ? " ok" : " err");
}
function renderAll() {
  renderCounts(); renderChannels(); renderGroups(); renderSplash(); renderSubs(); renderEpg(); renderTokenState();
}

/* ---------- 编辑器 ---------- */
function lineRowHtml(ln) {
  return '<div class="line-row"><input type="text" class="ln-name" placeholder="线路名，如 主线路" value="' + esc(ln.name || "") + '">' +
    '<input type="url" class="ln-url url" placeholder="播放地址 https://…m3u8" value="' + esc(ln.url || "") + '">' +
    '<button type="button" class="ln-del">删线路</button></div>';
}
function bindLineDeletes() {
  $("edLines").querySelectorAll(".ln-del").forEach(function (b) {
    b.addEventListener("click", function () { b.closest(".line-row").remove(); });
  });
}
function openEditor(id) {
  var c = S.data.channels.find(function (x) { return x.id === id; });
  if (!c) return;
  S.editingId = id;
  $("editorTitle").textContent = "编辑频道：" + c.name;
  $("edName").value = c.name;
  $("edGroup").innerHTML = groupOptions(c.groupId);
  $("edLogo").value = c.logo || "";
  $("edEpg").value = c.epgId || "";
  $("edHidden").checked = !!c.hidden;
  $("edLines").innerHTML = (c.lines.length ? c.lines : [{ name: "主线路", url: "" }]).map(lineRowHtml).join("");
  bindLineDeletes();
  $("editorCard").classList.remove("hidden");
  $("editorCard").scrollIntoView({ behavior: "smooth" });
}
function closeEditor() { S.editingId = null; $("editorCard").classList.add("hidden"); }
function saveEditor() {
  var name = $("edName").value.trim();
  if (!name) { alert("频道名不能为空。"); return; }
  var lines = [];
  var oldLineByUrl = {};
  if (S.editingId) {
    var editingCh = S.data.channels.find(function (x) { return x.id === S.editingId; });
    if (editingCh) editingCh.lines.forEach(function (l) { oldLineByUrl[String(l.url).trim()] = l; });
  }
  $("edLines").querySelectorAll(".line-row").forEach(function (r) {
    var url = r.querySelector(".ln-url").value.trim();
    var nm = r.querySelector(".ln-name").value.trim() || "线路";
    if (url) {
      var nl = { name: nm, url: url };
      var ol = oldLineByUrl[url];
      if (ol && ol.codec) nl.codec = ol.codec;
      if (ol && ol.height != null) nl.height = ol.height;
      lines.push(nl);
    }
  });
  if (S.editingId) {
    var c = S.data.channels.find(function (x) { return x.id === S.editingId; });
    if (!c) return;
    c.name = name; c.groupId = $("edGroup").value; c.logo = $("edLogo").value.trim();
    c.epgId = $("edEpg").value.trim(); c.hidden = $("edHidden").checked; c.lines = lines;
  } else {
    var gid = $("edGroup").value;
    var maxSort = sortedChannelsOf(gid).reduce(function (m, x) { return Math.max(m, x.sort); }, 0);
    S.data.channels.push({ id: uid("ch"), name: name, groupId: gid, logo: $("edLogo").value.trim(), epgId: $("edEpg").value.trim(), sort: maxSort + 1, hidden: $("edHidden").checked, lines: lines });
  }
  markDirty(); closeEditor(); renderAll();
}

/* ---------- 批量添加 ---------- */
function parseBatch(text) {
  var out = [];
  var isM3u = text.indexOf("#EXTINF") >= 0;
  if (isM3u) {
    var cur = null;
    text.split(/\r?\n/).forEach(function (raw) {
      var line = raw.trim();
      if (line.indexOf("#EXTINF") === 0) {
        var logoM = line.match(/tvg-logo="([^"]*)"/);
        cur = { name: line.split(",").slice(1).join(",").trim() || "未命名频道", logo: logoM ? logoM[1] : "" };
      } else if (line && line.indexOf("#") !== 0 && cur) { out.push({ name: cur.name, logo: cur.logo, url: line }); cur = null; }
    });
  } else {
    text.split(/\r?\n/).forEach(function (raw) {
      var line = raw.trim();
      if (!line || line.indexOf("#genre#") >= 0) return;
      var idx = line.indexOf(",");
      if (idx < 0) idx = line.indexOf("，");
      if (idx > 0) {
        var name = line.slice(0, idx).trim();
        var url = line.slice(idx + 1).trim();
        if (/^https?:\/\//i.test(url)) out.push({ name: name || "未命名频道", logo: "", url: url });
      }
    });
  }
  return out;
}

/* ---------- 保存 ---------- */
function setSaveMsg(msg, isErr) {
  var el = $("saveMsg");
  el.textContent = msg || "";
  el.classList.toggle("err", !!isErr);
}
function renumber() {
  S.data.groups.forEach(function (g, i) { g.sort = i + 1; });
  S.data.subscriptions.forEach(function (s, i) { s.sort = i + 1; });
  S.data.groups.forEach(function (g) {
    sortedChannelsOf(g.id).forEach(function (c, i) { c.sort = i + 1; });
  });
}
/* 三方合并：把本地改动（相对 baseline 载入快照）套到网上最新版上，
   避免保存时盖掉别人刚补的线路（例如手机后台并行搜源）。 */
function todayStamp() {
  var d = new Date();
  function p(n) { return (n < 10 ? "0" : "") + n; }
  return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate());
}
function chEq(a, b) {
  if (!a || !b) return false;
  if (a.name !== b.name || a.groupId !== b.groupId || a.logo !== b.logo || a.epgId !== b.epgId || !!a.hidden !== !!b.hidden) return false;
  if (a.lines.length !== b.lines.length) return false;
  for (var i = 0; i < a.lines.length; i++) {
    if (a.lines[i].name !== b.lines[i].name || String(a.lines[i].url).trim() !== String(b.lines[i].url).trim() || (a.lines[i].codec || "") !== (b.lines[i].codec || "") || (a.lines[i].height || null) !== (b.lines[i].height || null)) return false;
  }
  return true;
}
function mergeDocsForSave(baseline, local, remote) {
  if (!remote) { var o1 = clone(local); o1.version = Math.max(local.version || 0, baseline ? baseline.version || 0 : 0) + 1; return o1; }
  if (!baseline) { var o2 = clone(local); o2.version = Math.max(local.version || 0, remote.version || 0) + 1; return o2; }
  var out = clone(remote);
  if (JSON.stringify(local.splash) !== JSON.stringify(baseline.splash)) out.splash = clone(local.splash);
  if (JSON.stringify(local.epgUrls) !== JSON.stringify(baseline.epgUrls)) out.epgUrls = clone(local.epgUrls);
  function byId(list) { var m = {}; (list || []).forEach(function (x) { m[x.id] = x; }); return m; }
  /* 订阅 */
  var bSubs = byId(baseline.subscriptions), lSubs = byId(local.subscriptions), mSubs = byId(clone(remote.subscriptions));
  (baseline.subscriptions || []).forEach(function (s) {
    if (!lSubs[s.id]) { var r = mSubs[s.id]; if (r && r.name === s.name && r.url === s.url && r.type === s.type && r.enabled === s.enabled) delete mSubs[s.id]; }
  });
  (local.subscriptions || []).forEach(function (s) {
    var b = bSubs[s.id];
    if (!b || b.name !== s.name || b.url !== s.url || b.type !== s.type || b.enabled !== s.enabled || b.sort !== s.sort) mSubs[s.id] = clone(s);
  });
  out.subscriptions = Object.keys(mSubs).map(function (k) { return mSubs[k]; });
  /* 分组 */
  var bG = byId(baseline.groups), lG = byId(local.groups), mG = byId(clone(remote.groups));
  (local.groups || []).forEach(function (g) {
    var b = bG[g.id];
    if (!b) mG[g.id] = clone(g);
    else if (b.name !== g.name && mG[g.id]) mG[g.id].name = g.name;
  });
  var localOrderChanged = JSON.stringify((local.groups || []).map(function (g) { return g.id; })) !== JSON.stringify((baseline.groups || []).map(function (g) { return g.id; }));
  var gOrder = [];
  (localOrderChanged ? local.groups : remote.groups).forEach(function (g) { if (mG[g.id] && gOrder.indexOf(g.id) < 0) gOrder.push(g.id); });
  (remote.groups || []).concat(local.groups || []).forEach(function (g) { if (mG[g.id] && gOrder.indexOf(g.id) < 0) gOrder.push(g.id); });
  out.groups = gOrder.map(function (id) { return mG[id]; });
  /* 频道与线路 */
  var bCh = byId(baseline.channels), lCh = byId(local.channels), rCh = byId(remote.channels), mCh = {};
  var allIds = {};
  [bCh, lCh, rCh].forEach(function (m) { Object.keys(m).forEach(function (k) { allIds[k] = true; }); });
  Object.keys(allIds).forEach(function (id) {
    var b = bCh[id], l = lCh[id], r = rCh[id];
    if (!l) {
      if (!r) return;
      if (!b || !chEq(r, b)) mCh[id] = clone(r);
      return;
    }
    if (!r) {
      if (!b || !chEq(l, b)) mCh[id] = clone(l);
      return;
    }
    var m = clone(r);
    if (!b) { m.name = l.name; m.groupId = l.groupId; m.logo = l.logo; m.epgId = l.epgId; m.hidden = l.hidden; }
    else {
      if (l.name !== b.name) m.name = l.name;
      if (l.groupId !== b.groupId) m.groupId = l.groupId;
      if (l.logo !== b.logo) m.logo = l.logo;
      if (l.epgId !== b.epgId) m.epgId = l.epgId;
      if (!!l.hidden !== !!b.hidden) m.hidden = l.hidden;
    }
    var baseUrls = {}, localUrls = {}, localLine = {}, baseLine = {};
    (b ? b.lines : []).forEach(function (x) { baseUrls[String(x.url).trim()] = true; baseLine[String(x.url).trim()] = x; });
    l.lines.forEach(function (x) { localUrls[String(x.url).trim()] = true; localLine[String(x.url).trim()] = x; });
    var lines = [], seen = {};
    r.lines.forEach(function (x) {
      var u = String(x.url).trim();
      if (baseUrls[u] && !localUrls[u]) return;
      if (seen[u]) return;
      seen[u] = true;
      var lx = localLine[u], bx = baseLine[u];
      var mergedLine = { name: (lx && bx && lx.name !== bx.name) ? lx.name : x.name, url: x.url };
      var mc = (lx && lx.codec) || x.codec; if (mc) mergedLine.codec = mc;
      var mh = (lx && lx.height != null) ? lx.height : x.height; if (mh != null) mergedLine.height = mh;
      lines.push(mergedLine);
    });
    l.lines.forEach(function (x) {
      var u = String(x.url).trim();
      if (seen[u]) return;
      seen[u] = true;
      var localLine2 = { name: x.name, url: x.url };
      if (x.codec) localLine2.codec = x.codec;
      if (x.height != null) localLine2.height = x.height;
      lines.push(localLine2);
    });
    m.lines = lines;
    mCh[id] = m;
  });
  var chOrderChanged = JSON.stringify((local.channels || []).map(function (c) { return c.id; })) !== JSON.stringify((baseline.channels || []).map(function (c) { return c.id; }));
  var ordered = [];
  if (chOrderChanged) {
    (local.channels || []).forEach(function (c) { if (mCh[c.id]) ordered.push(c.id); });
    (remote.channels || []).forEach(function (c, i) {
      if (!mCh[c.id] || ordered.indexOf(c.id) >= 0) return;
      var at = ordered.length;
      for (var j = i - 1; j >= 0; j--) { var p = ordered.indexOf(remote.channels[j].id); if (p >= 0) { at = p + 1; break; } }
      ordered.splice(at, 0, c.id);
    });
  } else {
    (remote.channels || []).forEach(function (c) { if (mCh[c.id]) ordered.push(c.id); });
    (local.channels || []).forEach(function (c) { if (mCh[c.id] && ordered.indexOf(c.id) < 0) ordered.push(c.id); });
  }
  out.channels = ordered.map(function (id) { return mCh[id]; });
  var counters = {};
  out.channels.forEach(function (c) { counters[c.groupId] = (counters[c.groupId] || 0) + 1; c.sort = counters[c.groupId]; });
  var usedG = {};
  out.channels.forEach(function (c) { usedG[c.groupId] = true; });
  out.groups = out.groups.filter(function (g) {
    var b = bG[g.id];
    if (!b || lG[g.id]) return true;
    if (usedG[g.id]) return true;
    return g.name !== b.name;
  });
  out.version = Math.max(local.version || 0, remote.version || 0) + 1;
  return normalize(out);
}
function saveToGithub() {
  if (!token()) { setSaveMsg("还没有填令牌，无法保存。先在上方填入令牌。", true); return; }
  renumber();
  setSaveMsg("正在保存：先读取网上最新版本并合并你的修改…");
  $("saveBtn").disabled = true;
  var contentsPath = "/repos/" + OWNER + "/" + REPO + "/contents/" + DATA_PATH;
  var savedText = null, savedSha = null;
  gh(contentsPath + "?ref=main").then(function (cur) {
    var remote = null;
    try { remote = JSON.parse(b64DecodeUtf8(cur.content || "")); } catch (e) {}
    var merged = mergeDocsForSave(S.baseline, S.data, remote ? normalize(remote) : null);
    merged.updatedAt = todayStamp();
    S.data = merged;
    savedText = JSON.stringify(S.data, null, 2) + "\n";
    return gh(contentsPath, {
      method: "PUT",
      body: { message: "电视直播频道数据 v" + S.data.version + "（网页管理台）", content: b64EncodeUtf8(savedText), branch: "main", sha: cur.sha }
    });
  }).catch(function (e) {
    if (e.status === 404) {
      S.data.version = (S.data.version || 0) + 1;
      S.data.updatedAt = todayStamp();
      savedText = JSON.stringify(S.data, null, 2) + "\n";
      return gh(contentsPath, {
        method: "PUT",
        body: { message: "电视直播频道数据 v" + S.data.version + "（网页管理台首次创建）", content: b64EncodeUtf8(savedText), branch: "main" }
      });
    }
    throw e;
  }).then(function (res) {
    savedSha = res && res.commit && res.commit.sha;
    return syncToTvData(DATA_PATH, savedText, "电视直播频道数据 v" + S.data.version + "（网页管理台同步）");
  }).then(function (sync) {
    S.dirty = false;
    S.baseline = clone(S.data);
    localStorage.removeItem(LS_DRAFT);
    lsSet(LS_CACHE, { at: Date.now(), data: S.data });
    $("dirtyState").textContent = "没有未保存的修改";
    $("dirtyState").className = "state ok";
    renderAll();
    setSaveMsg("保存成功（HTTP 200，版本 v" + S.data.version + (savedSha ? "，提交 " + savedSha.slice(0, 7) : "") + "）。正在刷新加速节点，电视和网页约一分钟内同步…" + tvSyncNote(sync));
    purgeDual(DATA_PATH);
  }).catch(function (e) {
    setSaveMsg("保存失败：" + ghErrText(e) + "。你的修改还暂存在本机，没有丢。", true);
  }).finally(function () { renderTokenState(); });
}

/* ---------- 开屏上传 ---------- */
function uploadSplash(file) {
  var msg = $("splashMsg");
  if (!token()) { msg.textContent = "上传需要先填令牌"; msg.className = "state err"; return; }
  msg.textContent = "正在处理图片…"; msg.className = "state";
  var img = new Image();
  var objUrl = URL.createObjectURL(file);
  img.onload = function () {
    var scale = Math.min(1, 1920 / img.naturalWidth, 1080 / img.naturalHeight);
    var w = Math.max(1, Math.round(img.naturalWidth * scale));
    var h = Math.max(1, Math.round(img.naturalHeight * scale));
    var canvas = document.createElement("canvas");
    canvas.width = w; canvas.height = h;
    canvas.getContext("2d").drawImage(img, 0, 0, w, h);
    URL.revokeObjectURL(objUrl);
    canvas.toBlob(function (blob) {
      if (!blob) { msg.textContent = "图片处理失败，请换一张"; msg.className = "state err"; return; }
      blob.arrayBuffer().then(function (buf) {
        var bytes = new Uint8Array(buf);
        var bin = ""; bytes.forEach(function (b) { bin += String.fromCharCode(b); });
        var b64 = btoa(bin);
        var d = new Date();
        function p(n) { return (n < 10 ? "0" : "") + n; }
        var stamp = "" + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds());
        var path = "assets/tv-splash/custom-" + stamp + ".jpg";
        msg.textContent = "正在上传到仓库…";
        return gh("/repos/" + OWNER + "/" + REPO + "/contents/" + path, {
          method: "PUT",
          body: { message: "电视直播开屏背景（网页管理台上传）", content: b64, branch: "main" }
        }).then(function () {
          S.data.splash.imageUrl = "https://gcore.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/" + path;
          markDirty(); renderSplash();
          msg.textContent = "上传成功，已设为开屏。点下方「保存到 GitHub」后电视端生效。";
          msg.className = "state ok";
        });
      }).catch(function (e) { msg.textContent = "上传失败：" + ghErrText(e); msg.className = "state err"; });
    }, "image/jpeg", 0.85);
  };
  img.onerror = function () { msg.textContent = "图片打不开，请换一张"; msg.className = "state err"; };
  img.src = objUrl;
}

/* ---------- 初始化 ---------- */
function initAdmin() {
  loadData();
  loadManifestVersions();
  initHunt();
  initVod();
  renderTokenState();
  if (token()) {
    gh("/user").then(function (u) {
      S.tokenOk = u && u.login === OWNER;
      $("tokenState").textContent = S.tokenOk ? "令牌已保存并验证通过（" + u.login + "）" : "令牌账号不对，请换 bin999tool 的令牌";
      $("tokenState").className = "state" + (S.tokenOk ? " ok" : " err");
    }).catch(function (e) {
      $("tokenState").textContent = "令牌验证失败：" + ghErrText(e);
      $("tokenState").className = "state err";
    });
  }
  $("tokenSave").addEventListener("click", function () {
    var t = $("tokenInput").value.trim();
    if (!t) { $("tokenState").textContent = "请先粘贴令牌"; return; }
    localStorage.setItem(LS_TOKEN, t);
    $("tokenInput").value = "";
    $("tokenState").textContent = "正在验证令牌…";
    gh("/user").then(function (u) {
      if (!u || u.login !== OWNER) throw new Error("这个令牌不是 bin999tool 账号的");
      return gh("/repos/" + OWNER + "/" + REPO + "/contents/" + DATA_PATH + "?ref=main").catch(function (e) { if (e.status === 404) return null; throw e; });
    }).then(function () {
      S.tokenOk = true; renderTokenState();
      $("tokenState").textContent = "令牌验证通过，现在可以保存了";
      $("tokenState").className = "state ok";
    }).catch(function (e) {
      S.tokenOk = false;
      $("tokenState").textContent = "验证失败：" + ghErrText(e);
      $("tokenState").className = "state err";
      renderTokenState();
    });
  });
  $("tokenClear").addEventListener("click", function () {
    localStorage.removeItem(LS_TOKEN);
    sessionStorage.removeItem(SS_UNLOCK);
    S.tokenOk = false;
    alert("令牌已清除，页面已锁定。");
    location.reload();
  });
  $("chSearch").addEventListener("input", renderChannels);
  $("chFilter").addEventListener("change", renderChannels);
  $("addChannel").addEventListener("click", function () {
    S.editingId = null;
    $("editorTitle").textContent = "新增频道";
    $("edName").value = ""; $("edGroup").innerHTML = groupOptions("custom");
    $("edLogo").value = ""; $("edEpg").value = ""; $("edHidden").checked = false;
    $("edLines").innerHTML = lineRowHtml({ name: "主线路", url: "" });
    bindLineDeletes();
    $("editorCard").classList.remove("hidden");
    $("editorCard").scrollIntoView({ behavior: "smooth" });
  });
  $("edAddLine").addEventListener("click", function () {
    $("edLines").insertAdjacentHTML("beforeend", lineRowHtml({ name: "线路" + ($("edLines").children.length + 1), url: "" }));
    bindLineDeletes();
  });
  $("edSave").addEventListener("click", saveEditor);
  $("edCancel").addEventListener("click", closeEditor);
  $("edDelete").addEventListener("click", function () {
    if (!S.editingId) { closeEditor(); return; }
    var c = S.data.channels.find(function (x) { return x.id === S.editingId; });
    if (c && confirm("删除频道「" + c.name + "」？保存后电视和网页都不再显示。")) {
      S.data.channels = S.data.channels.filter(function (x) { return x.id !== c.id; });
      markDirty(); closeEditor(); renderAll();
    }
  });
  $("batchAdd").addEventListener("click", function () {
    var items = parseBatch($("batchText").value);
    var gid = $("batchGroup").value;
    if (!items.length) { $("batchMsg").textContent = "没有识别到频道，检查格式：每行「频道名,地址」"; $("batchMsg").className = "state err"; return; }
    var maxSort = sortedChannelsOf(gid).reduce(function (m, x) { return Math.max(m, x.sort); }, 0);
    items.forEach(function (it) {
      maxSort++;
      S.data.channels.push({ id: uid("ch"), name: it.name, groupId: gid, logo: it.logo || "", epgId: "", sort: maxSort, hidden: false, lines: [{ name: "主线路", url: it.url }] });
    });
    $("batchText").value = "";
    $("batchMsg").textContent = "已添加 " + items.length + " 个频道到「" + groupName(gid) + "」";
    $("batchMsg").className = "state ok";
    markDirty(); renderAll();
  });
  $("addGroup").addEventListener("click", function () {
    var name = $("newGroupName").value.trim();
    if (!name) return;
    S.data.groups.push({ id: uid("g"), name: name, sort: S.data.groups.length + 1 });
    $("newGroupName").value = "";
    markDirty(); renderAll();
  });
  $("splashEnabled").addEventListener("change", function (e) { S.data.splash.enabled = e.target.checked; markDirty(); });
  $("durMinus").addEventListener("click", function () { S.data.splash.durationSec = Math.max(1, S.data.splash.durationSec - 1); markDirty(); renderSplash(); });
  $("durPlus").addEventListener("click", function () { S.data.splash.durationSec = Math.min(10, S.data.splash.durationSec + 1); markDirty(); renderSplash(); });
  $("splashDefault").addEventListener("click", function () { S.data.splash.imageUrl = SPLASH_DEFAULT; markDirty(); renderSplash(); });
  $("splashFile").addEventListener("change", function (e) { if (e.target.files && e.target.files[0]) uploadSplash(e.target.files[0]); e.target.value = ""; });
  $("addSub").addEventListener("click", function () {
    var url = $("subUrl").value.trim();
    if (!/^https?:\/\//i.test(url)) { alert("请填写完整的订阅地址。"); return; }
    var name = $("subName").value.trim() || "我的订阅";
    S.data.subscriptions.push({ id: uid("sub"), name: name, url: url, type: $("subType").value, enabled: true, sort: S.data.subscriptions.length + 1 });
    $("subName").value = ""; $("subUrl").value = "";
    markDirty(); renderSubs();
  });
  $("subUrl").addEventListener("change", function (e) { $("subType").value = detectType(e.target.value); });
  $("addEpg").addEventListener("click", function () {
    var url = $("epgUrl").value.trim();
    if (!/^https?:\/\//i.test(url)) { alert("请填写完整的节目单地址。"); return; }
    S.data.epgUrls.push(url);
    $("epgUrl").value = "";
    markDirty(); renderEpg();
  });
  $("changePass").addEventListener("click", function () {
    var oldP = $("oldPass").value, newP = $("newPass").value;
    if (!newP || newP.length < 4) { $("passMsg").textContent = "新口令至少 4 位"; $("passMsg").className = "state err"; return; }
    verifyPasscode(oldP).then(function (r) {
      if (r !== "ok") { $("passMsg").textContent = r === "locked" ? "已锁定，请稍后再试" : "原口令不对"; $("passMsg").className = "state err"; return; }
      setPasscode(newP).then(function () {
        $("oldPass").value = ""; $("newPass").value = "";
        $("passMsg").textContent = "口令已修改"; $("passMsg").className = "state ok";
      });
    });
  });
  $("reloadBtn").addEventListener("click", function () {
    if (S.dirty && !confirm("你有未保存的修改，重新读取会丢弃这些修改。确定吗？")) return;
    localStorage.removeItem(LS_DRAFT);
    S.dirty = false;
    setSaveMsg("正在重新读取…");
    fetchRemote().then(function (remote) {
      var remoteVer = dualVersionOf(remote, "version");
      var cachedVer = S.data ? S.data.version : null;
      if (!shouldApplyDual(cachedVer, remoteVer)) { setSaveMsg("网上读到的版本（v" + remoteVer + "）比本机缓存（v" + cachedVer + "）旧，已保留本机数据。"); return; }
      lsSet(LS_CACHE, { at: Date.now(), data: remote }); setData(remote, false); setSaveMsg("已读取网上最新数据。");
    })
      .catch(function () { setSaveMsg("读取失败，网络可能不通。", true); });
  });
  $("saveBtn").addEventListener("click", saveToGithub);
}
document.addEventListener("DOMContentLoaded", initLock);

/* ================= 一键搜源 ================= */
var REGISTRY_PATH = "source-lists.json";
var HUNT_SEED = {
  version: 1,
  lists: [
    { name: "Guovin iptv-api（M3U）", url: "https://raw.githubusercontent.com/Guovin/iptv-api/gd/output/result.m3u", format: "m3u", enabled: true },
    { name: "Guovin iptv-api（TXT）", url: "https://raw.githubusercontent.com/Guovin/iptv-api/gd/output/result.txt", format: "txt", enabled: true },
    { name: "suxuang myIPTV IPv4", url: "https://raw.githubusercontent.com/suxuang/myIPTV/main/ipv4.m3u", format: "m3u", enabled: true },
    { name: "iptv-org 中国", url: "https://raw.githubusercontent.com/iptv-org/iptv/master/streams/cn.m3u", format: "m3u", enabled: true },
    { name: "fanmingming IPv6", url: "https://raw.githubusercontent.com/fanmingming/live/main/tv/m3u/ipv6.m3u", format: "m3u", enabled: true },
    { name: "vbskycn IPv4", url: "https://live.zbds.top/tv/iptv4.m3u", format: "m3u", enabled: true },
    { name: "APTV（Kimentanm）", url: "https://raw.githubusercontent.com/Kimentanm/aptv/master/m3u/iptv.m3u", format: "m3u", enabled: true },
    { name: "YueChan Live（组播源，默认关）", url: "https://raw.githubusercontent.com/YueChan/Live/main/IPTV.m3u", format: "m3u", enabled: false }
  ]
};
var H = { registry: clone(HUNT_SEED), fromRepo: false, dirty: false, deleted: {}, running: false, cancelled: false, report: null, listStatus: {} };

function parseRegistry(d) {
  if (!d || !Array.isArray(d.lists)) return null;
  var lists = [];
  d.lists.forEach(function (l) {
    if (!l || !l.url) return;
    lists.push({ name: String(l.name || ""), url: String(l.url).trim(), format: ["auto", "m3u", "txt"].indexOf(l.format) >= 0 ? l.format : "auto", enabled: l.enabled !== false });
  });
  return { version: parseInt(d.version, 10) || 1, lists: lists };
}
function loadRegistry() {
  var cachedVer = null;
  var cache = lsGet(LS_REGISTRY);
  if (cache) {
    var creg = parseRegistry(cache);
    if (creg) { H.registry = creg; H.fromRepo = true; cachedVer = creg.version; }
  }
  renderRegistry();
  fetchDualJson(REGISTRY_PATH, "version").then(function (best) {
    var reg = parseRegistry(best.data);
    if (!reg) return;
    if (!shouldApplyDual(cachedVer, reg.version)) {
      console.log("registry: remote v" + reg.version + " older than cache v" + cachedVer + ", kept cache");
      return;
    }
    if (H.dirty) { H.fromRepo = true; return; }
    H.registry = reg; H.fromRepo = true;
    lsSet(LS_REGISTRY, reg);
    renderRegistry();
  }).catch(function () { renderRegistry(); });
}
function renderRegistry() {
  var html = "";
  H.registry.lists.forEach(function (l, i) {
    var st = H.listStatus[l.url];
    html += '<div class="list-row"><label class="check"><input type="checkbox" data-hunt-toggle="' + i + '"' + (l.enabled ? " checked" : "") + "></label>" +
      '<span class="grow"><b>' + esc(l.name || "未命名源") + "</b><br>" + esc(l.url) +
      (st ? '<br><span class="state ' + (st.ok ? "ok" : "err") + '">' + esc(st.ok ? ("已抓取 " + st.count + " 条") : st.detail) + "</span>" : "") +
      '</span><span class="badge">' + esc(l.format) + '</span>' +
      '<button type="button" data-hunt-del="' + i + '">删除</button></div>';
  });
  if (!H.fromRepo) html += '<p class="note">仓库里还没有源列表文件，上面是内置常用源。点「保存源列表」后写入仓库，手机管理端也能共用。</p>';
  $("huntRegistryList").innerHTML = html;
  $("huntRegistryList").querySelectorAll("[data-hunt-toggle]").forEach(function (cb) {
    cb.addEventListener("change", function () { H.registry.lists[parseInt(cb.getAttribute("data-hunt-toggle"), 10)].enabled = cb.checked; H.dirty = true; });
  });
  $("huntRegistryList").querySelectorAll("[data-hunt-del]").forEach(function (b) {
    b.addEventListener("click", function () {
      var i = parseInt(b.getAttribute("data-hunt-del"), 10);
      H.deleted[H.registry.lists[i].url] = true;
      H.registry.lists.splice(i, 1);
      H.dirty = true;
      renderRegistry();
    });
  });
}
function mergeRegistry(local, remote, deleted) {
  var byUrl = {};
  if (remote) remote.lists.forEach(function (l) { byUrl[l.url] = clone(l); });
  Object.keys(deleted || {}).forEach(function (u) { delete byUrl[u]; });
  local.lists.forEach(function (l) { byUrl[l.url] = clone(l); });
  var ordered = [], seen = {};
  local.lists.forEach(function (l) { if (byUrl[l.url] && !seen[l.url]) { seen[l.url] = true; ordered.push(byUrl[l.url]); } });
  if (remote) remote.lists.forEach(function (l) { if (byUrl[l.url] && !seen[l.url]) { seen[l.url] = true; ordered.push(byUrl[l.url]); } });
  return { version: Math.max(local.version || 0, remote ? remote.version || 0 : 0) + 1, lists: ordered };
}
function saveRegistry() {
  var msg = $("huntRegistryMsg");
  if (!token()) { msg.textContent = "保存源列表需要先填令牌。"; msg.className = "state err"; return; }
  msg.textContent = "正在保存源列表…"; msg.className = "state";
  var path = "/repos/" + OWNER + "/" + REPO + "/contents/" + REGISTRY_PATH;
  var savedMerged = null, savedText = null;
  gh(path + "?ref=main").then(function (cur) {
    var remote = null;
    try { remote = parseRegistry(JSON.parse(b64DecodeUtf8(cur.content || ""))); } catch (e) {}
    savedMerged = mergeRegistry(H.registry, remote, H.deleted);
    savedText = JSON.stringify(savedMerged, null, 2) + "\n";
    return gh(path, { method: "PUT", body: { message: "电视直播源列表（网页管理台）", content: b64EncodeUtf8(savedText), branch: "main", sha: cur.sha } });
  }).catch(function (e) {
    if (e.status === 404) {
      savedMerged = mergeRegistry(H.registry, null, H.deleted);
      savedText = JSON.stringify(savedMerged, null, 2) + "\n";
      return gh(path, { method: "PUT", body: { message: "电视直播源列表（网页管理台首次创建）", content: b64EncodeUtf8(savedText), branch: "main" } });
    }
    throw e;
  }).then(function () {
    return syncToTvData(REGISTRY_PATH, savedText, "电视直播源列表（网页管理台同步）");
  }).then(function (sync) {
    H.registry = savedMerged; H.fromRepo = true; H.dirty = false; H.deleted = {};
    lsSet(LS_REGISTRY, savedMerged);
    renderRegistry();
    msg.textContent = "源列表已保存，手机管理端也能用同一份。" + tvSyncNote(sync);
    msg.className = "state ok";
    purgeDual(REGISTRY_PATH);
  }).catch(function (e) {
    msg.textContent = "保存失败：" + ghErrText(e);
    msg.className = "state err";
  });
}


/* ================= 点播源 ================= */
var VOD_PATH = "vod-sources.json";
var V = { doc: { version: 0, updatedAt: "", sources: [] }, baseline: null, fromRepo: false, dirty: false, deleted: {}, tests: {}, editingId: null };

/* VOD_PURE_START */
function parseVod(d) {
  if (!d || typeof d !== "object") return null;
  var sources = [];
  (Array.isArray(d.sources) ? d.sources : []).forEach(function (x) {
    if (!x || !x.id || !x.url) return;
    sources.push({
      id: String(x.id), name: String(x.name || x.url),
      type: x.type === "tvbox-config" ? "tvbox-config" : "cms-json",
      url: String(x.url).trim(), enabled: x.enabled !== false,
      sort: parseInt(x.sort, 10) || 0
    });
  });
  sources.sort(function (a, b) { return a.sort - b.sort || String(a.name).localeCompare(String(b.name)); });
  return { version: parseInt(d.version, 10) || 0, updatedAt: String(d.updatedAt || ""), sources: sources };
}
function vodRenumber(list) {
  return list.map(function (x, i) { var o = clone(x); o.sort = (i + 1) * 10; return o; });
}
function vodEq(a, b) {
  return a && b && a.name === b.name && a.type === b.type && a.url === b.url && a.enabled === b.enabled && a.sort === b.sort;
}
function mergeVodDocs(baseline, local, remote) {
  var byId = {};
  (remote ? remote.sources : []).forEach(function (x) { byId[x.id] = clone(x); });
  var bBy = {};
  (baseline ? baseline.sources : []).forEach(function (x) { bBy[x.id] = x; });
  var lBy = {};
  local.sources.forEach(function (x) { lBy[x.id] = x; });
  local.sources.forEach(function (x) {
    var b = bBy[x.id];
    if (!b || !vodEq(b, x)) byId[x.id] = clone(x);
  });
  (baseline ? baseline.sources : []).forEach(function (b) {
    if (!lBy[b.id]) { var r = byId[b.id]; if (r && vodEq(r, b)) delete byId[b.id]; }
  });
  var ordered = [], seen = {};
  local.sources.forEach(function (x) { if (byId[x.id] && !seen[x.id]) { seen[x.id] = true; ordered.push(byId[x.id]); } });
  (remote ? remote.sources : []).forEach(function (x) { if (byId[x.id] && !seen[x.id]) { seen[x.id] = true; ordered.push(byId[x.id]); } });
  return {
    version: Math.max(local.version || 0, remote ? remote.version || 0 : 0) + 1,
    updatedAt: todayStamp(),
    sources: vodRenumber(ordered)
  };
}
function parseTvboxConfig(d) {
  if (!d || !Array.isArray(d.sites)) return null;
  var sources = [], skipped = 0, seen = {};
  d.sites.forEach(function (x) {
    if (!x || parseInt(x.type, 10) !== 1 || !x.api) { skipped++; return; }
    var api = String(x.api).trim();
    if (seen[api]) return;
    seen[api] = true;
    sources.push({
      id: uid("vod"), name: String(x.name || x.key || api),
      type: "cms-json", url: api, enabled: true, sort: 0
    });
  });
  return { sources: sources, skipped: skipped };
}
function vodCmsUrl(base, params) {
  var u = new URL(String(base).trim());
  Object.keys(params).forEach(function (k) { u.searchParams.set(k, params[k]); });
  return u.toString();
}
function vodCategoryCount(d) {
  if (!d || typeof d !== "object") return null;
  if (Array.isArray(d["class"])) return d["class"].length;
  if (Array.isArray(d.list)) return 0;
  return null;
}
function vodSearchCount(d) {
  if (!d || typeof d !== "object") return null;
  if (Array.isArray(d.list)) return d.list.length;
  var t = parseInt(d.total, 10);
  return isNaN(t) ? null : t;
}
/* VOD_PURE_END */

function loadVod() {
  var cachedVer = null;
  var cache = lsGet(LS_VOD);
  if (cache) {
    var cdoc = parseVod(cache);
    if (cdoc) { V.doc = cdoc; V.baseline = clone(cdoc); V.fromRepo = true; cachedVer = cdoc.version; }
  }
  renderVod();
  fetchDualJson(VOD_PATH, "version").then(function (best) {
    var doc = parseVod(best.data);
    if (!doc) return;
    if (!shouldApplyDual(cachedVer, doc.version)) return;
    if (V.dirty) { V.fromRepo = true; return; }
    V.doc = doc; V.baseline = clone(doc); V.fromRepo = true;
    lsSet(LS_VOD, doc);
    renderVod();
  }).catch(function () { renderVod(); });
}
function renderVod() {
  var html = "";
  V.doc.sources.forEach(function (x, i) {
    var t = V.tests[x.id];
    html += '<div class="list-row"><label class="check"><input type="checkbox" data-vod-toggle="' + i + '"' + (x.enabled ? " checked" : "") + '></label>' +
      '<span class="grow"><b>' + esc(x.name) + '</b> <span class="badge">' + (x.type === "tvbox-config" ? "TVBox 配置" : "CMS 接口") + '</span><br>' + esc(x.url) +
      (t ? '<br><span class="state ' + (t.ok ? "ok" : "err") + '">' + esc((t.ok ? "✓ " : "✗ ") + t.detail) + '</span>' : "") +
      '</span>' +
      '<button type="button" data-vod-up="' + i + '">上移</button>' +
      '<button type="button" data-vod-down="' + i + '">下移</button>' +
      '<button type="button" data-vod-test="' + i + '">测试</button>' +
      '<button type="button" data-vod-edit="' + i + '">修改</button>' +
      '<button type="button" data-vod-del="' + i + '">删除</button></div>';
  });
  if (!V.doc.sources.length) html += '<p class="note">还没有点播源，在下面添加第一个。</p>';
  if (!V.fromRepo) html += '<p class="note">仓库里还没有点播源文件，添加并点「保存点播源」后会自动创建。</p>';
  $("vodList").innerHTML = html;
  $("vodList").querySelectorAll("[data-vod-toggle]").forEach(function (cb) {
    cb.addEventListener("change", function () {
      V.doc.sources[parseInt(cb.getAttribute("data-vod-toggle"), 10)].enabled = cb.checked;
      V.dirty = true;
    });
  });
  function bind(attr, fn) {
    $("vodList").querySelectorAll("[" + attr + "]").forEach(function (b) {
      b.addEventListener("click", function () { fn(parseInt(b.getAttribute(attr), 10)); });
    });
  }
  bind("data-vod-up", function (i) {
    if (i <= 0) return;
    var t = V.doc.sources[i - 1]; V.doc.sources[i - 1] = V.doc.sources[i]; V.doc.sources[i] = t;
    V.doc.sources = vodRenumber(V.doc.sources); V.dirty = true; renderVod();
  });
  bind("data-vod-down", function (i) {
    if (i >= V.doc.sources.length - 1) return;
    var t = V.doc.sources[i + 1]; V.doc.sources[i + 1] = V.doc.sources[i]; V.doc.sources[i] = t;
    V.doc.sources = vodRenumber(V.doc.sources); V.dirty = true; renderVod();
  });
  bind("data-vod-test", function (i) { testVodSource(V.doc.sources[i]); });
  bind("data-vod-edit", function (i) {
    var x = V.doc.sources[i];
    V.editingId = x.id;
    $("vodName").value = x.name; $("vodUrl").value = x.url; $("vodType").value = x.type;
    $("vodAdd").textContent = "保存修改";
    $("vodName").focus();
  });
  bind("data-vod-del", function (i) {
    var x = V.doc.sources[i];
    if (!confirm("确定删掉点播源「" + x.name + "」吗？保存后电视上就没有它了。")) return;
    V.deleted[x.id] = true;
    delete V.tests[x.id];
    V.doc.sources.splice(i, 1);
    V.doc.sources = vodRenumber(V.doc.sources);
    V.dirty = true;
    renderVod();
  });
}
function vodMsg(text, isErr) {
  var m = $("vodMsg");
  m.textContent = text;
  m.className = "state" + (isErr ? " err" : " ok");
}
function addVodFromForm() {
  var url = $("vodUrl").value.trim();
  if (!/^https?:\/\//i.test(url)) { vodMsg("源地址要以 http:// 或 https:// 开头。", true); return; }
  var name = $("vodName").value.trim() || url;
  var type = $("vodType").value === "tvbox-config" ? "tvbox-config" : "cms-json";
  if (V.editingId) {
    V.doc.sources.forEach(function (x) {
      if (x.id === V.editingId) { x.name = name; x.url = url; x.type = type; }
    });
    V.editingId = null;
    $("vodAdd").textContent = "＋ 添加源";
  } else {
    V.doc.sources.push({ id: uid("vod"), name: name, type: type, url: url, enabled: true, sort: 0 });
  }
  V.doc.sources = vodRenumber(V.doc.sources);
  V.dirty = true;
  $("vodName").value = ""; $("vodUrl").value = "";
  renderVod();
  vodMsg("已加入列表，点「保存点播源」后电视上生效。");
}
function importTvboxFromForm() {
  var url = $("vodTvboxUrl").value.trim();
  if (!/^https?:\/\//i.test(url)) { vodMsg("TVBox 配置地址要以 http:// 或 https:// 开头。", true); return; }
  vodMsg("正在读取 TVBox 配置…");
  fetch(url, { cache: "no-store" }).then(function (r) {
    if (!r.ok) throw new Error("HTTP " + r.status);
    return r.json();
  }).then(function (d) {
    var parsed = parseTvboxConfig(d);
    if (!parsed) { vodMsg("这个地址返回的不是 TVBox 配置 JSON。", true); return; }
    var have = {};
    V.doc.sources.forEach(function (x) { have[x.url] = true; });
    var fresh = parsed.sources.filter(function (x) { return !have[x.url]; });
    V.doc.sources = vodRenumber(V.doc.sources.concat(fresh));
    V.dirty = true;
    renderVod();
    vodMsg("已导入 " + fresh.length + " 个 CMS 源，跳过 " + parsed.skipped + " 个爬虫源。点「保存点播源」后电视上生效。");
  }).catch(function (e) {
    var msg = String((e && e.message) || e);
    vodMsg(msg.indexOf("HTTP ") === 0 ? "导入失败：" + msg : "导入失败：网页读不到这个配置（可能是跨域限制），可以在手机管理端里导入。", true);
  });
}
function testVodSource(x) {
  V.tests[x.id] = { ok: false, detail: "测试中…" };
  renderVod();
  function done(ok, detail) { V.tests[x.id] = { ok: ok, detail: detail }; renderVod(); }
  function corsNote() { return "无法在网页验证（跨域限制），不等于失效，手机管理端测更准"; }
  if (x.type === "tvbox-config") {
    fetch(x.url, { cache: "no-store" }).then(function (r) {
      if (!r.ok) { done(false, "配置 HTTP " + r.status); return null; }
      return r.json();
    }).then(function (d) {
      if (!d) return;
      var parsed = parseTvboxConfig(d);
      if (!parsed) { done(false, "不是 TVBox 配置 JSON"); return; }
      if (!parsed.sources.length) { done(false, "配置里没有可用的 CMS 源（跳过 " + parsed.skipped + " 个爬虫源）"); return; }
      done(true, "可用：含 " + parsed.sources.length + " 个 CMS 源，跳过 " + parsed.skipped + " 个爬虫源");
    }).catch(function () { done(false, corsNote()); });
    return;
  }
  fetch(vodCmsUrl(x.url, { ac: "list" }), { cache: "no-store" }).then(function (r) {
    if (!r.ok) { done(false, "分类接口 HTTP " + r.status); return null; }
    return r.json();
  }).then(function (d) {
    if (!d) return;
    var cats = vodCategoryCount(d);
    if (cats === null) { done(false, "分类接口返回的不是 CMS JSON"); return; }
    fetch(vodCmsUrl(x.url, { ac: "detail", wd: "测试" }), { cache: "no-store" }).then(function (r2) {
      if (!r2.ok) { done(false, "分类 " + cats + " 个，搜索接口 HTTP " + r2.status); return null; }
      return r2.json();
    }).then(function (d2) {
      if (!d2) return;
      var hits = vodSearchCount(d2);
      if (hits === null) { done(false, "分类 " + cats + " 个，搜索返回格式不对"); return; }
      done(true, "可用：分类 " + cats + " 个，搜索有响应（" + hits + " 条）");
    }).catch(function () { done(false, "分类 " + cats + " 个，搜索无法在网页验证（跨域限制）"); });
  }).catch(function () { done(false, corsNote()); });
}
function saveVod() {
  if (!token()) { vodMsg("保存点播源需要先填令牌。", true); return; }
  if (!confirm("保存点播源？共 " + V.doc.sources.length + " 个源，保存后电视上刷新就能用。")) return;
  vodMsg("正在保存点播源…");
  var path = "/repos/" + OWNER + "/" + REPO + "/contents/" + VOD_PATH;
  var savedDoc = null, savedText = null;
  gh(path + "?ref=main").then(function (cur) {
    var remote = null;
    try { remote = parseVod(JSON.parse(b64DecodeUtf8(cur.content || ""))); } catch (e) {}
    savedDoc = mergeVodDocs(V.baseline, V.doc, remote);
    savedText = JSON.stringify(savedDoc, null, 2) + "\n";
    return gh(path, { method: "PUT", body: { message: "点播源 v" + savedDoc.version + "（网页管理台）", content: b64EncodeUtf8(savedText), branch: "main", sha: cur.sha } });
  }).catch(function (e) {
    if (e.status === 404) {
      savedDoc = mergeVodDocs(V.baseline, V.doc, null);
      savedText = JSON.stringify(savedDoc, null, 2) + "\n";
      return gh(path, { method: "PUT", body: { message: "点播源 v" + savedDoc.version + "（网页管理台首次创建）", content: b64EncodeUtf8(savedText), branch: "main" } });
    }
    throw e;
  }).then(function () {
    return syncToTvData(VOD_PATH, savedText, "点播源 v" + savedDoc.version + "（网页管理台同步）");
  }).then(function (sync) {
    V.doc = savedDoc; V.baseline = clone(savedDoc); V.fromRepo = true; V.dirty = false; V.deleted = {};
    lsSet(LS_VOD, savedDoc);
    renderVod();
    vodMsg("点播源已保存，电视上刷新就能用。" + tvSyncNote(sync));
    purgeDual(VOD_PATH);
  }).catch(function (e) {
    vodMsg("保存失败：" + ghErrText(e), true);
  });
}
function initVod() {
  loadVod();
  $("vodAdd").addEventListener("click", addVodFromForm);
  $("vodImport").addEventListener("click", importTvboxFromForm);
  $("vodSave").addEventListener("click", saveVod);
}

/* ---- 播放列表解析与匹配（与 管理端同一套规则） ---- */
/* HUNT_PURE_START */
/* 内置收台目录：央视 20 + 卫视 34（源自频道数据 v4 预设，国际台已按宝宝决定去掉）。
频道表可以是空的：一键收台按这个目录从零建台。 */
var HUNT_CATALOG = [
  { id: "cctv1", name: "CCTV-1综合", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv1.png", epgId: "CCTV1.cn@SD", sort: 1 },
  { id: "cctv2", name: "CCTV-2财经", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv2.png", epgId: "CCTV2.cn@SD", sort: 2 },
  { id: "cctv3", name: "CCTV-3综艺", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv3.png", epgId: "CCTV3.cn@SD", sort: 3 },
  { id: "cctv4", name: "CCTV-4中文国际", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv4.png", epgId: "CCTV4Asia.cn@SD", sort: 4 },
  { id: "cctv5", name: "CCTV-5体育", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv5.png", epgId: "CCTV5.cn@SD", sort: 5 },
  { id: "cctv5plus", name: "CCTV-5+体育赛事", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv5plus.png", epgId: "CCTV5Plus.cn@SD", sort: 6 },
  { id: "cctv6", name: "CCTV-6电影", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv6.png", epgId: "CCTV6.cn@SD", sort: 7 },
  { id: "cctv7", name: "CCTV-7国防军事", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv7.png", epgId: "CCTV7.cn@SD", sort: 8 },
  { id: "cctv8", name: "CCTV-8电视剧", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv8.png", epgId: "CCTV8.cn@SD", sort: 9 },
  { id: "cctv9", name: "CCTV-9纪录", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv9.png", epgId: "CCTV9.cn@SD", sort: 10 },
  { id: "cctv10", name: "CCTV-10科教", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv10.png", epgId: "CCTV10.cn@SD", sort: 11 },
  { id: "cctv11", name: "CCTV-11戏曲", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv11.png", epgId: "CCTV11.cn@SD", sort: 12 },
  { id: "cctv12", name: "CCTV-12社会与法", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv12.png", epgId: "CCTV12.cn@SD", sort: 13 },
  { id: "cctv13", name: "CCTV-13新闻", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv13.png", epgId: "CCTV13.cn@SD", sort: 14 },
  { id: "cctv14", name: "CCTV-14少儿", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv14.png", epgId: "CCTV14.cn@SD", sort: 15 },
  { id: "cctv15", name: "CCTV-15音乐", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv15.png", epgId: "CCTV15.cn@SD", sort: 16 },
  { id: "cctv16", name: "CCTV-16奥林匹克", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv16.png", epgId: "CCTV16.cn@SD", sort: 17 },
  { id: "cctv17", name: "CCTV-17农业农村", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv17.png", epgId: "CCTV17.cn@HD", sort: 18 },
  { id: "cctv4europe", name: "CCTV-4欧洲", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv4europe.png", epgId: "CCTV4Europe.cn@SD", sort: 19 },
  { id: "cctv4america", name: "CCTV-4美洲", groupId: "cctv", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/cctv4america.png", epgId: "CCTV4America.cn@SD", sort: 20 },
  { id: "anhui-tv", name: "安徽卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/anhui-tv.png", epgId: "AnhuiTV.cn@SD", sort: 1 },
  { id: "beijing-tv", name: "北京卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/beijing-tv.png", epgId: "BeijingSatelliteTV.cn@SD", sort: 2 },
  { id: "bingtuan-tv", name: "兵团卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/bingtuan-tv.png", epgId: "BingtuanTV.cn@SD", sort: 3 },
  { id: "chongqing-tv", name: "重庆卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/chongqing-tv.png", epgId: "ChongqingTV.cn@SD", sort: 4 },
  { id: "dongnan-tv", name: "福建东南卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/dongnan-tv.png", epgId: "SETV.cn@SD", sort: 5 },
  { id: "gansu-tv", name: "甘肃卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/gansu-tv.png", epgId: "GansuTV.cn@SD", sort: 6 },
  { id: "guangdong-tv", name: "广东卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/guangdong-tv.png", epgId: "GuangdongSatelliteTV.cn@SD", sort: 7 },
  { id: "guangxi-tv", name: "广西卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/guangxi-tv.png", epgId: "GuangxiTV.cn@SD", sort: 8 },
  { id: "guizhou-tv", name: "贵州卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/guizhou-tv.png", epgId: "GuizhouTV.cn@SD", sort: 9 },
  { id: "hainan-tv", name: "海南卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/hainan-tv.png", epgId: "HainanTV.cn@SD", sort: 10 },
  { id: "hebei-tv", name: "河北卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/hebei-tv.png", epgId: "HebeiTV.cn@SD", sort: 11 },
  { id: "heilongjiang-tv", name: "黑龙江卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/heilongjiang-tv.png", epgId: "HeilongjiangTV.cn@SD", sort: 12 },
  { id: "henan-tv", name: "河南卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/henan-tv.png", epgId: "HenanTVSatellite.cn@SD", sort: 13 },
  { id: "hubei-tv", name: "湖北卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/hubei-tv.png", epgId: "HubeiSatelliteTV.cn@SD", sort: 14 },
  { id: "hunan-tv", name: "湖南卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/hunan-tv.png", epgId: "HunanTV.cn@SD", sort: 15 },
  { id: "jiangsu-tv", name: "江苏卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/jiangsu-tv.png", epgId: "JiangsuSatelliteTV.cn@SD", sort: 16 },
  { id: "jiangxi-tv", name: "江西卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/jiangxi-tv.png", epgId: "JiangxiTV.cn@SD", sort: 17 },
  { id: "jilin-tv", name: "吉林卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/jilin-tv.png", epgId: "JilinTVStation.cn@SD", sort: 18 },
  { id: "liaoning-tv", name: "辽宁卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/liaoning-tv.png", epgId: "LiaoningTV.cn@SD", sort: 19 },
  { id: "neimenggu-tv", name: "内蒙古卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/neimenggu-tv.png", epgId: "NeiMonggolChineseTV.cn@SD", sort: 20 },
  { id: "ningxia-tv", name: "宁夏卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/ningxia-tv.png", epgId: "NingxiaSatelliteChannel.cn@SD", sort: 21 },
  { id: "qinghai-tv", name: "青海卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/qinghai-tv.png", epgId: "QinghaiTV.cn@SD", sort: 22 },
  { id: "sansha-tv", name: "三沙卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/sansha-tv.png", epgId: "SanshaTV.cn@SD", sort: 23 },
  { id: "shaanxi-tv", name: "陕西卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/shaanxi-tv.png", epgId: "ShaanxiTV.cn@SD", sort: 24 },
  { id: "shandong-tv", name: "山东卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/shandong-tv.png", epgId: "ShandongTV.cn@SD", sort: 25 },
  { id: "dongfang-tv", name: "东方卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/dongfang-tv.png", epgId: "DragonTV.cn@SD", sort: 26 },
  { id: "shanxi-tv", name: "山西卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/shanxi-tv.png", epgId: "ShanxiTV.cn@SD", sort: 27 },
  { id: "shenzhen-tv", name: "深圳卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/shenzhen-tv.png", epgId: "ShenzhenTV.cn@SD", sort: 28 },
  { id: "sichuan-tv", name: "四川卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/sichuan-tv.png", epgId: "SichuanTV1.cn@SD", sort: 29 },
  { id: "tianjin-tv", name: "天津卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/tianjin-tv.png", epgId: "TianjinTV.cn@SD", sort: 30 },
  { id: "xinjiang-tv", name: "新疆卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/xinjiang-tv.png", epgId: "XizangTVChinese.cn@SD", sort: 31 },
  { id: "xizang-tv", name: "西藏卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/xizang-tv.png", epgId: "XizangTVTibetan.cn@SD", sort: 32 },
  { id: "yunnan-tv", name: "云南卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/yunnan-tv.png", epgId: "YunnanSatelliteTV.cn@SD", sort: 33 },
  { id: "zhejiang-tv", name: "浙江卫视", groupId: "weishi", logo: "https://cdn.jsdelivr.net/gh/bin999tool/tv-data@main/assets/logos/zhejiang-tv.png", epgId: "ZhejiangSatelliteTV.cn@SD", sort: 34 },
];
var HUNT_DEFAULT_GROUPS = [
{ id: "cctv", name: "央视", sort: 1},
{ id: "weishi", name: "卫视", sort: 2},
{ id: "custom", name: "自定义", sort: 3}
];
function huntAttr(line, key) {
var m = new RegExp(key + '="([^"]*)"').exec(line);
return m? m[1].trim(): "";
}
function huntExtinfName(line) {
var inQ = false;
for (var i = 0; i < line.length; i++) {
var ch = line.charAt(i);
if (ch === '"') inQ =!inQ;
if (ch === "," &&!inQ) return line.slice(i + 1).trim();
}
return "";
}
function parseHuntM3u(text, sourceList) {
var out = [], name = null, tvgName = "", tvgId = "", group = "";
String(text).split(/\r?\n/).forEach(function (raw) {
var line = raw.trim();
if (!line) return;
if (line.indexOf("#EXTINF") === 0) { name = huntExtinfName(line); tvgName = huntAttr(line, "tvg-name"); tvgId = huntAttr(line, "tvg-id"); group = huntAttr(line, "group-title"); return;}
if (line.charAt(0) === "#") return;
if (name!== null) { out.push({ name: name || tvgName, url: line, group: group, tvgName: tvgName, tvgId: tvgId, sourceList: sourceList}); name = null; tvgName = ""; tvgId = ""; group = "";}
});
return out;
}
function parseHuntTxt(text, sourceList) {
var out = [], group = "";
String(text).split(/\r?\n/).forEach(function (raw) {
var line = raw.trim();
if (!line || line.charAt(0) === "#") return;
if (line.indexOf("#genre#") >= 0) { group = line.split(",")[0].split("，")[0].trim(); return;}
var idx = line.indexOf(","), idxCn = line.indexOf("，");
if (idx < 0 || (idxCn >= 0 && idxCn < idx)) idx = idxCn;
if (idx <= 0) return;
var name = line.slice(0, idx).trim(), url = line.slice(idx + 1).trim();
if (name && url) out.push({ name: name, url: url, group: group, tvgName: "", tvgId: "", sourceList: sourceList});
});
return out;
}
function parseHuntPlaylist(text, format, sourceList) {
if (format === "m3u") return parseHuntM3u(text, sourceList);
if (format === "txt") return parseHuntTxt(text, sourceList);
return String(text).indexOf("#EXTINF") >= 0? parseHuntM3u(text, sourceList): parseHuntTxt(text, sourceList);
}
function huntNormalizeName(raw) {
var s = String(raw || "").trim().toLowerCase();
s = s.replace(/[\s　]+/g, "");
s = s.replace(/[\[\]（）()「」『』《》<>\-—_·・:：;；,，.。\/\\|]/g, "");
var suffixes = ["超高清", "高清", "标清", "ipv4", "ipv6", "4k", "8k", "hd", "sd", "频道"];
for (var i = 0; i < suffixes.length; i++) {
var suf = suffixes[i];
if (s.length > suf.length && s.slice(-suf.length) === suf) { s = s.slice(0, -suf.length); break;}
}
return s;
}
function huntCctvKey(norm) {
var m = /^(?:cctv|央视|中央)(\d{1,2})(plus|\+)?(.*)$/.exec(norm);
if (!m) return (norm === "cctv4k" || norm === "cctv8k")? norm: null;
var num = parseInt(m[1], 10), rest = m[3] || "";
if (num === 4 && (rest.indexOf("欧洲") >= 0 || rest.indexOf("europe") >= 0)) return "cctv4europe";
if (num === 4 && (rest.indexOf("美洲") >= 0 || rest.indexOf("america") >= 0)) return "cctv4america";
if (rest === "k") return "cctv" + num + "k";
if (m[2]) return "cctv" + num + "plus";
return "cctv" + num;
}
function huntEpgKey(raw) {
var s = String(raw || "").trim().toLowerCase();
var dot = s.indexOf(".");
if (dot > 0) s = s.slice(0, dot);
return s.replace(/[^a-z0-9+]/g, "");
}
var HUNT_ALIASES = {
"dongnan-tv": ["东南卫视", "setv", "fujiansoutheasttv"],
"dongfang-tv": ["上海东方卫视", "dragontv", "shanghaidragontv"],
"neimenggu-tv": ["内蒙卫视", "neimonggoltv", "innermongoliatv"],
"beijing-tv": ["brtv北京卫视", "beijingsatellitetv", "btv1"],
"cgtn": ["cgtn", "cgtnenglish", "cgtn英语"],
"cgtn-doc": ["cgtndocumentary", "cgtn记录", "cgtn纪录片"],
"abc-news-au": ["abcnews", "abcnewsaustralia", "abc新闻"],
"aljazeera": ["aljazeera", "aljazeeraenglish", "半岛电视台"],
"bbc-news": ["bbcnews", "bbc"],
"dw": ["dw", "dwenglish", "德国之声"],
"euronews": ["euronews", "euronewsenglish"],
"france24": ["france24", "france24english", "法国24"],
"nasa": ["nasa", "nasatv", "nasatelevision"],
"nhk-world": ["nhkworld", "nhkworldjapan", "nhk"],
"trt-world": ["trtworld"],
"arirang": ["arirang", "arirangtv"],
"xinjiang-tv": ["xinjiangtv", "新疆电视台"],
"xizang-tv": ["xizangtv", "tibettv", "西藏电视台"],
"bingtuan-tv": ["兵团电视台"],
"sansha-tv": ["三沙电视台"]
};
function huntChannelKeys(c) {
var keys = {};
var norm = huntNormalizeName(c.name);
if (norm) keys[norm] = true;
var ck = huntCctvKey(norm);
if (ck) keys[ck] = true;
var epg = huntEpgKey(c.epgId);
if (epg) keys[epg] = true;
keys[String(c.id).replace(/-/g, "")] = true;
(HUNT_ALIASES[c.id] || []).forEach(function (a) {
var an = huntNormalizeName(a); if (an) keys[an] = true;
var ae = huntEpgKey(a); if (ae) keys[ae] = true;
});
return Object.keys(keys);
}
function huntCatalogById(id) {
for (var i = 0; i < HUNT_CATALOG.length; i++) if (HUNT_CATALOG[i].id === id) return HUNT_CATALOG[i];
return null;
}
/* 目录条目在频道表里对应的已有频道：同 id，或匹配键（台名/CCTV键/EPG键/id/别名）重叠。 */
function huntFindExistingForCatalog(doc, cat) {
var channels = (doc && doc.channels) || [];
var i, c;
for (i = 0; i < channels.length; i++) if (channels[i].id === cat.id) return channels[i];
var catKeys = {};
huntChannelKeys(cat).forEach(function (k) { catKeys[k] = true;});
for (i = 0; i < channels.length; i++) {
c = channels[i];
if (huntCatalogById(c.id)) continue;
var keys = huntChannelKeys(c);
for (var j = 0; j < keys.length; j++) if (catKeys[keys[j]]) return c;
}
return null;
}
function huntMatchEntry(e, keyToChannel) {
var tvgKey = huntEpgKey(e.tvgId);
if (tvgKey) {
if (keyToChannel[tvgKey]) return keyToChannel[tvgKey];
var ck0 = huntCctvKey(tvgKey);
if (ck0 && keyToChannel[ck0]) return keyToChannel[ck0];
}
var raws = [e.name, e.tvgName];
for (var i = 0; i < raws.length; i++) {
var raw = String(raws[i] || "").trim();
if (!raw) continue;
var norm = huntNormalizeName(raw);
var ck = huntCctvKey(norm);
if (ck) {
if (keyToChannel[ck]) return keyToChannel[ck];
continue;
}
if (keyToChannel[norm]) return keyToChannel[norm];
var ek = huntEpgKey(raw);
if (ek && keyToChannel[ek]) return keyToChannel[ek];
}
return null;
}
function huntUnmatchedPriority(g) {
var text = (g.name || "") + " " + Object.keys(g.playlistGroups || {}).join(" ");
return /央视|卫视|地方|cctv/i.test(text)? 0: 1;
}
function huntSortUnmatchedGroups(groups) {
return (groups || []).slice().sort(function (a, b) {
var d = huntUnmatchedPriority(a) - huntUnmatchedPriority(b);
if (d) return d;
d = (b.total || 0) - (a.total || 0);
if (d) return d;
d = (b.entries || []).length - (a.entries || []).length;
if (d) return d;
return String(a.name).localeCompare(String(b.name));
});
}
/* 匹配目标 = 内置目录 + 频道表已有频道。目录条目若对应已有频道，候选挂到已有频道 id；
否则挂到目录 id，之后「添加频道/一键收台」按目录建台。频道表为空也能匹配。 */
function huntMatch(doc, entries) {
doc = doc || {};
var channels = doc.channels || [];
var existingKeyToId = {};
channels.forEach(function (c) {
huntChannelKeys(c).forEach(function (k) { if (!existingKeyToId[k]) existingKeyToId[k] = c.id;});
});
var catalogStatus = {};
var claimed = {};
HUNT_CATALOG.forEach(function (cat) {
var ex = null;
var found = huntFindExistingForCatalog(doc, cat);
if (found &&!claimed[found.id]) ex = found.id;
if (ex) claimed[ex] = cat.id;
catalogStatus[cat.id] = { catalogId: cat.id, existingChannelId: ex, targetId: ex || cat.id};
});
var keyToChannel = {};
channels.forEach(function (c) {
huntChannelKeys(c).forEach(function (k) { if (!keyToChannel[k]) keyToChannel[k] = c.id;});
});
HUNT_CATALOG.forEach(function (cat) {
var t = catalogStatus[cat.id].targetId;
huntChannelKeys(cat).forEach(function (k) { if (!keyToChannel[k]) keyToChannel[k] = t;});
});
var targetToCatalog = {};
HUNT_CATALOG.forEach(function (cat) { targetToCatalog[catalogStatus[cat.id].targetId] = cat.id;});
var report = {
candidates: {}, existingStatus: {}, existingDetail: {}, existingInfo: {},
catalogStatus: catalogStatus, unmatched: [], unmatchedGroups: [],
unmatchedTotal: 0, skippedNonHttp: 0
};
var seen = {};
var groupByKey = {};
(entries || []).forEach(function (e) {
var url = String(e.url || "").trim();
var cid = huntMatchEntry(e, keyToChannel);
if (!cid) {
report.unmatchedTotal++;
if (!/^https?:\/\//i.test(url)) { report.skippedNonHttp++; return;}
if (report.unmatched.length < 200) report.unmatched.push(e);
var dispName = String(e.name || e.tvgName || "未命名频道").trim() || "未命名频道";
var key = huntNormalizeName(dispName) || dispName.toLowerCase();
var g = groupByKey[key];
if (!g) {
g = { key: key, name: dispName, entries: [], total: 0, sourceLists: {}, playlistGroups: {}, addedChannelId: null, addedName: "", editName: null, editGroupId: null};
groupByKey[key] = g;
}
g.total++;
if (e.sourceList) g.sourceLists[e.sourceList] = true;
if (e.group) g.playlistGroups[e.group] = true;
if (g.entries.length < 10 &&!g.entries.some(function (x) { return x.url === url;})) {
g.entries.push({ name: dispName, url: url, group: e.group || "", sourceList: e.sourceList || "", status: null, detail: "", codec: "", height: null, tested: false});
}
return;
}
if (!/^https?:\/\//i.test(url)) { report.skippedNonHttp++; return;}
seen[cid] = seen[cid] || {};
if (seen[cid][url]) return;
seen[cid][url] = true;
(report.candidates[cid] = report.candidates[cid] || []).push({
channelId: cid, catalogId: targetToCatalog[cid] || null, url: url,
entryName: e.name || e.tvgName || "", sourceList: e.sourceList || "", playlistGroup: e.group || "",
status: null, detail: "", codec: "", height: null
});
});
report.unmatchedGroups = huntSortUnmatchedGroups(Object.keys(groupByKey).map(function (k) { return groupByKey[k];}));
return report;
}
/* 未匹配条目的测线名单：每组最多测 3 条代表线，总共最多 240 条；
先测分组名像央视/卫视/地方的组，再测条数多的组。 */
function huntPickUnmatchedTestUrls(report) {
var urls = [];
var seenUrl = {};
huntSortUnmatchedGroups(report.unmatchedGroups || []).forEach(function (g) {
var taken = 0;
(g.entries || []).forEach(function (en) {
if (taken >= 3 || urls.length >= 240) return;
if (seenUrl[en.url]) return;
seenUrl[en.url] = true;
urls.push(en.url);
taken++;
});
});
return urls;
}

/* ---- 线路排序：老电视优先 H.264（AVC）720p ---- */
function huntStatusTier(status) {
if (status === "playable") return 0;
if (status === "geo") return 1;
if (status === "unver") return 2;
if (status === "timeout") return 3;
if (status === "dead") return 4;
return 2;
}
function huntCodecRank(codec, height) {
if (codec === "avc") return (height!= null && height <= 720)? 0: 1;
if (codec === "hevc") return 3;
return 2;
}
function huntRankCandidates(cands) {
return (cands || []).map(function (c, i) { return { c: c, i: i};}).sort(function (a, b) {
var x = a.c, y = b.c;
var d = huntStatusTier(x.status) - huntStatusTier(y.status);
if (d) return d;
d = huntCodecRank(x.codec, x.height) - huntCodecRank(y.codec, y.height);
if (d) return d;
var hx = x.height == null? 9999: x.height, hy = y.height == null? 9999: y.height;
if (hx!== hy) return hx - hy;
var tx = x.tested === false? 1: 0, ty = y.tested === false? 1: 0;
if (tx!== ty) return tx - ty;
return a.i - b.i;
}).map(function (p) { return p.c;});
}
function huntCodecLabel(codec, height) {
var parts = [];
if (height!= null) parts.push(height + "p");
if (codec === "avc") parts.push("H.264");
else if (codec === "hevc") parts.push("H.265");
else if (codec === "other") parts.push("其他编码");
return parts.join(" ");
}
function huntDefaultPicks(cands) {
var ranked = huntRankCandidates(cands);
var playable = ranked.filter(function (c) { return c.status === "playable";});
var pool = playable.length? playable: ranked.filter(function (c) { return c.status === "geo" || c.status === "unver";});
var set = {};
pool.slice(0, 3).forEach(function (c) { set[c.url] = true;});
return set;
}

/* ---- 线路测试（浏览器版：跨域测不了标「无法在网页验证」） ---- */
function huntFetch(url, maxBytes, range) {
var ctrl = new AbortController();
var timer = setTimeout(function () { ctrl.abort();}, 5000);
var headers = {};
if (range) headers["Range"] = range;
return fetch(url, { signal: ctrl.signal, headers: headers, cache: "no-store"}).then(function (r) {
return r.arrayBuffer().then(function (buf) {
clearTimeout(timer);
var bytes = new Uint8Array(buf.slice(0, maxBytes));
return { status: r.status, finalUrl: r.url || url, bytes: bytes, text: new TextDecoder("utf-8").decode(bytes), contentType: r.headers.get("content-type") || ""};
});
}).catch(function (e) {
clearTimeout(timer);
throw e;
});
}
function huntFirstUriLine(playlist) {
var lines = String(playlist).split(/\r?\n/);
for (var i = 0; i < lines.length; i++) {
var line = lines[i].trim();
if (line && line.charAt(0)!== "#") return line;
}
return null;
}
function huntFirstSegment(playlist) {
var lines = String(playlist).split(/\r?\n/);
for (var i = 0; i < lines.length; i++) {
var line = lines[i].trim();
if (line.indexOf("#EXT-X-MAP:") === 0) {
var m = /URI="([^"]+)"/.exec(line);
if (m) return m[1];
continue;
}
if (line && line.charAt(0)!== "#") return line;
}
return null;
}
function huntCodecFromCodecs(codecs) {
var s = String(codecs || "").toLowerCase();
if (!s) return "";
if (s.indexOf("avc1") >= 0) return "avc";
if (s.indexOf("hvc1") >= 0 || s.indexOf("hev1") >= 0) return "hevc";
return "other";
}
function huntParseVariants(playlist) {
var out = [], pending = null;
String(playlist || "").split(/\r?\n/).forEach(function (raw) {
var line = raw.trim();
if (!line) return;
if (line.indexOf("#EXT-X-STREAM-INF") === 0) {
pending = { uri: "", width: null, height: null, codecs: "", codec: "", bandwidth: 0};
var rm = /RESOLUTION=(\d+)x(\d+)/i.exec(line);
if (rm) { pending.width = parseInt(rm[1], 10); pending.height = parseInt(rm[2], 10);}
var cm = /CODECS="([^"]*)"/i.exec(line);
if (cm) pending.codecs = cm[1];
var bm = /BANDWIDTH=(\d+)/i.exec(line);
if (bm) pending.bandwidth = parseInt(bm[1], 10);
pending.codec = huntCodecFromCodecs(pending.codecs);
return;
}
if (line.charAt(0) === "#") return;
if (pending) { pending.uri = line; out.push(pending); pending = null;}
});
return out;
}
/* 变体选择：AVC 且 ≤720p 最优先，其次 AVC 任意高度（低的先），
再未知编码 ≤720p，最后才 H.265（HEVC，老电视多半放不了）。 */
function huntVariantRank(v) {
if (v.codec === "avc") return (v.height!= null && v.height <= 720)? 0: 1;
if (v.codec === "hevc") return 4;
return (v.height == null || v.height <= 720)? 2: 3;
}
function huntPickVariant(variants) {
if (!variants ||!variants.length) return null;
var best = null;
variants.forEach(function (v) {
if (!v.uri) return;
if (!best) { best = v; return;}
var d = huntVariantRank(v) - huntVariantRank(best);
if (d < 0) { best = v; return;}
if (d === 0) {
var hv = v.height == null? 9999: v.height, hb = best.height == null? 9999: best.height;
if (hv < hb) best = v;
}
});
return best;
}
function huntTestPlaylist(url, depth, info) {
info = info || { codec: "", height: null};
return huntFetch(url, 262144, "bytes=0-262143").then(function (resp) {
if (resp.status === 403) return { status: "geo", detail: "HTTP 403", codec: info.codec || "", height: info.height!= null? info.height: null};
if (resp.status < 200 || resp.status >= 300) return { status: "dead", detail: "HTTP " + resp.status, codec: info.codec || "", height: info.height!= null? info.height: null};
if (resp.text.indexOf("#EXTM3U") < 0) {
var isVideo = resp.contentType.indexOf("video/") === 0 || (resp.bytes.length > 0 && resp.bytes[0] === 0x47);
if (isVideo && resp.bytes.length > 188) return { status: "playable", detail: "直连流", codec: info.codec || "", height: info.height!= null? info.height: null};
return { status: "dead", detail: "返回的不是播放列表", codec: info.codec || "", height: info.height!= null? info.height: null};
}
if (resp.text.indexOf("#EXT-X-STREAM-INF") >= 0) {
if (depth >= 2) return { status: "dead", detail: "播放列表嵌套太深", codec: info.codec || "", height: info.height!= null? info.height: null};
var pick = huntPickVariant(huntParseVariants(resp.text));
var variant = pick? pick.uri: huntFirstUriLine(resp.text);
if (!variant) return { status: "dead", detail: "主列表里没有变体", codec: info.codec || "", height: info.height!= null? info.height: null};
var nextInfo = {
codec: (pick && pick.codec) || info.codec || "",
height: (pick && pick.height!= null)? pick.height: (info.height!= null? info.height: null)
};
return huntTestPlaylist(new URL(variant, resp.finalUrl).href, depth + 1, nextInfo);
}
var seg = huntFirstSegment(resp.text);
if (!seg) return { status: "dead", detail: "播放列表里没有分片", codec: info.codec || "", height: info.height!= null? info.height: null};
return huntFetch(new URL(seg, resp.finalUrl).href, 65536, "bytes=0-65535").then(function (sr) {
if (sr.status === 403) return { status: "geo", detail: "分片 HTTP 403", codec: info.codec || "", height: info.height!= null? info.height: null};
if (sr.status < 200 || sr.status >= 300) return { status: "dead", detail: "分片 HTTP " + sr.status, codec: info.codec || "", height: info.height!= null? info.height: null};
if (!sr.bytes.length) return { status: "dead", detail: "分片是空的", codec: info.codec || "", height: info.height!= null? info.height: null};
var label = huntCodecLabel(info.codec, info.height);
return { status: "playable", detail: label? ("分片可达 · " + label): "分片可达", codec: info.codec || "", height: info.height!= null? info.height: null};
});
});
}
function huntTestLine(url) {
if (!/^https?:\/\//i.test(String(url || "").trim())) return Promise.resolve({ status: "dead", detail: "地址格式不对", codec: "", height: null});
return huntTestPlaylist(String(url).trim(), 0, { codec: "", height: null}).catch(function (e) {
if (e && e.name === "AbortError") return { status: "timeout", detail: "连接超时", codec: "", height: null};
return { status: "unver", detail: "无法在网页验证", codec: "", height: null};
});
}
function huntTestAll(urls, onProgress) {
var unique = [];
var seen = {};
urls.forEach(function (u) { u = String(u).trim(); if (u &&!seen[u]) { seen[u] = true; unique.push(u);}});
var results = {};
var next = 0, done = 0;
function worker() {
if (H.cancelled) return Promise.resolve();
var i = next++;
if (i >= unique.length) return Promise.resolve();
var url = unique[i];
return huntTestLine(url).then(function (r) {
results[url] = r;
done++;
if (onProgress) onProgress(done, unique.length);
return worker();
});
}
var workers = [];
for (var w = 0; w < Math.min(8, unique.length); w++) workers.push(worker());
return Promise.all(workers).then(function () { return results;});
}
/* 把测线结果写回报告：候选与未匹配条目带上状态/编码/高度并按老电视优先排序；
没测到的未匹配条目标「未测（数量多）」。已有线路的编码优先用测线结果，没有则保留数据里原有的。 */
function huntApplyResults(doc, report, results) {
results = results || {};
((doc && doc.channels) || []).forEach(function (c) {
(c.lines || []).forEach(function (l) {
var u = String(l.url).trim();
var r = results[u];
var info = {
status: r? r.status: null,
detail: r? (r.detail || ""): "",
codec: (r && r.codec) || l.codec || "",
height: (r && r.height!= null)? r.height: (l.height!= null? l.height: null)
};
report.existingStatus[u] = info.status;
report.existingDetail[u] = info.detail;
report.existingInfo[u] = info;
});
});
Object.keys(report.candidates || {}).forEach(function (k) {
report.candidates[k].forEach(function (cand) {
var r = results[cand.url];
if (r) { cand.status = r.status; cand.detail = r.detail || ""; cand.codec = r.codec || ""; cand.height = r.height!= null? r.height: null;}
});
report.candidates[k] = huntRankCandidates(report.candidates[k]);
});
(report.unmatchedGroups || []).forEach(function (g) {
(g.entries || []).forEach(function (en) {
var r = results[en.url];
if (r) {
en.tested = true; en.status = r.status; en.detail = r.detail || "";
en.codec = r.codec || ""; en.height = r.height!= null? r.height: null;
} else {
en.tested = false; en.status = "unver"; en.detail = "未测（数量多）";
}
});
g.entries = huntRankCandidates(g.entries);
});
report.unmatchedGroups = huntSortUnmatchedGroups(report.unmatchedGroups || []);
return report;
}

/* ---- 建台 / 补线操作 ---- */
function huntEnsureGroups(doc) {
doc.groups = doc.groups || [];
doc.channels = doc.channels || [];
HUNT_DEFAULT_GROUPS.forEach(function (g) {
if (!doc.groups.some(function (x) { return x.id === g.id;})) doc.groups.push({ id: g.id, name: g.name, sort: g.sort});
});
doc.groups.sort(function (a, b) { return (a.sort || 0) - (b.sort || 0);});
return doc;
}
function huntNextLineName(c) {
var max = 0;
(c.lines || []).forEach(function (l) {
var m = /^社区源(\d+)$/.exec(String(l.name || "").trim());
if (m) max = Math.max(max, parseInt(m[1], 10));
});
return "社区源" + (max + 1);
}
function huntLineFromCandidate(ch, cand) {
var url = String(cand.url || "").trim();
if (!url) return null;
if ((ch.lines || []).some(function (l) { return String(l.url).trim() === url;})) return null;
var line = { name: huntNextLineName(ch), url: url};
if (cand.codec) line.codec = cand.codec;
if (cand.height!= null) line.height = cand.height;
return line;
}
function huntAddCandidate(doc, cand) {
var c = (doc.channels || []).find(function (x) { return x.id === cand.channelId;});
if (!c) return false;
var line = huntLineFromCandidate(c, cand);
if (!line) return false;
c.lines.push(line);
return true;
}
function huntHasPlayable(c, report) {
return (c.lines || []).some(function (l) { return report.existingStatus[String(l.url).trim()] === "playable";});
}
function huntCreateCatalogChannel(doc, cat, selectedCands) {
huntEnsureGroups(doc);
var existing = doc.channels.find(function (x) { return x.id === cat.id;});
if (existing) return existing;
var ch = {
id: cat.id, name: cat.name, groupId: cat.groupId, logo: cat.logo || "",
epgId: cat.epgId || "", sort: cat.sort || 0, hidden: false, lines: []
};
huntRankCandidates(selectedCands || []).slice(0, 3).forEach(function (cand) {
var line = huntLineFromCandidate(ch, cand);
if (line) ch.lines.push(line);
});
doc.channels.push(ch);
return ch;
}
/* 按目录建一个频道。selectedUrls 给定时只用勾选的线（最多 3 条，按老电视优先排序）；
不给定时用可播前 3 条，没有可播则用疑似锁区/无法验证的前 3 条。 */
function huntAddCatalogChannel(doc, report, catalogId, selectedUrls) {
var cat = huntCatalogById(catalogId);
if (!cat ||!report) return null;
var status = (report.catalogStatus || {})[catalogId] || { targetId: catalogId, existingChannelId: null};
var targetId = status.targetId || catalogId;
var cands = huntRankCandidates((report.candidates || {})[targetId] || []);
var picked;
if (selectedUrls) {
var set = {};
selectedUrls.forEach(function (u) { set[String(u).trim()] = true;});
picked = cands.filter(function (c) { return set[String(c.url).trim()];});
if (!picked.length) return null;
} else {
picked = cands.filter(function (c) { return c.status === "playable";}).slice(0, 3);
if (!picked.length) picked = cands.filter(function (c) { return c.status === "geo" || c.status === "unver";}).slice(0, 3);
if (!picked.length) return null;
}
var ch = huntCreateCatalogChannel(doc, cat, picked.slice(0, 3));
status.existingChannelId = ch.id;
status.targetId = ch.id;
report.catalogStatus[catalogId] = status;
((report.candidates || {})[targetId] || []).forEach(function (c) { c.channelId = ch.id;});
if (targetId!== ch.id && report.candidates[targetId]) {
report.candidates[ch.id] = report.candidates[targetId];
delete report.candidates[targetId];
}
return ch;
}
/* 给已有频道补线：已有可播线则不动；优先可播前 3 条，一条可播都没有时用「无法在网页验证」的补（跨域测不了不等于失效）。 */
function huntFillChannel(doc, channel, report) {
if (!channel || huntHasPlayable(channel, report)) return 0;
var cands = huntRankCandidates((report.candidates || {})[channel.id] || []);
var added = 0;
cands.forEach(function (cand) { if (added < 3 && cand.status === "playable" && huntAddCandidate(doc, cand)) added++;});
if (added === 0) cands.forEach(function (cand) { if (added < 3 && cand.status === "unver" && huntAddCandidate(doc, cand)) added++;});
return added;
}
/* 一键收台（在传入的 doc 上执行，调用方传克隆做预览）：
缺失的目录频道只要有 ≥1 条可播线就建台（可播前 3 条）；
已有频道没可播线的补线；没搜到可播线的目录频道列入 skipped。 */
function huntBulkFill(doc, report) {
huntEnsureGroups(doc);
var summary = { created: [], filled: [], skipped: [], totalLines: 0, addedBy: {}};
var catalogChannelIds = {};
HUNT_CATALOG.forEach(function (cat) {
var status = (report.catalogStatus || {})[cat.id] || { targetId: cat.id, existingChannelId: null};
var existing = null;
if (status.existingChannelId) existing = doc.channels.find(function (x) { return x.id === status.existingChannelId;}) || null;
if (!existing) existing = huntFindExistingForCatalog(doc, cat);
if (existing) {
catalogChannelIds[existing.id] = true;
var added = huntFillChannel(doc, existing, report);
if (added > 0) {
summary.filled.push({ channelId: existing.id, name: existing.name, added: added});
summary.addedBy[existing.id] = added;
summary.totalLines += added;
} else if (!huntHasPlayable(existing, report)) {
var pc = ((report.candidates || {})[existing.id] || []).filter(function (c) { return c.status === "playable";});
if (!pc.length) summary.skipped.push(cat.name);
}
return;
}
var cands = huntRankCandidates((report.candidates || {})[cat.id] || []);
var playable = cands.filter(function (c) { return c.status === "playable";});
if (!playable.length) { summary.skipped.push(cat.name); return;}
var ch = huntCreateCatalogChannel(doc, cat, playable.slice(0, 3));
summary.created.push({ catalogId: cat.id, channelId: ch.id, name: ch.name, lines: ch.lines.length});
summary.totalLines += ch.lines.length;
status.existingChannelId = ch.id;
status.targetId = ch.id;
report.catalogStatus[cat.id] = status;
});
doc.channels.slice().forEach(function (c) {
if (catalogChannelIds[c.id] || huntCatalogById(c.id)) return;
var added = huntFillChannel(doc, c, report);
if (added > 0) {
summary.filled.push({ channelId: c.id, name: c.name, added: added});
summary.addedBy[c.id] = added;
summary.totalLines += added;
}
});
return summary;
}
/* 未匹配条目添加为自定义频道：可播优先，其次疑似锁区/无法验证，最多 3 条；
一条能用的都没有时也按用户明确点击的意愿放入前 3 条。 */
function huntAddCustomChannel(doc, group, name, groupId) {
huntEnsureGroups(doc);
if (!doc.groups.some(function (g) { return g.id === groupId;})) groupId = "custom";
var entries = huntRankCandidates(group.entries || []);
var picked = entries.filter(function (e) { return e.status === "playable" || e.status === "geo" || e.status === "unver";}).slice(0, 3);
if (!picked.length) picked = (group.entries || []).slice(0, 3);
var maxSort = doc.channels.filter(function (c) { return c.groupId === groupId;}).reduce(function (m, c) { return Math.max(m, c.sort || 0);}, 0);
var ch = {
id: uid("ch"), name: String(name || group.name || "未命名频道").trim() || "未命名频道",
groupId: groupId, logo: "", epgId: "", sort: maxSort + 1, hidden: false, lines: []
};
picked.forEach(function (e) {
var line = huntLineFromCandidate(ch, e);
if (line) ch.lines.push(line);
});
doc.channels.push(ch);
group.addedChannelId = ch.id;
group.addedName = ch.name;
return ch;
}
function huntStatusBadge(status, detail) {
var map = { playable: ["可播", "playable"], timeout: ["超时", "dead"], dead: ["失效", "dead"], geo: ["疑似锁区", "geo"], unver: ["无法在网页验证", "unver"]};
var m = map[status] || ["未测", "unver"];
return '<span class="badge ' + m[1] + '">' + esc(detail? (m[0] + " · " + detail): m[0]) + "</span>";
}
function huntLineInDoc(doc, cid, url) {
var c = ((doc && doc.channels) || []).find(function (x) { return x.id === cid;});
return!!c && (c.lines || []).some(function (l) { return String(l.url).trim() === String(url).trim();});
}
/* HUNT_PURE_END */

/* ---- 收台结果渲染 ---- */
function huntExistingForRender(cat) {
var status = (H.report && H.report.catalogStatus || {})[cat.id] || {};
var byId = S.data.channels.find(function (x) { return x.id === cat.id;});
if (byId) return byId;
if (status.existingChannelId) {
var byStatus = S.data.channels.find(function (x) { return x.id === status.existingChannelId;});
if (byStatus) return byStatus;
}
return huntFindExistingForCatalog(S.data, cat);
}
function huntTargetForRender(cat, existing) {
var status = (H.report && H.report.catalogStatus || {})[cat.id] || {};
if (existing) return existing.id;
return status.targetId || cat.id;
}
function huntCandLineHtml(cand) {
var label = huntCodecLabel(cand.codec, cand.height);
return huntStatusBadge(cand.status, cand.detail) +
(label? '<span class="badge">' + esc(label) + "</span>": "") +
'<span class="u">' + esc(cand.entryName || "") + (cand.sourceList? " · " + esc(cand.sourceList): "") + "<br>" + esc(cand.url) + "</span>";
}
function renderHuntResults() {
var report = H.report;
var box = $("huntResults");
if (!report ||!S.data) { box.innerHTML = ""; return;}
var candCount = 0, playableCount = 0;
Object.keys(report.candidates).forEach(function (k) {
candCount += report.candidates[k].length;
playableCount += report.candidates[k].filter(function (c) { return c.status === "playable";}).length;
});
var inDocCount = 0;
HUNT_CATALOG.forEach(function (cat) { if (huntExistingForRender(cat)) inDocCount++;});
var umGroups = report.unmatchedGroups || [];
$("huntSummary").innerHTML = '<p class="note">内置目录 ' + HUNT_CATALOG.length + " 个频道（央视 20 + 卫视 34）：已在频道表 " + inDocCount + " 个，未添加 " + (HUNT_CATALOG.length - inDocCount) + " 个。匹配到候选 " + candCount + " 条，其中网页验证可播 " + playableCount + " 条（已按老电视优先排序：H.264 720p 在前，H.265 在后）；未匹配 " + report.unmatchedTotal + " 条（" + umGroups.length + " 组）" +
(report.skippedNonHttp? "；跳过非 http 地址 " + report.skippedNonHttp + " 条": "") + "。标「无法在网页验证」的多半是浏览器跨域挡住了，不等于失效。点「一键收台」可一次建台补线，补完还要点下方「保存到 GitHub」才同步到电视。</p>";
$("huntBulk").classList.remove("hidden");
var html = "";
[{ gid: "cctv", title: "央视"}, { gid: "weishi", title: "卫视"}].forEach(function (sec) {
var cats = HUNT_CATALOG.filter(function (c) { return c.groupId === sec.gid;});
var secIn = cats.filter(function (cat) { return!!huntExistingForRender(cat);}).length;
html += '<div class="hunt-group-head">' + esc(sec.title) + "（" + cats.length + " 个 · 已在频道表 " + secIn + " · 未添加 " + (cats.length - secIn) + "）</div>";
cats.forEach(function (cat) {
var existing = huntExistingForRender(cat);
var targetId = huntTargetForRender(cat, existing);
var cands = huntRankCandidates(report.candidates[targetId] || []);
var hasDead = existing? existing.lines.some(function (l) { var s = report.existingStatus[String(l.url).trim()]; return s === "dead" || s === "timeout";}): false;
html += '<div class="hunt-ch" data-hunt-cat="' + esc(cat.id) + '"><h4>' + esc(cat.name) + " " +
(existing? '<span class="badge ok">已在频道表</span>': '<span class="badge nosrc">未添加</span>') +
' <span class="badge">' + (existing? ("现有 " + existing.lines.length + " 条 · "): "") + "候选 " + cands.length + " 条</span></h4>";
if (existing) {
existing.lines.forEach(function (l) {
var u = String(l.url).trim();
var info = report.existingInfo[u] || {};
var label = huntCodecLabel(info.codec || l.codec || "", info.height!= null? info.height: (l.height!= null? l.height: null));
html += '<div class="hunt-line">' + huntStatusBadge(report.existingStatus[u], report.existingDetail[u] || "") +
(label? '<span class="badge">' + esc(label) + "</span>": "") +
'<span class="u">现有 · ' + esc(l.name) + " · " + esc(l.url) + "</span></div>";
});
}
if (!cands.length) {
html += '<p class="note">没搜到候选线路。</p>';
} else if (existing) {
cands.forEach(function (cand, ci) {
var inDoc = huntLineInDoc(S.data, existing.id, cand.url);
var canAdd = cand.status === "playable" || cand.status === "geo" || cand.status === "unver";
html += '<div class="hunt-line">' + huntCandLineHtml(cand) +
(inDoc? '<span class="badge playable">已加入</span>': '<button type="button" data-hunt-add="' + esc(targetId) + "|" + ci + '"' + (canAdd? "": " disabled") + ">加入</button>") +
"</div>";
});
var hasPlayable = cands.some(function (x) { return x.status === "playable";});
if (hasPlayable || hasDead) {
html += '<div class="row">';
if (hasPlayable) html += '<button type="button" data-hunt-addall="' + esc(targetId) + '">全部加入可播</button>';
if (hasDead) html += '<button type="button" data-hunt-replace="' + esc(targetId) + '">替换失效线</button>';
html += "</div>";
}
} else {
var picks = huntDefaultPicks(cands);
cands.forEach(function (cand, ci) {
var canPick = cand.status === "playable" || cand.status === "geo" || cand.status === "unver";
html += '<div class="hunt-line"><label class="check hunt-pick"><input type="checkbox" data-hunt-pick="' + esc(cat.id) + "|" + ci + '"' +
(picks[cand.url]? " checked": "") + (canPick? "": " disabled") + ' aria-label="勾选这条线路"></label>' +
huntCandLineHtml(cand) + "</div>";
});
html += '<div class="row"><button type="button" class="primary" data-hunt-create="' + esc(cat.id) + '">添加频道</button>' +
'<span class="note">勾选的线路（最多 3 条）会随频道一起添加，已默认勾好最适合老电视的。</span></div>';
}
html += "</div>";
});
});
var catalogIds = {};
HUNT_CATALOG.forEach(function (cat) { var ex = huntExistingForRender(cat); if (ex) catalogIds[ex.id] = true;});
var othersHtml = "";
S.data.channels.forEach(function (c) {
if (catalogIds[c.id]) return;
var cands = huntRankCandidates(report.candidates[c.id] || []);
var hasDead = c.lines.some(function (l) { var s = report.existingStatus[String(l.url).trim()]; return s === "dead" || s === "timeout";});
if (!cands.length &&!hasDead) return;
othersHtml += '<div class="hunt-ch"><h4>' + esc(c.name) + ' <span class="badge ok">已在频道表</span> <span class="badge">现有 ' + c.lines.length + " 条 · 候选 " + cands.length + " 条</span></h4>";
c.lines.forEach(function (l) {
var u = String(l.url).trim();
var info = report.existingInfo[u] || {};
var label = huntCodecLabel(info.codec || l.codec || "", info.height!= null? info.height: (l.height!= null? l.height: null));
othersHtml += '<div class="hunt-line">' + huntStatusBadge(report.existingStatus[u], report.existingDetail[u] || "") +
(label? '<span class="badge">' + esc(label) + "</span>": "") +
'<span class="u">现有 · ' + esc(l.name) + " · " + esc(l.url) + "</span></div>";
});
cands.forEach(function (cand, ci) {
var inDoc = huntLineInDoc(S.data, c.id, cand.url);
var canAdd = cand.status === "playable" || cand.status === "geo" || cand.status === "unver";
othersHtml += '<div class="hunt-line">' + huntCandLineHtml(cand) +
(inDoc? '<span class="badge playable">已加入</span>': '<button type="button" data-hunt-add="' + esc(c.id) + "|" + ci + '"' + (canAdd? "": " disabled") + ">加入</button>") +
"</div>";
});
var hasPlayable = cands.some(function (x) { return x.status === "playable";});
if (hasPlayable || hasDead) {
othersHtml += '<div class="row">';
if (hasPlayable) othersHtml += '<button type="button" data-hunt-addall="' + esc(c.id) + '">全部加入可播</button>';
if (hasDead) othersHtml += '<button type="button" data-hunt-replace="' + esc(c.id) + '">替换失效线</button>';
othersHtml += "</div>";
}
othersHtml += "</div>";
});
if (othersHtml) html += '<div class="hunt-group-head">其他已有频道</div>' + othersHtml;
if (umGroups.length) {
var umShow = umGroups.slice(0, 120);
html += '<div class="hunt-group-head">未匹配的条目（' + umGroups.length + " 组 · 共 " + report.unmatchedTotal + " 条）</div>" +
'<p class="note">这些没对上央视/卫视目录，多半是地方台或别名对不上。看中哪组就改好名字、选好分类，点「添加为自定义频道」。没测到的标「未测（数量多）」，不等于失效。</p>';
umShow.forEach(function (g, gi) {
var added = g.addedChannelId && S.data.channels.some(function (x) { return x.id === g.addedChannelId;});
html += '<div class="hunt-ch" data-hunt-um="' + gi + '"><h4>' + esc(g.name) + ' <span class="badge">' + g.total + " 条 · 显示 " + g.entries.length + " 条</span>" +
(added? ' <span class="badge ok">已添加为「' + esc(g.addedName || g.name) + "」</span>": "") + "</h4>";
g.entries.forEach(function (en) {
var label = huntCodecLabel(en.codec, en.height);
html += '<div class="hunt-line">' + huntStatusBadge(en.status, en.detail) +
(label? '<span class="badge">' + esc(label) + "</span>": "") +
'<span class="u">' + esc(en.sourceList || "") + (en.group? " · " + esc(en.group): "") + "<br>" + esc(en.url) + "</span></div>";
});
if (!added) {
var selGid = g.editGroupId || "custom";
var opts = S.data.groups.map(function (gr) { return '<option value="' + esc(gr.id) + '"' + (gr.id === selGid? " selected": "") + ">" + esc(gr.name) + "</option>";}).join("");
if (!S.data.groups.some(function (gr) { return gr.id === "custom";})) {
opts += '<option value="custom"' + (selGid === "custom"? " selected": "") + ">自定义</option>";
}
html += '<div class="hunt-um-controls">' +
'<input type="text" data-um-name="' + gi + '" value="' + esc(g.editName!= null? g.editName: g.name) + '" aria-label="频道名">' +
'<select data-um-group="' + gi + '" aria-label="所属分类">' + opts + "</select>" +
'<button type="button" class="primary" data-um-add="' + gi + '">添加为自定义频道</button></div>';
}
html += "</div>";
});
if (umGroups.length > umShow.length) html += '<p class="note">未匹配的组太多了，这里先显示前 ' + umShow.length + " 组（央视/卫视/地方相关的排在前面）。</p>";
}
box.innerHTML = html;
box.querySelectorAll("[data-hunt-create]").forEach(function (b) {
b.addEventListener("click", function () {
var catId = b.getAttribute("data-hunt-create");
var status = (H.report.catalogStatus || {})[catId] || {};
var targetId = status.targetId || catId;
var ranked = huntRankCandidates(H.report.candidates[targetId] || []);
var urls = [];
box.querySelectorAll('[data-hunt-pick^="' + catId + '|"]:checked').forEach(function (cb) {
var ci = parseInt(cb.getAttribute("data-hunt-pick").split("|")[1], 10);
if (ranked[ci]) urls.push(ranked[ci].url);
});
if (!urls.length) { alert("先勾选至少一条线路，再点「添加频道」。"); return;}
var ch = huntAddCatalogChannel(S.data, H.report, catId, urls);
if (ch) { markDirty(); renderAll(); renderHuntResults();}
});
});
box.querySelectorAll("[data-hunt-add]").forEach(function (b) {
b.addEventListener("click", function () {
var parts = b.getAttribute("data-hunt-add").split("|");
var cand = huntRankCandidates(H.report.candidates[parts[0]] || [])[parseInt(parts[1], 10)];
if (cand) {
cand.channelId = parts[0];
if (huntAddCandidate(S.data, cand)) { markDirty(); renderAll(); renderHuntResults();}
}
});
});
box.querySelectorAll("[data-hunt-addall]").forEach(function (b) {
b.addEventListener("click", function () {
var cid = b.getAttribute("data-hunt-addall");
var n = 0;
huntRankCandidates(H.report.candidates[cid] || []).forEach(function (cand) {
cand.channelId = cid;
if (cand.status === "playable" && huntAddCandidate(S.data, cand)) n++;
});
if (n > 0) { markDirty(); renderAll(); renderHuntResults();}
});
});
box.querySelectorAll("[data-hunt-replace]").forEach(function (b) {
b.addEventListener("click", function () {
var cid = b.getAttribute("data-hunt-replace");
var c = S.data.channels.find(function (x) { return x.id === cid;});
if (!c) return;
c.lines = c.lines.filter(function (l) { var s = H.report.existingStatus[String(l.url).trim()]; return s!== "dead" && s!== "timeout";});
var added = 0;
huntRankCandidates(H.report.candidates[cid] || []).forEach(function (cand) {
cand.channelId = cid;
if (added < 5 && cand.status === "playable" && huntAddCandidate(S.data, cand)) added++;
});
markDirty(); renderAll(); renderHuntResults();
});
});
box.querySelectorAll("[data-um-name]").forEach(function (input) {
input.addEventListener("input", function () {
var g = (H.report.unmatchedGroups || [])[parseInt(input.getAttribute("data-um-name"), 10)];
if (g) g.editName = input.value;
});
});
box.querySelectorAll("[data-um-group]").forEach(function (sel) {
sel.addEventListener("change", function () {
var g = (H.report.unmatchedGroups || [])[parseInt(sel.getAttribute("data-um-group"), 10)];
if (g) g.editGroupId = sel.value;
});
});
box.querySelectorAll("[data-um-add]").forEach(function (b) {
b.addEventListener("click", function () {
var gi = parseInt(b.getAttribute("data-um-add"), 10);
var g = (H.report.unmatchedGroups || [])[gi];
if (!g) return;
var nameInput = box.querySelector('[data-um-name="' + gi + '"]');
var groupSel = box.querySelector('[data-um-group="' + gi + '"]');
var name = nameInput? nameInput.value.trim(): g.name;
if (!name) { alert("频道名不能为空。"); return;}
var ch = huntAddCustomChannel(S.data, g, name, groupSel? groupSel.value: "custom");
if (ch) { markDirty(); renderAll(); renderHuntResults();}
});
});
}
function startHunt() {
if (H.running) return;
if (!S.data) { $("huntProgress").textContent = "数据还没加载完，稍等几秒再试。"; return;}
var enabled = H.registry.lists.filter(function (l) { return l.enabled;});
if (!enabled.length) { $("huntProgress").textContent = "先至少启用一个源列表。"; return;}
H.running = true;
H.cancelled = false;
H.listStatus = {};
H.report = null;
$("huntStart").disabled = true;
$("huntStart").textContent = "正在搜源…";
$("huntProgress").textContent = "正在抓取源列表…";
$("huntBulk").classList.add("hidden");
renderRegistry();
var entries = [];
var jobs = enabled.map(function (list) {
var ctrl = new AbortController();
var timer = setTimeout(function () { ctrl.abort();}, 10000);
return fetch(list.url, { signal: ctrl.signal, cache: "no-store"}).then(function (r) {
clearTimeout(timer);
if (!r.ok) throw new Error("HTTP " + r.status);
return r.text();
}).then(function (text) {
var parsed = parseHuntPlaylist(text, list.format, list.name);
entries = entries.concat(parsed);
H.listStatus[list.url] = { ok: true, count: parsed.length};
renderRegistry();
}).catch(function (e) {
clearTimeout(timer);
H.listStatus[list.url] = { ok: false, detail: "抓取失败（" + (e && e.name === "AbortError"? "超时": (e.message || "网络/跨域")) + "）"};
renderRegistry();
});
});
Promise.all(jobs).then(function () {
var report = huntMatch(S.data, entries);
var urls = [];
S.data.channels.forEach(function (c) { c.lines.forEach(function (l) { urls.push(String(l.url).trim());});});
Object.keys(report.candidates).forEach(function (k) { report.candidates[k].forEach(function (c) { urls.push(c.url);});});
urls = urls.concat(huntPickUnmatchedTestUrls(report));
$("huntProgress").textContent = "正在测线：0 / " + urls.length;
return huntTestAll(urls, function (done, total) {
$("huntProgress").textContent = "正在测线：" + done + " / " + total;
}).then(function (results) { return { report: report, results: results};});
}).then(function (out) {
huntApplyResults(S.data, out.report, out.results);
H.report = out.report;
$("huntProgress").textContent = "搜源完成。点「一键收台」可一次建台补线，也可以逐个频道添加。";
renderHuntResults();
}).catch(function (e) {
$("huntProgress").textContent = "搜源失败：" + (e.message || e);
}).finally(function () {
H.running = false;
$("huntStart").disabled = false;
$("huntStart").textContent = "开始搜源";
});
}
function initHunt() {
loadRegistry();
$("huntAddList").addEventListener("click", function () {
var url = $("huntNewUrl").value.trim();
if (!/^https?:\/\//i.test(url)) { $("huntRegistryMsg").textContent = "源地址要以 http:// 或 https:// 开头。"; $("huntRegistryMsg").className = "state err"; return;}
if (H.registry.lists.some(function (l) { return l.url === url;})) { $("huntRegistryMsg").textContent = "这个源地址已经在列表里了。"; $("huntRegistryMsg").className = "state err"; return;}
H.registry.lists.push({ name: $("huntNewName").value.trim() || "自定义源", url: url, format: $("huntNewFormat").value, enabled: true});
delete H.deleted[url];
H.dirty = true;
$("huntNewName").value = "";
$("huntNewUrl").value = "";
$("huntRegistryMsg").textContent = "已添加，点「保存源列表」同步到仓库。";
$("huntRegistryMsg").className = "state ok";
renderRegistry();
});
$("huntSaveRegistry").addEventListener("click", saveRegistry);
$("huntStart").addEventListener("click", startHunt);
$("huntBulk").addEventListener("click", function () {
if (!H.report ||!S.data) return;
var preview = clone(S.data);
var summary = huntBulkFill(preview, H.report);
if (!summary.created.length &&!summary.filled.length) {
alert("这次没法收台：缺失的频道都没搜到可播线路，已有频道也补不上。可以换个时间再搜，或逐个频道手动添加（「无法在网页验证」的线也可能在电视上能播）。");
return;
}
var msg = "一键收台：将新增 " + summary.created.length + " 个频道、给 " + summary.filled.length + " 个已有频道补线，共 " + summary.totalLines + " 条线路（优先 H.264 720p，老电视更稳）。";
if (summary.created.length) msg += "\n\n新增频道：\n" + summary.created.map(function (x) { return x.name + "（" + x.lines + " 条线）";}).join("\n");
if (summary.filled.length) msg += "\n\n补线频道：\n" + summary.filled.map(function (x) { return x.name + "：补 " + x.added + " 条";}).join("\n");
if (summary.skipped.length) msg += "\n\n没搜到可播线路、这次跳过的频道（" + summary.skipped.length + " 个）：\n" + summary.skipped.join("、");
msg += "\n\n网页测线受跨域限制：补线时若一条可播都没有，会用「无法在网页验证」的线补上，电视上可能能播。收完还要点下方「保存到 GitHub」才同步到电视。";
if (!confirm(msg)) {
/* 预览时改动了报告里的目录状态，重新按当前频道表对齐 */
HUNT_CATALOG.forEach(function (cat) {
var st = (H.report.catalogStatus || {})[cat.id];
if (!st) return;
var ex = huntFindExistingForCatalog(S.data, cat);
st.existingChannelId = ex? ex.id: null;
st.targetId = ex? ex.id: cat.id;
});
renderHuntResults();
return;
}
S.data = preview;
markDirty();
renderAll();
renderHuntResults();
});
}
