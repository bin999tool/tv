"use strict";
/* 电视直播网页管理台
   口令：与手机 APP管理台同一机制（auth.dart）——本地存 盐 + SHA-256(盐:口令)，连错 5 次锁 30 分钟；
   手机端没有远程口令哈希可复用，故网页端首次使用时在本设备设置口令。
   令牌：只存 localStorage；口令只是页面门锁，真正决定写权限的是令牌。 */

var OWNER = "bin999tool";
var REPO = "shenghuogongjuxiang-update";
var DATA_PATH = "channels.json";
var API = "https://api.github.com";
/* raw 源站优先（永远最新），jsDelivr 三节点兜底（jsDelivr @main 分支解析有延迟，2026-12-05 实测） */
var NODES = [
  "https://raw.githubusercontent.com/" + OWNER + "/" + REPO + "/main/" + DATA_PATH,
  "https://gcore.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/" + DATA_PATH,
  "https://testingcf.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/" + DATA_PATH,
  "https://cdn.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/" + DATA_PATH
];
var SPLASH_DEFAULT = "https://gcore.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/assets/tv-splash/splash-mountain.jpg";
var PRESETS = [
  { name: "山峦晨光", url: SPLASH_DEFAULT },
  { name: "湖畔黄昏", url: "https://gcore.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/assets/tv-splash/splash-lake.jpg" },
  { name: "蓝色波浪", url: "https://gcore.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/assets/tv-splash/splash-waves.jpg" },
  { name: "城市夜色", url: "https://gcore.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/assets/tv-splash/splash-city.jpg" }
];
var LS_PASS = "tvadmin.pass.v1";
var LS_TOKEN = "tvadmin.token.v1";
var LS_CACHE = "tvadmin.cache.v1";
var LS_DRAFT = "tvadmin.draft.v1";
var SS_UNLOCK = "tvadmin.unlocked.v1";

var S = { data: null, dirty: false, editingId: null, tokenOk: false, baseline: null };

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
    out.splash.imageUrl = d.splash.imageUrl || SPLASH_DEFAULT;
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
  if (!out.groups.length) out.groups = [{ id: "cctv", name: "央视", sort: 1 }, { id: "weishi", name: "卫视", sort: 2 }, { id: "intl", name: "国际", sort: 3 }, { id: "custom", name: "自定义", sort: 4 }];
  (d.channels || []).forEach(function (c) {
    if (!c || !c.id) return;
    out.channels.push({
      id: c.id, name: c.name || c.id, groupId: c.groupId || "custom", logo: c.logo || "",
      epgId: c.epgId || "", sort: parseInt(c.sort, 10) || 0, hidden: !!c.hidden,
      lines: (c.lines || []).filter(function (l) { return l && l.url; }).map(function (l) { return { name: l.name || "线路", url: l.url }; })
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
  var i = 0;
  function next() {
    if (i >= NODES.length) return Promise.reject(new Error("nodes failed"));
    var url = NODES[i++];
    return fetch(url + "?t=" + Date.now(), { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    }).catch(next);
  }
  return next();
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
  $("edLines").querySelectorAll(".line-row").forEach(function (r) {
    var url = r.querySelector(".ln-url").value.trim();
    var nm = r.querySelector(".ln-name").value.trim() || "线路";
    if (url) lines.push({ name: nm, url: url });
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
    if (a.lines[i].name !== b.lines[i].name || String(a.lines[i].url).trim() !== String(b.lines[i].url).trim()) return false;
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
      lines.push({ name: (lx && bx && lx.name !== bx.name) ? lx.name : x.name, url: x.url });
    });
    l.lines.forEach(function (x) {
      var u = String(x.url).trim();
      if (seen[u]) return;
      seen[u] = true;
      lines.push({ name: x.name, url: x.url });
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
  gh(contentsPath + "?ref=main").then(function (cur) {
    var remote = null;
    try { remote = JSON.parse(b64DecodeUtf8(cur.content || "")); } catch (e) {}
    var merged = mergeDocsForSave(S.baseline, S.data, remote ? normalize(remote) : null);
    merged.updatedAt = todayStamp();
    S.data = merged;
    return gh(contentsPath, {
      method: "PUT",
      body: { message: "电视直播频道数据 v" + S.data.version + "（网页管理台）", content: b64EncodeUtf8(JSON.stringify(S.data, null, 2) + "\n"), branch: "main", sha: cur.sha }
    });
  }).catch(function (e) {
    if (e.status === 404) {
      S.data.version = (S.data.version || 0) + 1;
      S.data.updatedAt = todayStamp();
      return gh(contentsPath, {
        method: "PUT",
        body: { message: "电视直播频道数据 v" + S.data.version + "（网页管理台首次创建）", content: b64EncodeUtf8(JSON.stringify(S.data, null, 2) + "\n"), branch: "main" }
      });
    }
    throw e;
  }).then(function (res) {
    var sha = res && res.commit && res.commit.sha;
    S.dirty = false;
    S.baseline = clone(S.data);
    localStorage.removeItem(LS_DRAFT);
    lsSet(LS_CACHE, { at: Date.now(), data: S.data });
    $("dirtyState").textContent = "没有未保存的修改";
    $("dirtyState").className = "state ok";
    renderAll();
    setSaveMsg("保存成功（HTTP 200，版本 v" + S.data.version + (sha ? "，提交 " + sha.slice(0, 7) : "") + "）。正在刷新加速节点，电视和网页约一分钟内同步…");
    fetch("https://purge.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/" + DATA_PATH).catch(function () {});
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
  initHunt();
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
    fetchRemote().then(function (remote) { lsSet(LS_CACHE, { at: Date.now(), data: remote }); setData(remote, false); setSaveMsg("已读取网上最新数据。"); })
      .catch(function () { setSaveMsg("读取失败，网络可能不通。", true); });
  });
  $("saveBtn").addEventListener("click", saveToGithub);
}
document.addEventListener("DOMContentLoaded", initLock);

/* ================= 一键搜源 ================= */
var REGISTRY_PATH = "source-lists.json";
var REGISTRY_NODES = [
  "https://raw.githubusercontent.com/" + OWNER + "/" + REPO + "/main/" + REGISTRY_PATH,
  "https://cdn.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/" + REGISTRY_PATH,
  "https://gcore.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/" + REGISTRY_PATH,
  "https://testingcf.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/" + REGISTRY_PATH
];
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
  var i = 0;
  function next() {
    if (i >= REGISTRY_NODES.length) { renderRegistry(); return; }
    fetch(REGISTRY_NODES[i++] + "?t=" + Date.now(), { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    }).then(function (d) {
      var reg = parseRegistry(d);
      if (!reg) throw new Error("bad");
      H.registry = reg; H.fromRepo = true;
      renderRegistry();
    }).catch(next);
  }
  next();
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
  if (!H.fromRepo) html += '<p class="note">仓库里还没有源列表文件，上面是内置常用源。点「保存源列表」后写入仓库，手机 APP管理台也能共用。</p>';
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
  gh(path + "?ref=main").then(function (cur) {
    var remote = null;
    try { remote = parseRegistry(JSON.parse(b64DecodeUtf8(cur.content || ""))); } catch (e) {}
    var merged = mergeRegistry(H.registry, remote, H.deleted);
    return gh(path, { method: "PUT", body: { message: "电视直播源列表（网页管理台）", content: b64EncodeUtf8(JSON.stringify(merged, null, 2) + "\n"), branch: "main", sha: cur.sha } }).then(function () { return merged; });
  }).catch(function (e) {
    if (e.status === 404) {
      var merged = mergeRegistry(H.registry, null, H.deleted);
      return gh(path, { method: "PUT", body: { message: "电视直播源列表（网页管理台首次创建）", content: b64EncodeUtf8(JSON.stringify(merged, null, 2) + "\n"), branch: "main" } }).then(function () { return merged; });
    }
    throw e;
  }).then(function (merged) {
    H.registry = merged; H.fromRepo = true; H.dirty = false; H.deleted = {};
    renderRegistry();
    msg.textContent = "源列表已保存，手机 APP管理台也能用同一份。";
    msg.className = "state ok";
    fetch("https://purge.jsdelivr.net/gh/" + OWNER + "/" + REPO + "@main/" + REGISTRY_PATH).catch(function () {});
  }).catch(function (e) {
    msg.textContent = "保存失败：" + ghErrText(e);
    msg.className = "state err";
  });
}

/* ---- 播放列表解析与匹配（与 APP管理台同一套规则） ---- */
function huntAttr(line, key) {
  var m = new RegExp(key + '="([^"]*)"').exec(line);
  return m ? m[1].trim() : "";
}
function huntExtinfName(line) {
  var inQ = false;
  for (var i = 0; i < line.length; i++) {
    var ch = line.charAt(i);
    if (ch === '"') inQ = !inQ;
    if (ch === "," && !inQ) return line.slice(i + 1).trim();
  }
  return "";
}
function parseHuntM3u(text, sourceList) {
  var out = [], name = null, tvgName = "", tvgId = "", group = "";
  String(text).split(/\r?\n/).forEach(function (raw) {
    var line = raw.trim();
    if (!line) return;
    if (line.indexOf("#EXTINF") === 0) { name = huntExtinfName(line); tvgName = huntAttr(line, "tvg-name"); tvgId = huntAttr(line, "tvg-id"); group = huntAttr(line, "group-title"); return; }
    if (line.charAt(0) === "#") return;
    if (name !== null) { out.push({ name: name || tvgName, url: line, group: group, tvgName: tvgName, tvgId: tvgId, sourceList: sourceList }); name = null; tvgName = ""; tvgId = ""; group = ""; }
  });
  return out;
}
function parseHuntTxt(text, sourceList) {
  var out = [], group = "";
  String(text).split(/\r?\n/).forEach(function (raw) {
    var line = raw.trim();
    if (!line || line.charAt(0) === "#") return;
    if (line.indexOf("#genre#") >= 0) { group = line.split(",")[0].split("，")[0].trim(); return; }
    var idx = line.indexOf(","), idxCn = line.indexOf("，");
    if (idx < 0 || (idxCn >= 0 && idxCn < idx)) idx = idxCn;
    if (idx <= 0) return;
    var name = line.slice(0, idx).trim(), url = line.slice(idx + 1).trim();
    if (name && url) out.push({ name: name, url: url, group: group, tvgName: "", tvgId: "", sourceList: sourceList });
  });
  return out;
}
function parseHuntPlaylist(text, format, sourceList) {
  if (format === "m3u") return parseHuntM3u(text, sourceList);
  if (format === "txt") return parseHuntTxt(text, sourceList);
  return String(text).indexOf("#EXTINF") >= 0 ? parseHuntM3u(text, sourceList) : parseHuntTxt(text, sourceList);
}
function huntNormalizeName(raw) {
  var s = String(raw || "").trim().toLowerCase();
  s = s.replace(/[\s　]+/g, "");
  s = s.replace(/[【】\[\]（）()「」『』《》<>\-—_·・:：;；,，.。\/\\|]/g, "");
  var suffixes = ["超高清", "高清", "标清", "ipv4", "ipv6", "4k", "8k", "hd", "sd", "频道"];
  for (var i = 0; i < suffixes.length; i++) {
    var suf = suffixes[i];
    if (s.length > suf.length && s.slice(-suf.length) === suf) { s = s.slice(0, -suf.length); break; }
  }
  return s;
}
function huntCctvKey(norm) {
  var m = /^(?:cctv|央视|中央)(\d{1,2})(plus|\+)?(.*)$/.exec(norm);
  if (!m) return (norm === "cctv4k" || norm === "cctv8k") ? norm : null;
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
function huntMatch(doc, entries) {
  var keyToChannel = {};
  doc.channels.forEach(function (c) {
    huntChannelKeys(c).forEach(function (k) { if (!keyToChannel[k]) keyToChannel[k] = c.id; });
  });
  var report = { candidates: {}, existingStatus: {}, existingDetail: {}, unmatched: [], unmatchedTotal: 0, skippedNonHttp: 0 };
  var seen = {};
  entries.forEach(function (e) {
    var cid = huntMatchEntry(e, keyToChannel);
    if (!cid) { report.unmatchedTotal++; if (report.unmatched.length < 200) report.unmatched.push(e); return; }
    var url = String(e.url || "").trim();
    if (!/^https?:\/\//i.test(url)) { report.skippedNonHttp++; return; }
    seen[cid] = seen[cid] || {};
    if (seen[cid][url]) return;
    seen[cid][url] = true;
    (report.candidates[cid] = report.candidates[cid] || []).push({ channelId: cid, url: url, entryName: e.name, sourceList: e.sourceList, status: null, detail: "" });
  });
  return report;
}

/* ---- 线路测试（浏览器版：跨域测不了标「无法在网页验证」） ---- */
function huntFetch(url, maxBytes, range) {
  var ctrl = new AbortController();
  var timer = setTimeout(function () { ctrl.abort(); }, 5000);
  var headers = {};
  if (range) headers["Range"] = range;
  return fetch(url, { signal: ctrl.signal, headers: headers, cache: "no-store" }).then(function (r) {
    return r.arrayBuffer().then(function (buf) {
      clearTimeout(timer);
      var bytes = new Uint8Array(buf.slice(0, maxBytes));
      return { status: r.status, finalUrl: r.url || url, bytes: bytes, text: new TextDecoder("utf-8").decode(bytes), contentType: r.headers.get("content-type") || "" };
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
    if (line && line.charAt(0) !== "#") return line;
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
    if (line && line.charAt(0) !== "#") return line;
  }
  return null;
}
function huntTestPlaylist(url, depth) {
  return huntFetch(url, 262144, "bytes=0-262143").then(function (resp) {
    if (resp.status === 403) return { status: "geo", detail: "HTTP 403" };
    if (resp.status < 200 || resp.status >= 300) return { status: "dead", detail: "HTTP " + resp.status };
    if (resp.text.indexOf("#EXTM3U") < 0) {
      var isVideo = resp.contentType.indexOf("video/") === 0 || (resp.bytes.length > 0 && resp.bytes[0] === 0x47);
      if (isVideo && resp.bytes.length > 188) return { status: "playable", detail: "直连流" };
      return { status: "dead", detail: "返回的不是播放列表" };
    }
    if (resp.text.indexOf("#EXT-X-STREAM-INF") >= 0) {
      if (depth >= 2) return { status: "dead", detail: "播放列表嵌套太深" };
      var variant = huntFirstUriLine(resp.text);
      if (!variant) return { status: "dead", detail: "主列表里没有变体" };
      return huntTestPlaylist(new URL(variant, resp.finalUrl).href, depth + 1);
    }
    var seg = huntFirstSegment(resp.text);
    if (!seg) return { status: "dead", detail: "播放列表里没有分片" };
    return huntFetch(new URL(seg, resp.finalUrl).href, 65536, "bytes=0-65535").then(function (sr) {
      if (sr.status === 403) return { status: "geo", detail: "分片 HTTP 403" };
      if (sr.status < 200 || sr.status >= 300) return { status: "dead", detail: "分片 HTTP " + sr.status };
      if (!sr.bytes.length) return { status: "dead", detail: "分片是空的" };
      return { status: "playable", detail: "分片可达" };
    });
  });
}
function huntTestLine(url) {
  if (!/^https?:\/\//i.test(String(url || "").trim())) return Promise.resolve({ status: "dead", detail: "地址格式不对" });
  return huntTestPlaylist(String(url).trim(), 0).catch(function (e) {
    if (e && e.name === "AbortError") return { status: "timeout", detail: "连接超时" };
    return { status: "unver", detail: "无法在网页验证" };
  });
}
function huntTestAll(urls, onProgress) {
  var unique = [];
  var seen = {};
  urls.forEach(function (u) { u = String(u).trim(); if (u && !seen[u]) { seen[u] = true; unique.push(u); } });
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
  return Promise.all(workers).then(function () { return results; });
}

/* ---- 补线操作 ---- */
function huntNextLineName(c) {
  var max = 0;
  c.lines.forEach(function (l) {
    var m = /^社区源(\d+)$/.exec(String(l.name || "").trim());
    if (m) max = Math.max(max, parseInt(m[1], 10));
  });
  return "社区源" + (max + 1);
}
function huntAddCandidate(doc, cand) {
  var c = doc.channels.find(function (x) { return x.id === cand.channelId; });
  if (!c) return false;
  var url = String(cand.url).trim();
  if (c.lines.some(function (l) { return String(l.url).trim() === url; })) return false;
  c.lines.push({ name: huntNextLineName(c), url: url });
  return true;
}
function huntHasPlayable(c, report) {
  return c.lines.some(function (l) { return report.existingStatus[String(l.url).trim()] === "playable"; });
}
function huntBulkFill(doc, report) {
  var addedBy = {};
  doc.channels.forEach(function (c) {
    if (huntHasPlayable(c, report)) return;
    var cands = report.candidates[c.id] || [];
    if (!cands.length) return;
    var added = 0;
    cands.forEach(function (cand) { if (added < 3 && cand.status === "playable" && huntAddCandidate(doc, cand)) added++; });
    if (added < 3) cands.forEach(function (cand) { if (added < 3 && cand.status === "unver" && huntAddCandidate(doc, cand)) added++; });
    if (added > 0) addedBy[c.id] = added;
  });
  return addedBy;
}
function huntStatusBadge(status, detail) {
  var map = { playable: ["可播", "playable"], timeout: ["超时", "dead"], dead: ["失效", "dead"], geo: ["疑似锁区", "geo"], unver: ["无法在网页验证", "unver"] };
  var m = map[status] || ["未测", "unver"];
  return '<span class="badge ' + m[1] + '">' + esc(detail ? (m[0] + " · " + detail) : m[0]) + "</span>";
}
function huntLineInDoc(cid, url) {
  var c = S.data.channels.find(function (x) { return x.id === cid; });
  return !!c && c.lines.some(function (l) { return String(l.url).trim() === String(url).trim(); });
}
function renderHuntResults() {
  var report = H.report;
  var box = $("huntResults");
  if (!report) { box.innerHTML = ""; return; }
  var candCount = 0, playableCount = 0;
  Object.keys(report.candidates).forEach(function (k) {
    candCount += report.candidates[k].length;
    playableCount += report.candidates[k].filter(function (c) { return c.status === "playable"; }).length;
  });
  $("huntSummary").innerHTML = '<p class="note">匹配到候选 ' + candCount + " 条，其中网页验证可播 " + playableCount + " 条；未匹配 " + report.unmatchedTotal + " 条" +
    (report.skippedNonHttp ? "；跳过非 http 地址 " + report.skippedNonHttp + " 条" : "") + "。标「无法在网页验证」的多半是浏览器跨域挡住了，不等于失效。</p>";
  $("huntBulk").classList.remove("hidden");
  var html = "";
  S.data.channels.forEach(function (c) {
    var cands = report.candidates[c.id] || [];
    var hasDead = c.lines.some(function (l) { var s = report.existingStatus[String(l.url).trim()]; return s === "dead" || s === "timeout"; });
    if (!cands.length && !hasDead) return;
    html += '<div class="hunt-ch"><h4>' + esc(c.name) + ' <span class="badge">现有 ' + c.lines.length + " 条 · 候选 " + cands.length + " 条</span></h4>";
    c.lines.forEach(function (l) {
      var u = String(l.url).trim();
      html += '<div class="hunt-line">' + huntStatusBadge(report.existingStatus[u], report.existingDetail[u] || "") + '<span class="u">现有 · ' + esc(l.name) + " · " + esc(l.url) + "</span></div>";
    });
    cands.forEach(function (cand, ci) {
      var inDoc = huntLineInDoc(c.id, cand.url);
      var canAdd = cand.status === "playable" || cand.status === "geo" || cand.status === "unver";
      html += '<div class="hunt-line">' + huntStatusBadge(cand.status, cand.detail) +
        '<span class="u">' + esc(cand.entryName) + " · " + esc(cand.sourceList) + "<br>" + esc(cand.url) + "</span>" +
        (inDoc ? '<span class="badge playable">已加入</span>' : '<button type="button" data-hunt-add="' + esc(c.id) + "|" + ci + '"' + (canAdd ? "" : " disabled") + ">加入</button>") +
        "</div>";
    });
    var hasPlayable = cands.some(function (x) { return x.status === "playable"; });
    if (hasPlayable || hasDead) {
      html += '<div class="row">';
      if (hasPlayable) html += '<button type="button" data-hunt-addall="' + esc(c.id) + '">全部加入可播</button>';
      if (hasDead) html += '<button type="button" data-hunt-replace="' + esc(c.id) + '">替换失效线</button>';
      html += "</div>";
    }
    html += "</div>";
  });
  if (!html) html = '<p class="note">这次没搜到能补的线路。可以换个时间再试，或在源列表里加新的源。</p>';
  if (report.unmatched.length) {
    html += '<div class="hunt-ch"><h4>未匹配的条目（' + report.unmatchedTotal + " 条）</h4>" +
      report.unmatched.slice(0, 50).map(function (e) { return '<div class="hunt-line"><span class="u">' + esc(e.name) + " · " + esc(e.url) + "</span></div>"; }).join("") + "</div>";
  }
  box.innerHTML = html;
  box.querySelectorAll("[data-hunt-add]").forEach(function (b) {
    b.addEventListener("click", function () {
      var parts = b.getAttribute("data-hunt-add").split("|");
      var cand = (H.report.candidates[parts[0]] || [])[parseInt(parts[1], 10)];
      if (cand && huntAddCandidate(S.data, cand)) { markDirty(); renderAll(); renderHuntResults(); }
    });
  });
  box.querySelectorAll("[data-hunt-addall]").forEach(function (b) {
    b.addEventListener("click", function () {
      var cid = b.getAttribute("data-hunt-addall");
      var n = 0;
      (H.report.candidates[cid] || []).forEach(function (cand) { if (cand.status === "playable" && huntAddCandidate(S.data, cand)) n++; });
      if (n > 0) { markDirty(); renderAll(); renderHuntResults(); }
    });
  });
  box.querySelectorAll("[data-hunt-replace]").forEach(function (b) {
    b.addEventListener("click", function () {
      var cid = b.getAttribute("data-hunt-replace");
      var c = S.data.channels.find(function (x) { return x.id === cid; });
      if (!c) return;
      c.lines = c.lines.filter(function (l) { var s = H.report.existingStatus[String(l.url).trim()]; return s !== "dead" && s !== "timeout"; });
      var added = 0;
      (H.report.candidates[cid] || []).forEach(function (cand) { if (added < 5 && cand.status === "playable" && huntAddCandidate(S.data, cand)) added++; });
      markDirty(); renderAll(); renderHuntResults();
    });
  });
}
function startHunt() {
  if (H.running) return;
  var enabled = H.registry.lists.filter(function (l) { return l.enabled; });
  if (!enabled.length) { $("huntProgress").textContent = "先至少启用一个源列表。"; return; }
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
    var timer = setTimeout(function () { ctrl.abort(); }, 10000);
    return fetch(list.url, { signal: ctrl.signal, cache: "no-store" }).then(function (r) {
      clearTimeout(timer);
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.text();
    }).then(function (text) {
      var parsed = parseHuntPlaylist(text, list.format, list.name);
      entries = entries.concat(parsed);
      H.listStatus[list.url] = { ok: true, count: parsed.length };
      renderRegistry();
    }).catch(function (e) {
      clearTimeout(timer);
      H.listStatus[list.url] = { ok: false, detail: "抓取失败（" + (e && e.name === "AbortError" ? "超时" : (e.message || "网络/跨域")) + "）" };
      renderRegistry();
    });
  });
  Promise.all(jobs).then(function () {
    var report = huntMatch(S.data, entries);
    var urls = [];
    S.data.channels.forEach(function (c) { c.lines.forEach(function (l) { urls.push(String(l.url).trim()); }); });
    Object.keys(report.candidates).forEach(function (k) { report.candidates[k].forEach(function (c) { urls.push(c.url); }); });
    $("huntProgress").textContent = "正在测线：0 / " + urls.length;
    return huntTestAll(urls, function (done, total) {
      $("huntProgress").textContent = "正在测线：" + done + " / " + total;
    }).then(function (results) { return { report: report, results: results }; });
  }).then(function (out) {
    var report = out.report, results = out.results;
    var existing = {};
    S.data.channels.forEach(function (c) { c.lines.forEach(function (l) { existing[String(l.url).trim()] = true; }); });
    Object.keys(results).forEach(function (u) {
      if (existing[u]) { report.existingStatus[u] = results[u].status; report.existingDetail[u] = results[u].detail; }
    });
    Object.keys(report.candidates).forEach(function (k) {
      report.candidates[k].forEach(function (cand) {
        var r = results[cand.url];
        if (r) { cand.status = r.status; cand.detail = r.detail; }
      });
    });
    H.report = report;
    $("huntProgress").textContent = "搜源完成。";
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
    if (!/^https?:\/\//i.test(url)) { $("huntRegistryMsg").textContent = "源地址要以 http:// 或 https:// 开头。"; $("huntRegistryMsg").className = "state err"; return; }
    if (H.registry.lists.some(function (l) { return l.url === url; })) { $("huntRegistryMsg").textContent = "这个源地址已经在列表里了。"; $("huntRegistryMsg").className = "state err"; return; }
    H.registry.lists.push({ name: $("huntNewName").value.trim() || "自定义源", url: url, format: $("huntNewFormat").value, enabled: true });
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
    if (!H.report) return;
    var preview = clone(S.data);
    var addedBy = huntBulkFill(preview, H.report);
    var ids = Object.keys(addedBy);
    if (!ids.length) { alert("没有可补的：要么频道都有可播线路，要么没搜到候选。"); return; }
    var total = 0;
    var lines = ids.map(function (id) {
      total += addedBy[id];
      var c = S.data.channels.find(function (x) { return x.id === id; });
      return (c ? c.name : id) + "：补 " + addedBy[id] + " 条";
    });
    if (!confirm("给 " + ids.length + " 个没可播线路的频道补 " + total + " 条线路（优先网页验证可播的，不够的用「无法在网页验证」的补）：\n\n" + lines.join("\n") + "\n\n补完还要点下方「保存到 GitHub」才同步到电视。")) return;
    S.data = preview;
    markDirty();
    renderAll();
    renderHuntResults();
  });
}
