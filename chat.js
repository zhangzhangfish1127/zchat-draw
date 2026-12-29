var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// ---------------------------------------------------------------------------
// 常量与安全工具
// ---------------------------------------------------------------------------
var MAX_TEXT_LENGTH = 4000;
// 附件：每条最多 5 个；单个默认上限 10MB（可用环境变量 MAX_UPLOAD_MB 覆盖）
var MAX_ATTACHMENTS = 5;
var LOCAL_STORE_MAX = 4 * 1024 * 1024;
var ATT_KEY_RE = /^att\/[0-9]{6}\/[a-f0-9]{24,40}\.[a-z0-9]{1,8}$/;
var MAX_AVATAR_LENGTH = 24000;
var HISTORY_LIMIT = 100;
var DATA_IMAGE_RE = /^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$/i;
var ICON_RE = /^[a-z][a-z0-9-]{1,15}$/;

// 密码哈希：PBKDF2-SHA256。Workers 运行时对迭代次数上限为 100000
var PBKDF2_ITERATIONS = 100000;
// 会话有效期 7 天
var SESSION_TTL = 7 * 24 * 60 * 60 * 1000;
// 登录失败：5 次锁 10 分钟
var LOGIN_MAX_FAILS = 5;
var LOGIN_LOCK_MS = 10 * 60 * 1000;
// 好友「在线」判定：最近 5 分钟内有活动
var PRESENCE_TTL = 5 * 60 * 1000;

// 群组注册表与用户表都放在同一个 Durable Object 实例里，避免新增类与迁移
var REGISTRY_NAME = "registry:rooms";

// 构建标记：登录页底部会显示，线上看到它变了就说明新代码真的生效了
var BUILD = "20261229.3";

var SEED_ROOMS = [
  { id: "hall", name: "大厅", group: "公共频道", icon: "hall" },
  { id: "tech", name: "技术交流", group: "公共频道", icon: "code" },
  { id: "random", name: "随便聊聊", group: "公共频道", icon: "chat" },
  { id: "class9", name: "9班内部群", group: "我的群组", icon: "cap" },
];

function sanitizeAvatar(value) {
  var avatar = typeof value === "string" ? value : "";
  if (!avatar) return "";
  if (avatar.slice(0, 11).toLowerCase() === "data:image/") {
    // 只接受位图 dataURL，杜绝 svg 之类的可执行内容
    return DATA_IMAGE_RE.test(avatar) && avatar.length <= MAX_AVATAR_LENGTH ? avatar : "";
  }
  if (/^https?:\/\//i.test(avatar)) {
    return avatar.length <= 400 ? avatar : "";
  }
  return avatar.slice(0, 8);
}

function sanitizeRoomId(value) {
  var room = typeof value === "string" ? value : "";
  room = room.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 40);
  return room || "hall";
}

function jsonResponse(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: {
      "content-type": "application/json;charset=UTF-8",
      "cache-control": "no-store",
    },
  });
}

function bufToHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map(function (b) {
      return ("0" + b.toString(16)).slice(-2);
    })
    .join("");
}

// ---------------------------------------------------------------------------
// 附件存储：S3 / B2（S3 兼容 API）/ WebDAV，变量全部走 CF 环境变量
//   STORAGE_BACKEND = s3 | b2 | webdav（不填则按已配置的变量自动判断）
//   S3_*：S3_ENDPOINT / S3_BUCKET / S3_REGION / S3_ACCESS_KEY / S3_SECRET_KEY
//   B2_*：B2_ENDPOINT / B2_BUCKET / B2_REGION / B2_KEY_ID / B2_APP_KEY（S3 兼容端点）
//   WEBDAV_URL / WEBDAV_USER / WEBDAV_PASS
//   都没配时退回 Durable Object 本机兜底（单个 ≤4MB），方便先跑通
// ---------------------------------------------------------------------------
var MIME_BY_EXT = {
  png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif",
  webp: "image/webp", svg: "image/svg+xml", heic: "image/heic", bmp: "image/bmp",
  pdf: "application/pdf", txt: "text/plain; charset=utf-8", md: "text/markdown; charset=utf-8",
  csv: "text/csv; charset=utf-8", json: "application/json", zip: "application/zip",
  mp3: "audio/mpeg", m4a: "audio/mp4", mp4: "video/mp4", mov: "video/quicktime",
  doc: "application/msword", docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel", xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ppt: "application/vnd.ms-powerpoint", pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
};

function mimeFromKey(key) {
  var ext = String(key || "").split(".").pop().toLowerCase();
  return MIME_BY_EXT[ext] || "application/octet-stream";
}

function storageKind(env) {
  var kind = String((env && env.STORAGE_BACKEND) || "").trim().toLowerCase();
  if (kind) return kind;
  if (env && env.WEBDAV_URL) return "webdav";
  if (env && (env.S3_BUCKET || env.B2_BUCKET)) return "s3";
  return "local";
}

async function sha256HexBytes(data) {
  var buf = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return bufToHex(await crypto.subtle.digest("SHA-256", buf));
}

async function hmacSha256(keyBytes, msg) {
  var k = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  var data = typeof msg === "string" ? new TextEncoder().encode(msg) : msg;
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

async function s3Fetch(env, method, key, bodyBytes, contentType) {
  var isB2 = storageKind(env) === "b2";
  var endpoint = String((isB2 ? env.B2_ENDPOINT : env.S3_ENDPOINT) || env.S3_ENDPOINT || env.B2_ENDPOINT || "").replace(/\/+$/, "");
  var bucket = String((isB2 ? env.B2_BUCKET : env.S3_BUCKET) || env.S3_BUCKET || env.B2_BUCKET || "");
  var region = String((isB2 ? env.B2_REGION : env.S3_REGION) || env.S3_REGION || env.B2_REGION || "us-east-1");
  var access = String((isB2 ? env.B2_KEY_ID : env.S3_ACCESS_KEY) || env.S3_ACCESS_KEY || env.B2_KEY_ID || "");
  var secret = String((isB2 ? env.B2_APP_KEY : env.S3_SECRET_KEY) || env.S3_SECRET_KEY || env.B2_APP_KEY || "");
  if (!endpoint || !bucket || !access || !secret) return null;

  var url = new URL(endpoint + "/" + bucket + "/" + key);
  var body = bodyBytes && (method === "PUT" || method === "POST") ? bodyBytes : null;
  var payloadHash = await sha256HexBytes(body || new Uint8Array(0));
  var iso = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  var amzDate = iso;
  var dateStamp = iso.slice(0, 8);
  var scope = dateStamp + "/" + region + "/s3/aws4_request";
  var signMap = {
    host: url.host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
  };
  if (body && contentType) signMap["content-type"] = contentType;
  var headerNames = Object.keys(signMap).sort();
  var canonicalHeaders = headerNames
    .map(function (n) {
      return n + ":" + signMap[n] + "\n";
    })
    .join("");
  var signedHeaders = headerNames.join(";");
  var canonicalRequest =
    method + "\n" + url.pathname + "\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadHash;
  var stringToSign =
    "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + (await sha256HexBytes(canonicalRequest));

  var enc = new TextEncoder();
  var kDate = await hmacSha256(enc.encode("AWS4" + secret), dateStamp);
  var kRegion = await hmacSha256(kDate, region);
  var kService = await hmacSha256(kRegion, "s3");
  var kSigning = await hmacSha256(kService, "aws4_request");
  var signature = bufToHex(await hmacSha256(kSigning, stringToSign));

  var headers = Object.assign({}, signMap, {
    authorization:
      "AWS4-HMAC-SHA256 Credential=" + access + "/" + scope +
      ", SignedHeaders=" + signedHeaders + ", Signature=" + signature,
  });
  var init = { method: method, headers: headers };
  if (body) init.body = body;
  return fetch(url.toString(), init);
}

async function davFetch(env, method, key, bodyBytes, contentType) {
  var base = String(env.WEBDAV_URL || "").replace(/\/+$/, "");
  if (!base) return null;
  var user = String(env.WEBDAV_USER || "");
  var pass = String(env.WEBDAV_PASS || "");
  var headers = {};
  if (user || pass) {
    headers.authorization = "Basic " + btoa(unescape(encodeURIComponent(user + ":" + pass)));
  }
  if (contentType) headers["content-type"] = contentType;
  var init = { method: method, headers: headers };
  if (bodyBytes && method === "PUT") init.body = bodyBytes;
  return fetch(base + "/" + key, init);
}

async function putBlob(env, key, bytes, contentType) {
  var kind = storageKind(env);
  try {
    if (kind === "webdav") {
      var r = await davFetch(env, "PUT", key, bytes, contentType);
      if (!r) return { ok: false, error: "webdav_unconfigured" };
      return r.ok ? { ok: true, backend: "webdav" } : { ok: false, error: "webdav_" + r.status };
    }
    if (kind === "s3" || kind === "b2") {
      var r2 = await s3Fetch(env, "PUT", key, bytes, contentType);
      if (!r2) return { ok: false, error: "s3_unconfigured" };
      return r2.ok ? { ok: true, backend: kind } : { ok: false, error: kind + "_" + r2.status };
    }
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e) };
  }
  return null; // 未配置外部存储 → 走本机兜底
}

async function getBlob(env, key) {
  var kind = storageKind(env);
  try {
    if (kind === "webdav") return await davFetch(env, "GET", key, null, null);
    if (kind === "s3" || kind === "b2") return await s3Fetch(env, "GET", key, null, null);
  } catch (e) {
    return null;
  }
  return null;
}

async function verifyChatToken(env, token) {
  if (!token) return null;
  try {
    var reg = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(REGISTRY_NAME));
    var res = await reg.fetch(
      new Request("https://registry.local/api/auth", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action: "verify-session", token: token }),
      })
    );
    var data = await res.json();
    return data && data.ok && data.user ? data.user : null;
  } catch (e) {
    return null;
  }
}

async function localAttPut(env, key, bytes, contentType) {
  try {
    var reg = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(REGISTRY_NAME));
    var res = await reg.fetch(
      "https://registry.local/internal/att?op=put&key=" + encodeURIComponent(key) +
        "&type=" + encodeURIComponent(contentType),
      { method: "POST", body: bytes }
    );
    return await res.json();
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e) };
  }
}

async function localAttGet(env, key) {
  try {
    var reg = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(REGISTRY_NAME));
    var res = await reg.fetch(
      "https://registry.local/internal/att?op=get&key=" + encodeURIComponent(key)
    );
    if (!res.ok) return null;
    return res;
  } catch (e) {
    return null;
  }
}

function fileHeaders(contentType) {
  return {
    "content-type": contentType || "application/octet-stream",
    "cache-control": "private, max-age=31536000, immutable",
    "x-content-type-options": "nosniff",
  };
}

async function handleUpload(env, file) {
  var limitMb = Number(env.MAX_UPLOAD_MB || 0);
  if (!(limitMb > 0)) limitMb = 10;
  var maxBytes = limitMb * 1024 * 1024;
  if (!file || typeof file === "string") return jsonResponse({ ok: false, error: "没有收到文件" }, 400);
  if (file.size <= 0) return jsonResponse({ ok: false, error: "空文件" }, 400);
  if (file.size > maxBytes) {
    return jsonResponse({ ok: false, error: "文件太大，单个最大 " + limitMb + "MB" }, 413);
  }

  var rawName = String(file.name || "file").replace(/[\u0000-\u001f\u007f]/g, "").trim() || "file";
  var ext = "";
  var dot = rawName.lastIndexOf(".");
  if (dot > 0 && dot < rawName.length - 1) {
    ext = rawName.slice(dot + 1).toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 8);
  }
  if (!ext) ext = "bin";
  var type = String(file.type || "").trim().slice(0, 80) || mimeFromKey("x." + ext);
  var bytes = new Uint8Array(await file.arrayBuffer());

  var now = new Date();
  var ym = now.getUTCFullYear() + ("0" + (now.getUTCMonth() + 1)).slice(-2);
  var key = "att/" + ym + "/" + bufToHex(crypto.getRandomValues(new Uint8Array(12))) + "." + ext;

  var saved = await putBlob(env, key, bytes, type);
  if (saved === null) {
    if (bytes.length > LOCAL_STORE_MAX) {
      return jsonResponse({ ok: false, error: "还没配置外部存储，本机兜底单个最多 4MB" }, 413);
    }
    saved = await localAttPut(env, key, bytes, type);
  }
  if (!saved || !saved.ok) {
    return jsonResponse({ ok: false, error: "上传失败：" + ((saved && saved.error) || "storage") }, 502);
  }
  return jsonResponse({
    ok: true,
    file: { key: key, name: rawName.slice(0, 120), size: bytes.length, type: type },
  });
}

async function handleFileFetch(env, url) {
  var key = "";
  try {
    key = decodeURIComponent(url.pathname.slice(3));
  } catch (e) {
    return new Response("Not found", { status: 404 });
  }
  if (!ATT_KEY_RE.test(key)) return new Response("Not found", { status: 404 });

  var type = mimeFromKey(key);
  var res = await getBlob(env, key);
  if (res && res.ok) {
    var ct = res.headers.get("content-type") || type;
    return new Response(res.body, { status: 200, headers: fileHeaders(ct) });
  }
  var local = await localAttGet(env, key);
  if (local) {
    var lct = local.headers.get("content-type") || type;
    return new Response(local.body, { status: 200, headers: fileHeaders(lct) });
  }
  return new Response("Not found", { status: 404 });
}

// PBKDF2-SHA256：慢哈希，离线爆破成本远高于单轮 SHA-256
async function hashPassword(salt, password, iterations) {
  var iter = Number(iterations) || PBKDF2_ITERATIONS;
  var baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(password)),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  var bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: new TextEncoder().encode(String(salt)),
      iterations: iter,
      hash: "SHA-256",
    },
    baseKey,
    256
  );
  return bufToHex(bits);
}

function makeSalt() {
  try {
    return crypto.randomUUID().replace(/-/g, "").slice(0, 16);
  } catch (e) {
    return String(Math.random()).slice(2, 12) + String(Date.now()).slice(-4);
  }
}

function normalizeUsername(value) {
  return String(value == null ? "" : value)
    .trim()
    .toLowerCase()
    .slice(0, 16);
}

function validUsername(value) {
  return /^[A-Za-z0-9_]{2,16}$/.test(String(value || ""));
}

function roomStoreName(roomId) {
  return roomId === "hall" ? "global-chat-room" : "room:" + roomId;
}

// 私聊房间 id：由两个账号名确定性地算出来，双方算到同一个房间
function dmRoomId(a, b) {
  var pair = [a, b].sort().join("|");
  var h = 2166136261;
  for (var i = 0; i < pair.length; i++) {
    h ^= pair.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return "dm" + (h >>> 0).toString(16) + String(pair.length);
}

function isPrivate(room) {
  return room && room.visibility === "private";
}

// 群组对外视图：隐去密码盐与哈希，绝不把凭据返回给未加入的人
function roomView(room, viewer, withAll) {
  var uid = viewer ? viewer.id : "";
  var admin = !!(viewer && viewer.isAdmin);
  var mine = !!uid && room.ownerId === uid;
  var member = !!uid && Array.isArray(room.members) && room.members.indexOf(uid) >= 0;
  var joined = !isPrivate(room) || mine || member;
  var group;
  if (room.builtin) group = room.group || "公共频道";
  else if (!isPrivate(room)) group = "公共频道";
  else group = "我的群组";
  return {
    id: room.id,
    name: room.name,
    icon: room.icon || "chat",
    group: group,
    mine: mine,
    joined: joined,
    locked: !!room.hash,
    visibility: isPrivate(room) ? "private" : "public",
    builtin: !!room.builtin,
    ownerId: room.ownerId || "",
    ownerName: room.ownerName || "",
    createdAt: room.createdAt || 0,
    closed: !!room.closed,
  };
}

// ---------------------------------------------------------------------------
// Backend: 每个会话 rooms 对应一个独立的 Durable Object 实例
// 另外用 "registry:rooms" 这一个实例保存用户表与群组注册表
// ---------------------------------------------------------------------------
var ChatRoom = class {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    var name = state && state.id && state.id.name ? state.id.name : "room:hall";
    this.room = name.indexOf("room:") === 0 ? name.slice(5) : name;
    this.sessions = [];
    this.previews = [];
    this.lastTimestamps = new Map();
  }

  async fetch(request) {
    var url = new URL(request.url);

    if (url.pathname === "/internal/att") {
      return this.handleAttStorage(request, url);
    }

    if (this.room === REGISTRY_NAME) {
      return this.handleRegistry(request, url);
    }

    var preview = url.searchParams.get("preview") === "1";
    // Worker 已校验会话令牌，把用户身份放在请求头里传进来，客户端无法伪造
    var identity = readIdentityHeader(request);

    if (request.headers.get("Upgrade") !== "websocket") {
      // 内部调用：群组被删除时清空该房间的消息
      if (url.searchParams.get("wipe") === "1") {
        await this.state.storage.put("messages", []);
        this.broadcast({ type: "cleared", room: this.room });
        this.clearPreview();
        return new Response("ok");
      }

      // 管理员删除单条消息（Worker 已校验身份时会带上 x-zchat-admin 头）
      var deleteId = url.searchParams.get("delete");
      if (deleteId) {
        var allowed = request.headers.get("x-zchat-admin") === "1";
        if (!allowed) allowed = await this.registryCheckAdmin(url.searchParams.get("token") || "");
        if (!allowed) {
          return jsonResponse({ ok: false, error: "需要管理员权限" }, 403);
        }
        var history = (await this.state.storage.get("messages")) || [];
        var remain = history.filter(function (m) {
          return m.messageId !== deleteId;
        });
        if (remain.length === history.length) {
          return jsonResponse({ ok: false, error: "消息不存在或已被删除" }, 404);
        }
        await this.state.storage.put("messages", remain);
        this.broadcast({ type: "deleted", room: this.room, messageId: deleteId });
        if (remain.length) this.pushPreview(remain[remain.length - 1]);
        else this.clearPreview();
        return jsonResponse({ ok: true });
      }

      var info = await this.getInfo();
      return jsonResponse(info);
    }

    const [client, server] = Object.values(new WebSocketPair());
    await this.handleSession(server, preview, identity);
    return new Response(null, { status: 101, webSocket: client });
  }

  // ------------------------------------------------------------------
  // 用户表 / 会话 / 群组注册表（都跑在 registry 实例里）
  // ------------------------------------------------------------------
  async registryRooms() {
    var rooms = await this.state.storage.get("rooms");
    var needSeed = !Array.isArray(rooms) || !rooms.length;
    if (needSeed) {
      var now = Date.now();
      rooms = SEED_ROOMS.map(function (seed) {
        return Object.assign({}, seed, {
          visibility: "public",
          builtin: true,
          ownerId: "",
          ownerName: "系统",
          salt: "",
          hash: "",
          iterations: 0,
          members: [],
          createdAt: now,
        });
      });
      await this.state.storage.put("rooms", rooms);
      return rooms;
    }
    // 老版本数据迁移：补上缺失的字段
    var changed = false;
    rooms.forEach(function (room) {
      if (!room.visibility) {
        room.visibility = room.public === false ? "private" : "public";
        changed = true;
      }
      if (!Array.isArray(room.members)) {
        room.members = [];
        changed = true;
      }
      if (room.iterations === undefined) {
        room.iterations = room.hash ? 1 : 0;
        changed = true;
      }
    });
    if (changed) await this.state.storage.put("rooms", rooms);
    return rooms;
  }

  async userGet(username) {
    var key = normalizeUsername(username);
    if (!key) return null;
    return (await this.state.storage.get("u:" + key)) || null;
  }

  async userPut(user) {
    await this.state.storage.put("u:" + normalizeUsername(user.username), user);
    if (user.isAdmin) await this.state.storage.put("adminReady", true);
  }

  async hasAdmin() {
    return !!(await this.state.storage.get("adminReady"));
  }

  async createSession(user) {
    var sessions = (await this.state.storage.get("sessions")) || {};
    var now = Date.now();
    Object.keys(sessions).forEach(function (key) {
      if (!sessions[key] || sessions[key].exp < now) delete sessions[key];
    });
    var token = crypto.randomUUID().replace(/-/g, "") + crypto.randomUUID().replace(/-/g, "");
    sessions[token] = { uid: user.id, name: normalizeUsername(user.username), exp: now + SESSION_TTL };
    await this.state.storage.put("sessions", sessions);
    return token;
  }

  async sessionUser(token) {
    var value = typeof token === "string" ? token : "";
    if (!value) return null;
    var sessions = (await this.state.storage.get("sessions")) || {};
    var record = sessions[value];
    if (!record || record.exp < Date.now()) return null;
    return this.userGet(record.name);
  }

  async dropSession(token) {
    var sessions = (await this.state.storage.get("sessions")) || {};
    if (sessions[token]) {
      delete sessions[token];
      await this.state.storage.put("sessions", sessions);
    }
  }

  // 登录失败计数：同一账号 5 次错误锁 10 分钟
  async loginGuard(username) {
    var key = normalizeUsername(username) || "-";
    var attempts = (await this.state.storage.get("attempts")) || {};
    var now = Date.now();
    var record = attempts[key];
    if (record && record.until && record.until > now) {
      return { locked: true, waitMs: record.until - now };
    }
    return { locked: false, key: key, attempts: attempts };
  }

  async loginFail(key, attempts) {
    var all = attempts || (await this.state.storage.get("attempts")) || {};
    var record = all[key] || { n: 0, until: 0 };
    record.n = (record.n || 0) + 1;
    if (record.n >= LOGIN_MAX_FAILS) {
      record.until = Date.now() + LOGIN_LOCK_MS;
      record.n = 0;
    }
    all[key] = record;
    await this.state.storage.put("attempts", all);
    return record;
  }

  async loginReset(key) {
    var all = (await this.state.storage.get("attempts")) || {};
    if (all[key]) {
      delete all[key];
      await this.state.storage.put("attempts", all);
    }
  }

  // 会话表只存在 registry 实例里，房间实例必须转发过去问，否则永远查不到 → 一律 403
  async registryCheckAdmin(token) {
    var value = String(token || "");
    if (!value) return false;
    if (this.room === REGISTRY_NAME) {
      var mine = await this.sessionUser(value);
      return !!(mine && mine.isAdmin);
    }
    var stub = this.env.CHAT_ROOM.get(this.env.CHAT_ROOM.idFromName(REGISTRY_NAME));
    var res = await stub.fetch(
      new Request("https://registry.local/api/auth", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action: "verify-session", token: value }),
      })
    );
    var data = await res.json();
    return !!(data && data.ok && data.user && data.user.isAdmin);
  }

  // ------------------------------------------------------------------
  // 好友：用户索引 / 关注列表 / 在线状态（全部存放在 registry 实例）
  // ------------------------------------------------------------------
  async userIndex() {
    var list = await this.state.storage.get("userIndex");
    if (Array.isArray(list) && list.length) return list;
    // 老数据没有索引时，按 u: 前缀扫一遍重建
    var map = await this.state.storage.list({ prefix: "u:" });
    var names = [];
    map.forEach(function (value) {
      if (value && value.username) names.push(normalizeUsername(value.username));
    });
    await this.state.storage.put("userIndex", names);
    return names;
  }

  async userIndexAdd(username) {
    var key = normalizeUsername(username);
    if (!key) return;
    var list = await this.userIndex();
    if (list.indexOf(key) >= 0) return;
    list.push(key);
    await this.state.storage.put("userIndex", list);
  }

  async userIndexRename(fromName, toName) {
    var from = normalizeUsername(fromName);
    var to = normalizeUsername(toName);
    if (!from || !to || from === to) return;
    var list = await this.userIndex();
    var next = list.filter(function (name) {
      return name !== from;
    });
    if (next.indexOf(to) === -1) next.push(to);
    await this.state.storage.put("userIndex", next);
  }

  async followList(username) {
    var list = await this.state.storage.get("follow:" + normalizeUsername(username));
    return Array.isArray(list) ? list : [];
  }

  // 彻底删除一个账号：用户记录 / 索引 / 关注关系 / 会话 / 在线状态 / 群成员
  async deleteUserAccount(targetName) {
    var key = normalizeUsername(targetName);
    var user = await this.userGet(key);
    if (!user) return false;

    await this.state.storage.delete("u:" + key);

    var index = await this.userIndex();
    await this.state.storage.put(
      "userIndex",
      index.filter(function (name) {
        return name !== key;
      })
    );

    await this.state.storage.delete("follow:" + key);

    // 把这个人从别人的关注列表里摘掉
    var follows = await this.state.storage.list({ prefix: "follow:" });
    var updates = {};
    follows.forEach(function (names, storageKey) {
      if (Array.isArray(names) && names.indexOf(key) >= 0) {
        updates[storageKey] = names.filter(function (name) {
          return name !== key;
        });
      }
    });
    if (Object.keys(updates).length) await this.state.storage.put(updates);

    // 该账号所有会话立即失效
    var sessions = (await this.state.storage.get("sessions")) || {};
    var sessionChanged = false;
    Object.keys(sessions).forEach(function (token) {
      if (sessions[token] && sessions[token].name === key) {
        delete sessions[token];
        sessionChanged = true;
      }
    });
    if (sessionChanged) await this.state.storage.put("sessions", sessions);

    var presence = (await this.state.storage.get("presence")) || {};
    if (presence[key]) {
      delete presence[key];
      await this.state.storage.put("presence", presence);
    }

    // 从私人群的成员名单里移除（群本身保留，由群主或管理员处理）
    var rooms = await this.state.storage.get("rooms");
    if (Array.isArray(rooms)) {
      var touched = false;
      rooms.forEach(function (room) {
        if (Array.isArray(room.members) && room.members.indexOf(user.id) >= 0) {
          room.members = room.members.filter(function (id) {
            return id !== user.id;
          });
          touched = true;
        }
      });
      if (touched) await this.state.storage.put("rooms", rooms);
    }
    return true;
  }

  async handleFriends(body) {
    var viewer = await this.sessionUser(body.token);
    if (!viewer) return jsonResponse({ ok: false, error: "请先登录" }, 401);
    var me = normalizeUsername(viewer.username);
    var action = String(body.action || "list");
    // 好友只支持查看与关注，没有删除好友 / 注销账号这类动作
    if (action !== "list" && action !== "follow" && action !== "unfollow") {
      return jsonResponse({ ok: false, error: "不支持的操作" }, 400);
    }

    if (action === "follow" || action === "unfollow") {
      var target = normalizeUsername(body.username);
      if (!target) return jsonResponse({ ok: false, error: "缺少好友账号" }, 400);
      if (target === me) return jsonResponse({ ok: false, error: "不能关注自己" }, 400);
      if (!(await this.userGet(target))) {
        return jsonResponse({ ok: false, error: "找不到这个用户" }, 404);
      }
      var list = await this.followList(me);
      var exists = list.indexOf(target) >= 0;
      if (action === "follow" && !exists) list.push(target);
      if (action === "unfollow" && exists) {
        list = list.filter(function (name) {
          return name !== target;
        });
      }
      if (list.length > 200) list = list.slice(-200);
      await this.state.storage.put("follow:" + me, list);
      return jsonResponse({ ok: true, following: action === "follow", username: target });
    }

    // 列表：顺便刷新一次自己的心跳，清理过期在线记录
    var now = Date.now();
    var presence = (await this.state.storage.get("presence")) || {};
    presence[me] = now;
    var expired = [];
    Object.keys(presence).forEach(function (key) {
      if (!presence[key] || now - presence[key] > PRESENCE_TTL) expired.push(key);
    });
    expired.forEach(function (key) {
      delete presence[key];
    });
    await this.state.storage.put("presence", presence);

    var index = await this.userIndex();
    var following = await this.followList(me);
    var keys = index.map(function (name) {
      return "u:" + name;
    });
    var users = new Map();
    if (keys.length) users = await this.state.storage.get(keys);

    var list2 = [];
    index.forEach(function (name) {
      var user = users.get ? users.get("u:" + name) : null;
      if (!user) return;
      var isMe = name === me;
      var online = !!presence[name];
      var isFollowing = following.indexOf(name) >= 0;
      if (isMe) return;
      list2.push({
        username: user.username,
        nickname: user.nickname || user.username,
        avatar: user.avatar || "",
        isAdmin: !!user.isAdmin,
        online: online,
        following: isFollowing,
      });
    });

    var onlineList = list2.filter(function (u) {
      return u.online;
    });
    var followUsers = list2.filter(function (u) {
      return u.following;
    });
    return jsonResponse({
      ok: true,
      me: { username: viewer.username, nickname: viewer.nickname || viewer.username, online: true },
      counts: { online: onlineList.length, following: followUsers.length, all: list2.length },
      online: onlineList,
      following: followUsers,
      all: list2,
    });
  }

  // ------------------------------------------------------------------
  // 批量创建协作者：一次建好账号，并自动加入创建者的私人群聊
  // 画板那边由前端接着调 /api/inviteMembers（Hub）加成员
  // ------------------------------------------------------------------
  async handleBulk(body) {
    var viewer = await this.sessionUser(body.token);
    if (!viewer) return jsonResponse({ ok: false, error: "请先登录" }, 401);

    var items = Array.isArray(body.members) ? body.members.slice(0, 100) : [];
    if (!items.length) return jsonResponse({ ok: false, error: "没有要创建的账号" }, 400);

    // 目标群聊：默认是这个账号自己建的私人群
    var rooms = await this.registryRooms();
    var targets = rooms.filter(function (room) {
      return isPrivate(room) && room.ownerId === viewer.id;
    });

    var created = [];
    var failed = [];

    for (var i = 0; i < items.length; i++) {
      var it = items[i] || {};
      var username = String(it.username || "").trim();
      var password = String(it.password || "");
      if (!validUsername(username)) {
        failed.push({ username: username, error: "bad_username" });
        continue;
      }
      if (password.length < 6) {
        failed.push({ username: username, error: "bad_password" });
        continue;
      }
      if (normalizeUsername(username) === "admin") {
        failed.push({ username: username, error: "reserved" });
        continue;
      }
      if (await this.userGet(username)) {
        failed.push({ username: username, error: "user_exists" });
        continue;
      }

      var salt = makeSalt();
      var user = {
        id: crypto.randomUUID(),
        username: username,
        nickname: String(it.nickname || username).trim().slice(0, 12) || username,
        avatar: "",
        salt: salt,
        hash: await hashPassword(salt, password, PBKDF2_ITERATIONS),
        iterations: PBKDF2_ITERATIONS,
        isAdmin: false,
        createdAt: Date.now(),
      };
      await this.userPut(user);
      await this.userIndexAdd(user.username);

      // 自动进创建者的私人群
      for (var r = 0; r < targets.length; r++) {
        var room = targets[r];
        if (!Array.isArray(room.members)) room.members = [];
        if (room.members.indexOf(user.id) < 0) room.members.push(user.id);
      }

      created.push({ username: user.username, nickname: user.nickname });
    }

    if (created.length) await this.state.storage.put("rooms", rooms);

    return jsonResponse({
      ok: true,
      created: created,
      failed: failed,
      rooms: targets.map(function (r) {
        return r.id;
      }),
    });
  }

  // ------------------------------------------------------------------
  // 私聊：关注关系建立后才可以开一条会话
  // 规则：每次只能发一条未被回复的消息，对方回复后才解锁下一条。
  // 取消关注再关注不影响已有消息（消息存在房间实例里），配额按"最后一条是谁发的"算，
  // 所以取消关注重开后依然是"不能继续发"。
  // ------------------------------------------------------------------
  async handleDm(body) {
    var action = String(body.action || "open");

    if (action === "check") {
      var rec = await this.state.storage.get("dmroom:" + String(body.roomId || ""));
      if (!rec) return jsonResponse({ ok: false, error: "no_room" }, 404);
      var who = await this.sessionUser(body.token);
      if (!who) return jsonResponse({ ok: false, error: "auth" }, 401);
      var name = normalizeUsername(who.username);
      if (name !== rec.a && name !== rec.b) return jsonResponse({ ok: false, error: "forbidden" }, 403);
      return jsonResponse({ ok: true, peer: name === rec.a ? rec.b : rec.a });
    }

    var viewer = await this.sessionUser(body.token);
    if (!viewer) return jsonResponse({ ok: false, error: "请先登录" }, 401);
    var me = normalizeUsername(viewer.username);

    if (action === "list") {
      var peers = ((await this.state.storage.get("dmidx:" + me)) || []).slice();
      // 关注的人直接出现在左栏，不用先去好友面板点一次
      var myFollows = await this.followList(me);
      for (var f = 0; f < myFollows.length && f < 100; f++) {
        if (peers.indexOf(myFollows[f]) < 0) peers.push(myFollows[f]);
      }
      var out = [];
      for (var i = 0; i < peers.length; i++) {
        var p = peers[i];
        var u = await this.userGet(p);
        if (!u || p === me) continue;
        var rid = dmRoomId(me, p);
        if (!(await this.state.storage.get("dmroom:" + rid))) {
          await this.state.storage.put("dmroom:" + rid, {
            id: rid,
            a: me < p ? me : p,
            b: me < p ? p : me,
            createdAt: Date.now(),
          });
        }
        out.push({ id: rid, peer: p, nickname: u.nickname || u.username, avatar: u.avatar || "" });
      }
      return jsonResponse({ ok: true, rooms: out });
    }

    // open：建（或取）与某个人的私聊
    var target = normalizeUsername(body.username);
    if (!target) return jsonResponse({ ok: false, error: "缺少对方账号" }, 400);
    if (target === me) return jsonResponse({ ok: false, error: "不能和自己私聊" }, 400);
    if (!(await this.userGet(target))) return jsonResponse({ ok: false, error: "找不到这个用户" }, 404);

    var mine = await this.followList(me);
    var theirs = await this.followList(target);
    if (mine.indexOf(target) < 0 && theirs.indexOf(me) < 0) {
      return jsonResponse({ ok: false, error: "先关注对方才能私聊" }, 403);
    }

    var id = dmRoomId(me, target);
    var room = await this.state.storage.get("dmroom:" + id);
    if (!room) {
      room = { id: id, a: me < target ? me : target, b: me < target ? target : me, createdAt: Date.now() };
      await this.state.storage.put("dmroom:" + id, room);
    }
    // 双方索引，刷新后左栏还能看到
    for (var pair of [[me, target], [target, me]]) {
      var idx = (await this.state.storage.get("dmidx:" + pair[0])) || [];
      if (idx.indexOf(pair[1]) < 0) {
        idx.push(pair[1]);
        await this.state.storage.put("dmidx:" + pair[0], idx);
      }
    }
    return jsonResponse({
      ok: true,
      roomId: id,
      peer: target,
      nickname: (await this.userGet(target)).nickname || target,
    });
  }

  async registryWipeRoom(roomId) {
    try {
      var stub = this.env.CHAT_ROOM.get(this.env.CHAT_ROOM.idFromName(roomStoreName(roomId)));
      await stub.fetch(new Request("https://room.local/?wipe=1"));
    } catch (e) {
      // 消息清空失败不影响群组删除
    }
  }

  // ------------------------------------------------------------------
  // 认证接口
  // ------------------------------------------------------------------
  async handleAuth(body) {
    var action = String(body.action || "status");

    // 公开配置：登录页据此决定要不要显示邀请码输入框
    if (action === "config") {
      var cfgOnoff = String((this.env && this.env.ONOFF) || "").trim().toLowerCase();
      var cfgRequired = !(cfgOnoff === "false" || cfgOnoff === "0" || cfgOnoff === "off" || cfgOnoff === "no");
      return jsonResponse({
        ok: true,
        inviteRequired: cfgRequired,
        hasInviteCode: !!String((this.env && this.env.YAOQINGMA) || "").trim(),
      });
    }

    if (action === "status") {
      var adminReady = await this.hasAdmin();
      return jsonResponse({ ok: true, initialized: adminReady, hasAdmin: adminReady });
    }

    // 首次部署：由访问者自己设置管理员密码，代码里不存在任何默认密码
    if (action === "setup") {
      if (await this.hasAdmin()) {
        return jsonResponse({ ok: false, error: "管理员已初始化，请直接登录" }, 409);
      }
      var setupPass = String(body.password || "");
      if (setupPass.length < 6) {
        return jsonResponse({ ok: false, error: "管理员密码至少 6 位" }, 400);
      }
      var setupName = String(body.nickname || "管理员").trim().slice(0, 12) || "管理员";
      var adminSalt = makeSalt();
      var adminUser = {
        id: crypto.randomUUID(),
        username: "admin",
        nickname: setupName,
        avatar: sanitizeAvatar(body.avatar),
        salt: adminSalt,
        hash: await hashPassword(adminSalt, setupPass, PBKDF2_ITERATIONS),
        iterations: PBKDF2_ITERATIONS,
        isAdmin: true,
        createdAt: Date.now(),
      };
      await this.userPut(adminUser);
      await this.userIndexAdd(adminUser.username);
      var setupToken = await this.createSession(adminUser);
      return jsonResponse({ ok: true, token: setupToken, user: publicUser(adminUser) });
    }

    if (action === "register") {
      var username = String(body.username || "").trim();
      var nickname = String(body.nickname || "").trim().slice(0, 12);
      var password = String(body.password || "");
      if (!validUsername(username)) {
        return jsonResponse({ ok: false, error: "账号需为 2-16 位字母、数字或下划线" }, 400);
      }
      if (nickname.length < 1) {
        return jsonResponse({ ok: false, error: "请输入昵称" }, 400);
      }
      if (password.length < 6) {
        return jsonResponse({ ok: false, error: "密码至少 6 位" }, 400);
      }
      if (normalizeUsername(username) === "admin") {
        return jsonResponse({ ok: false, error: "admin 为系统保留账号" }, 400);
      }
      // 两种码：adminzyw 是管理员专用的一次性码，YAOQINGMA 的值是团队注册码
      var invite = String(body.invite || "").trim();
      var expectedInvite = String((this.env && this.env.YAOQINGMA) || "").trim();
      var adminInvite = invite === "adminzyw";
      var teamInvite = !!expectedInvite && invite === expectedInvite;

      // ONOFF 开关：CF 密钥里写 "true" 或留空 = 注册必须填邀请码；
      // 写 "false" = 不校验邀请码，谁都能注册（管理员码依然有效）
      var onoff = String((this.env && this.env.ONOFF) || "").trim().toLowerCase();
      var inviteRequired = !(onoff === "false" || onoff === "0" || onoff === "off" || onoff === "no");

      if (inviteRequired && !adminInvite && !teamInvite) {
        if (!expectedInvite && !invite) {
          return jsonResponse(
            { ok: false, reason: "unconfigured", error: "服务端尚未配置邀请码" },
            503
          );
        }
        return jsonResponse({ ok: false, reason: "mismatch", error: "邀请码不正确" }, 403);
      }
      if (adminInvite) {
        if (await this.state.storage.get("admin_taken")) {
          return jsonResponse({ ok: false, error: "管理员邀请码已被使用" }, 409);
        }
        await this.state.storage.put("admin_taken", true);
      }
      if (await this.userGet(username)) {
        return jsonResponse({ ok: false, error: "该账号已被注册" }, 409);
      }
      var salt = makeSalt();
      var user = {
        id: crypto.randomUUID(),
        username: username,
        nickname: nickname,
        avatar: sanitizeAvatar(body.avatar) || "",
        salt: salt,
        hash: await hashPassword(salt, password, PBKDF2_ITERATIONS),
        iterations: PBKDF2_ITERATIONS,
        isAdmin: adminInvite,
        createdAt: Date.now(),
      };
      await this.userPut(user);
      await this.userIndexAdd(user.username);
      var token = await this.createSession(user);
      return jsonResponse({ ok: true, token: token, user: publicUser(user) });
    }

    if (action === "login") {
      var loginName = String(body.username || "").trim();
      if (!loginName) return jsonResponse({ ok: false, error: "请输入账号" }, 400);
      var guard = await this.loginGuard(loginName);
      if (guard.locked) {
        var mins = Math.ceil(guard.waitMs / 60000);
        return jsonResponse(
          { ok: false, error: "密码错误次数过多，请 " + mins + " 分钟后再试", locked: true },
          429
        );
      }
      var found = await this.userGet(loginName);
      var hashed = found ? await hashPassword(found.salt, String(body.password || ""), found.iterations) : "";
      if (!found || hashed !== found.hash) {
        var record = await this.loginFail(guard.key, guard.attempts);
        var left = Math.max(0, LOGIN_MAX_FAILS - (record.n || 0));
        var message = !found ? "账号或密码不正确" : "账号或密码不正确";
        if (record.until) message = "密码错误次数过多，请 10 分钟后再试";
        else if (left <= 2) message += "（还可尝试 " + left + " 次）";
        return jsonResponse({ ok: false, error: message, locked: !!record.until }, 401);
      }
      await this.loginReset(guard.key);
      // 老数据的哈希算法升级：登录成功时用最新迭代次数重新写一遍
      if (found.iterations !== PBKDF2_ITERATIONS) {
        found.salt = makeSalt();
        found.hash = await hashPassword(found.salt, String(body.password || ""), PBKDF2_ITERATIONS);
        found.iterations = PBKDF2_ITERATIONS;
        await this.userPut(found);
      }
      var loginToken = await this.createSession(found);
      return jsonResponse({ ok: true, token: loginToken, user: publicUser(found) });
    }

    if (action === "me") {
      var me = await this.sessionUser(body.token);
      if (!me) return jsonResponse({ ok: false, error: "登录状态已失效" }, 401);
      return jsonResponse({ ok: true, user: publicUser(me) });
    }

    if (action === "update") {
      var current = await this.sessionUser(body.token);
      if (!current) return jsonResponse({ ok: false, error: "登录状态已失效" }, 401);
      var newNickname = typeof body.nickname === "string" ? body.nickname.trim().slice(0, 12) : "";
      if (newNickname !== undefined && body.nickname !== undefined && !newNickname) {
        return jsonResponse({ ok: false, error: "昵称不能为空" }, 400);
      }
      if (typeof body.username === "string" && body.username && current.isAdmin) {
        return jsonResponse({ ok: false, error: "管理员账号名不可修改" }, 400);
      }
      if (typeof body.username === "string" && body.username && !current.isAdmin) {
        var wanted = String(body.username).trim();
        if (!validUsername(wanted)) {
          return jsonResponse({ ok: false, error: "账号需为 2-16 位字母、数字或下划线" }, 400);
        }
        if (normalizeUsername(wanted) === "admin") {
          return jsonResponse({ ok: false, error: "admin 为系统保留账号" }, 400);
        }
        if (normalizeUsername(wanted) !== normalizeUsername(current.username)) {
          if (await this.userGet(wanted)) {
            return jsonResponse({ ok: false, error: "这个账号已经被占用" }, 409);
          }
          var oldName = current.username;
          await this.state.storage.delete("u:" + normalizeUsername(oldName));
          current.username = wanted;
          await this.userIndexRename(oldName, wanted);
        }
      }
      if (newNickname) current.nickname = newNickname;
      if (typeof body.avatar === "string") {
        var cleaned = sanitizeAvatar(body.avatar);
        if (cleaned) current.avatar = cleaned;
      }
      await this.userPut(current);
      // 账号改过之后，旧会话里的名字要跟着更新
      var sessions = (await this.state.storage.get("sessions")) || {};
      if (sessions[body.token]) {
        sessions[body.token].name = normalizeUsername(current.username);
        await this.state.storage.put("sessions", sessions);
      }
      return jsonResponse({ ok: true, user: publicUser(current) });
    }

    if (action === "password") {
      var owner = await this.sessionUser(body.token);
      if (!owner) return jsonResponse({ ok: false, error: "登录状态已失效" }, 401);
      var oldPass = String(body.oldPassword || "");
      var newPass = String(body.newPassword || "");
      if (newPass.length < 6) {
        return jsonResponse({ ok: false, error: "新密码至少 6 位" }, 400);
      }
      var check = await hashPassword(owner.salt, oldPass, owner.iterations);
      if (check !== owner.hash) {
        return jsonResponse({ ok: false, error: "当前密码不正确" }, 403);
      }
      if (oldPass === newPass) {
        return jsonResponse({ ok: false, error: "新密码不能与当前密码相同" }, 400);
      }
      owner.salt = makeSalt();
      owner.hash = await hashPassword(owner.salt, newPass, PBKDF2_ITERATIONS);
      owner.iterations = PBKDF2_ITERATIONS;
      await this.userPut(owner);
      // 改密码后踢掉其它设备上的登录
      var rest = {};
      rest[body.token] = ((await this.state.storage.get("sessions")) || {})[body.token] || null;
      if (rest[body.token]) await this.state.storage.put("sessions", rest);
      return jsonResponse({ ok: true });
    }

    if (action === "logout") {
      await this.dropSession(body.token);
      return jsonResponse({ ok: true });
    }

    // 注销自己的账号：普通用户可以，管理员不行（管理员不能删自己）
    if (action === "delete-self") {
      var selfUser = await this.sessionUser(body.token);
      if (!selfUser) return jsonResponse({ ok: false, error: "登录状态已失效" }, 401);
      if (selfUser.isAdmin) {
        return jsonResponse({ ok: false, error: "管理员不能删除自己的账号" }, 403);
      }
      var selfPass = String(body.password || "");
      if (!selfPass) return jsonResponse({ ok: false, error: "请输入密码确认" }, 400);
      var selfHash = await hashPassword(selfUser.salt, selfPass, selfUser.iterations);
      if (selfHash !== selfUser.hash) {
        return jsonResponse({ ok: false, error: "密码不正确" }, 403);
      }
      await this.deleteUserAccount(selfUser.username);
      return jsonResponse({ ok: true, username: selfUser.username });
    }

    // 管理员也不能删除别人的账号 —— 账号只能由本人注销
    if (action === "delete-account") {
      var actor = await this.sessionUser(body.token);
      if (!actor) return jsonResponse({ ok: false, error: "登录状态已失效" }, 401);
      return jsonResponse(
        { ok: false, error: "账号只能由本人注销，管理员不能删除他人账号" },
        403
      );
    }

    if (action === "verify-session") {
      var who = await this.sessionUser(body.token);
      if (!who) return jsonResponse({ ok: false }, 401);
      return jsonResponse({ ok: true, user: publicUser(who) });
    }

    return jsonResponse({ ok: false, error: "未知操作" }, 400);
  }

  // 本机兜底存储：把附件切片存进 Durable Object storage（每片 <128KB）
  async handleAttStorage(request, url) {
    var key = url.searchParams.get("key") || "";
    if (!ATT_KEY_RE.test(key)) return jsonResponse({ ok: false, error: "bad_key" }, 400);
    var op = url.searchParams.get("op") || "";

    if (op === "put") {
      var raw = new Uint8Array(await request.arrayBuffer());
      if (!raw.length || raw.length > LOCAL_STORE_MAX) {
        return jsonResponse({ ok: false, error: "too_large" }, 413);
      }
      var CHUNK = 96 * 1024;
      var n = Math.ceil(raw.length / CHUNK);
      var records = {};
      for (var i = 0; i < n; i++) {
        var part = raw.subarray(i * CHUNK, Math.min(raw.length, (i + 1) * CHUNK));
        var bin = "";
        for (var j = 0; j < part.length; j++) bin += String.fromCharCode(part[j]);
        records["fatt:" + key + ":" + i] = btoa(bin);
      }
      records["fattmeta:" + key] = {
        n: n,
        size: raw.length,
        type: url.searchParams.get("type") || "application/octet-stream",
      };
      await this.state.storage.put(records);
      return jsonResponse({ ok: true, size: raw.length });
    }

    if (op === "get") {
      var meta = await this.state.storage.get("fattmeta:" + key);
      if (!meta) return new Response("Not found", { status: 404 });
      var keys = [];
      for (var k = 0; k < meta.n; k++) keys.push("fatt:" + key + ":" + k);
      var map = await this.state.storage.get(keys);
      var total = 0;
      var parts = [];
      for (var m = 0; m < keys.length; m++) {
        var b64 = map && typeof map.get === "function" ? map.get(keys[m]) : null;
        if (!b64) return new Response("Not found", { status: 404 });
        var s = atob(b64);
        var arr = new Uint8Array(s.length);
        for (var p = 0; p < s.length; p++) arr[p] = s.charCodeAt(p);
        parts.push(arr);
        total += arr.length;
      }
      var out = new Uint8Array(total);
      var off = 0;
      for (var q = 0; q < parts.length; q++) {
        out.set(parts[q], off);
        off += parts[q].length;
      }
      return new Response(out, {
        status: 200,
        headers: {
          "content-type": meta.type || "application/octet-stream",
          "content-length": String(out.length),
        },
      });
    }

    return jsonResponse({ ok: false, error: "bad_op" }, 400);
  }

  // ------------------------------------------------------------------
  // 群组接口
  // ------------------------------------------------------------------
  async handleRegistry(request, url) {
    var body = {};
    if (request.method === "POST") {
      try {
        body = (await request.json()) || {};
      } catch (e) {
        body = {};
      }
    }

    // 供同一 Worker 内的 Hub 查询：这个聊天室的群主是谁
    if (url.pathname === "/internal/room") {
      var rid = String(body.roomId || "");
      if (!rid) return jsonResponse({ ok: false, error: "no_room" }, 404);

      if (rid.indexOf("dm") === 0) {
        var dmRec = await this.state.storage.get("dmroom:" + rid);
        if (!dmRec) return jsonResponse({ ok: false, error: "no_room" }, 404);
        return jsonResponse({
          ok: true,
          kind: "dm",
          room: { id: dmRec.id, name: "", ownerName: "", ownerId: "", members: [dmRec.a, dmRec.b] },
        });
      }

      var allRooms = await this.registryRooms();
      var found = null;
      for (var ri = 0; ri < allRooms.length; ri++) {
        if (allRooms[ri].id === rid) { found = allRooms[ri]; break; }
      }
      if (!found) return jsonResponse({ ok: false, error: "no_room" }, 404);
      return jsonResponse({
        ok: true,
        kind: "group",
        room: {
          id: found.id,
          name: found.name,
          ownerName: found.ownerName || "",
          ownerId: found.ownerId || "",
          members: found.members || [],
        },
      });
    }

    // 认证接口走独立前缀，避免与群组逻辑混在一起
    if (url.pathname === "/api/auth") {
      return this.handleAuth(body);
    }

    // 好友列表 / 关注 / 取消关注
    if (url.pathname === "/api/friends") {
      return this.handleFriends(body);
    }

    // 私聊会话
    if (url.pathname === "/api/dm") {
      return this.handleDm(body);
    }

    // 批量建号
    if (url.pathname === "/api/bulk") {
      return this.handleBulk(body);
    }

    var action = String(body.action || url.searchParams.get("action") || "list");
    var viewer = await this.sessionUser(body.token);
    if (!viewer) {
      return jsonResponse({ ok: false, error: "请先登录" }, 401);
    }

    if (action === "list") {
      var rooms = await this.registryRooms();
      var wantAll = String(body.all || "") === "1" && viewer.isAdmin;
      var visible = rooms.filter(function (room) {
        if (wantAll) return true;
        if (!isPrivate(room)) return true;
        if (room.ownerId === viewer.id) return true;
        return Array.isArray(room.members) && room.members.indexOf(viewer.id) >= 0;
      });
      return jsonResponse({
        ok: true,
        isAdmin: !!viewer.isAdmin,
        rooms: visible.map(function (room) {
          return roomView(room, viewer, wantAll);
        }),
      });
    }

    // 加入群组用的清单：公共 / 需要密码的私有 / 已暂停加入
    if (action === "discover") {
      var allRooms = await this.registryRooms();
      var pub = [], priv = [], shut = [];
      for (var di = 0; di < allRooms.length; di++) {
        var dr = allRooms[di];
        if (dr.builtin) continue;
        var dMember = (dr.members || []).indexOf(viewer.id) >= 0;
        var dJoined = dr.ownerId === viewer.id || dMember;
        var item = {
          id: dr.id,
          name: dr.name,
          icon: dr.icon || "chat",
          ownerName: dr.ownerName || "",
          locked: !!dr.hash,
          count: (dr.members || []).length,
          joined: dJoined,
          mine: dr.ownerId === viewer.id
        };
        if (dr.closed && !dJoined) shut.push(item);
        else if (isPrivate(dr)) priv.push(item);
        else pub.push(item);
      }
      return jsonResponse({ ok: true, public: pub, private: priv, closed: shut });
    }

    // 加入私人群（首次加入需要密码）
    if (action === "join") {
      var joinRooms = await this.registryRooms();
      var target = joinRooms.find(function (room) {
        return room.id === body.id;
      });
      if (!target) return jsonResponse({ ok: false, error: "群组不存在" }, 404);
      if (!isPrivate(target)) {
        return jsonResponse({ ok: true, room: roomView(target, viewer) });
      }
      var memberIndex = joinRooms.indexOf(target);
      var isMember = (target.members || []).indexOf(viewer.id) >= 0;
      if (target.closed && target.ownerId !== viewer.id && !isMember) {
        return jsonResponse({ ok: false, error: "该群组已暂停加入" }, 403);
      }
      if (target.ownerId !== viewer.id && !isMember) {
        if (target.hash) {
          var joinPass = String(body.password || "");
          if (!joinPass) return jsonResponse({ ok: false, error: "请输入群组密码" }, 400);
          var joinHash = await hashPassword(target.salt, joinPass, target.iterations);
          if (joinHash !== target.hash) {
            return jsonResponse({ ok: false, error: "群组密码不正确" }, 403);
          }
        }
        target.members = target.members || [];
        target.members.push(viewer.id);
        joinRooms[memberIndex] = target;
        await this.state.storage.put("rooms", joinRooms);
      }
      return jsonResponse({ ok: true, room: roomView(target, viewer) });
    }

    if (action === "create") {
      var name = String(body.name || "").trim().slice(0, 16);
      if (!name) return jsonResponse({ ok: false, error: "请输入群组名称" }, 400);
      var visibility = body.visibility === "public" ? "public" : "private";
      if (visibility === "public" && !viewer.isAdmin) {
        return jsonResponse({ ok: false, error: "只有管理员可以创建公共群组" }, 403);
      }
      // 公共群组不要密码，私人群组靠密码保护
      var groupPassword = String(body.password || "");
      if (visibility === "private" && groupPassword.length < 4) {
        return jsonResponse({ ok: false, error: "私人群组必须设置至少 4 位密码" }, 400);
      }
      var icon = ICON_RE.test(String(body.icon || "")) ? String(body.icon) : "chat";
      var list = await this.registryRooms();
      if (!viewer.isAdmin) {
        var owned = list.filter(function (room) {
          return room.ownerId === viewer.id;
        }).length;
        if (owned >= 20) {
          return jsonResponse({ ok: false, error: "最多创建 20 个群组" }, 400);
        }
      }
      var salt = groupPassword ? makeSalt() : "";
      var newRoom = {
        id: "g" + Date.now().toString(36) + Math.random().toString(36).slice(2, 5),
        name: name,
        icon: icon,
        group: visibility === "public" ? "公共频道" : "我的群组",
        visibility: visibility,
        builtin: false,
        ownerId: viewer.id,
        ownerName: viewer.nickname || viewer.username,
        closed: false,
        salt: salt,
        hash: groupPassword ? await hashPassword(salt, groupPassword, PBKDF2_ITERATIONS) : "",
        iterations: groupPassword ? PBKDF2_ITERATIONS : 0,
        members: [],
        createdAt: Date.now(),
      };
      list.push(newRoom);
      await this.state.storage.put("rooms", list);
      return jsonResponse({ ok: true, room: roomView(newRoom, viewer) });
    }

    if (action === "update") {
      var rooms3 = await this.registryRooms();
      var index = rooms3.findIndex(function (room) {
        return room.id === body.id;
      });
      if (index < 0) return jsonResponse({ ok: false, error: "群组不存在" }, 404);
      var record = rooms3[index];
      var isOwner = !record.builtin && record.ownerId === viewer.id;
      if (!viewer.isAdmin && !isOwner) {
        return jsonResponse({ ok: false, error: "需要管理员权限" }, 403);
      }
      if (typeof body.name === "string") {
        var nextName = body.name.trim().slice(0, 16);
        if (nextName) record.name = nextName;
      }
      if (typeof body.icon === "string" && ICON_RE.test(body.icon)) {
        record.icon = body.icon;
      }
      if (typeof body.closed === "boolean") {
        record.closed = body.closed;
      }
      if (body.clearPassword) {
        if (isPrivate(record)) {
          return jsonResponse({ ok: false, error: "私人群组必须保留密码" }, 400);
        }
        record.salt = "";
        record.hash = "";
        record.iterations = 0;
      } else if (typeof body.password === "string" && body.password) {
        if (body.password.length < 4) {
          return jsonResponse({ ok: false, error: "群组密码至少 4 位" }, 400);
        }
        record.salt = makeSalt();
        record.hash = await hashPassword(record.salt, body.password, PBKDF2_ITERATIONS);
        record.iterations = PBKDF2_ITERATIONS;
      }
      rooms3[index] = record;
      await this.state.storage.put("rooms", rooms3);
      return jsonResponse({ ok: true, room: roomView(record, viewer) });
    }

    if (action === "delete") {
      var rooms4 = await this.registryRooms();
      var targetIndex = rooms4.findIndex(function (room) {
        return room.id === body.id;
      });
      if (targetIndex < 0) return jsonResponse({ ok: false, error: "群组不存在" }, 404);
      var victim = rooms4[targetIndex];
      var canDelete = viewer.isAdmin || (!victim.builtin && victim.ownerId === viewer.id);
      if (!canDelete) {
        return jsonResponse({ ok: false, error: "没有权限删除该群组" }, 403);
      }
      rooms4.splice(targetIndex, 1);
      await this.state.storage.put("rooms", rooms4);
      await this.registryWipeRoom(victim.id);
      return jsonResponse({ ok: true, id: victim.id });
    }

    return jsonResponse({ ok: false, error: "未知操作" }, 400);
  }

  // ------------------------------------------------------------------
  // 房间本身
  // ------------------------------------------------------------------
  async getInfo() {
    var messages = (await this.state.storage.get("messages")) || [];
    var last = messages.length ? messages[messages.length - 1] : null;
    return {
      room: this.room,
      online: this.onlineCount(),
      total: messages.length,
      last: last
        ? {
            messageId: last.messageId,
            id: last.id,
            name: last.name,
            text: last.text,
            attachments: Array.isArray(last.attachments) ? last.attachments.length : 0,
            timestamp: last.timestamp,
            isRetracted: last.isRetracted,
          }
        : null,
    };
  }

  onlineCount() {
    var ids = new Set();
    this.sessions.forEach(function (s) {
      if (s.identified && s.id) ids.add(s.id);
    });
    return ids.size;
  }

  async loadAvatars(ids) {
    var map = {};
    var unique = Array.from(new Set(ids.filter(Boolean)));
    if (!unique.length) return map;
    var keys = unique.map(function (id) {
      return "avatar:" + id;
    });
    var result = await this.state.storage.get(keys);
    if (result && typeof result.forEach === "function") {
      result.forEach(function (value, key) {
        if (value) map[String(key).slice(7)] = value;
      });
    }
    return map;
  }

  async handleSession(ws, preview, identity) {
    ws.accept();

    // 预览连接：只用于左侧会话列表的摘要与未读数，不算成员、不广播加入/离开
    if (preview) {
      var info = await this.getInfo();
      try {
        ws.send(JSON.stringify({ type: "preview", room: this.room, info: info }));
      } catch (e) {}
      this.previews.push(ws);
      var cleanup = () => {
        this.previews = this.previews.filter(function (item) {
          return item !== ws;
        });
      };
      ws.addEventListener("close", cleanup);
      ws.addEventListener("error", cleanup);
      return;
    }

    var session = {
      ws: ws,
      quit: false,
      identified: false,
      id: identity ? identity.id : "",
      name: identity ? identity.name : "",
      avatar: identity ? identity.avatar : "",
    };
    if (identity && identity.id) session.identified = true;
    this.sessions.push(session);

    var history = (await this.state.storage.get("messages")) || [];
    var avatars = await this.loadAvatars(
      history.map(function (m) {
        return m.id;
      })
    );
    ws.send(
      JSON.stringify({
        type: "history",
        room: this.room,
        messages: history,
        avatars: avatars,
        online: this.onlineCount(),
      })
    );

    if (session.identified) {
      await this.state.storage.put("avatar:" + session.id, {
        name: session.name,
        avatar: session.avatar,
      });
      ws.send(
        JSON.stringify({
          type: "identity",
          id: session.id,
          name: session.name,
          avatar: session.avatar,
          room: this.room,
        })
      );
      ws.send(JSON.stringify({ type: "info", message: "欢迎你, " + session.name + "!" }));
    }

    await this.updateAndBroadcastStatus();

    ws.addEventListener("message", async (msg) => {
      try {
        if (session.quit) return;

        var data = JSON.parse(msg.data);

        // 身份以服务端校验过的为准，这里只允许改昵称与头像，不能换 id
        if (data.type === "identity") {
          if (!identity || !identity.id) {
            ws.send(JSON.stringify({ type: "error", message: "身份校验失败，请重新登录。" }));
            return;
          }
          session.name = String(data.name || session.name).slice(0, 20);
          session.avatar = sanitizeAvatar(data.avatar);
          session.identified = true;
          await this.state.storage.put("avatar:" + session.id, {
            name: session.name,
            avatar: session.avatar,
          });
          this.broadcast({
            type: "peer",
            user: { id: session.id, name: session.name, avatar: session.avatar },
          });
          ws.send(
            JSON.stringify({
              type: "identity",
              id: session.id,
              name: session.name,
              avatar: session.avatar,
              room: this.room,
            })
          );
          await this.updateAndBroadcastStatus();
          return;
        }

        if (!session.identified) {
          ws.send(JSON.stringify({ type: "error", message: "请先登录再发送消息！" }));
          return;
        }

        if (data.type === "typing") {
          this.broadcast({ type: "typing", name: session.name, id: session.id }, session.id);
          return;
        }

        if (data.type === "retract") {
          var messageId = data.messageId;
          var currentHistory = (await this.state.storage.get("messages")) || [];
          var messageIndex = currentHistory.findIndex(function (m) {
            return m.messageId === messageId;
          });

          if (messageIndex > -1) {
            var messageToRetract = currentHistory[messageIndex];
            if (
              messageToRetract.id === session.id &&
              Date.now() - messageToRetract.timestamp < 120000
            ) {
              currentHistory[messageIndex].text = "此消息已被撤回";
              currentHistory[messageIndex].attachments = [];
              currentHistory[messageIndex].isRetracted = true;
              await this.state.storage.put("messages", currentHistory);
              this.broadcast({ type: "retract", messageId: messageId });
              this.pushPreview(currentHistory[messageIndex]);
            } else {
              ws.send(JSON.stringify({ type: "error", message: "无法撤回此消息（超时或权限不足）。" }));
            }
          }
          return;
        }

        if (data.type === "clear") {
          // 清空当前房间的全部聊天记录（对所有人生效）
          await this.state.storage.put("messages", []);
          this.broadcast({ type: "cleared", room: this.room });
          await this.updateAndBroadcastStatus();
          this.clearPreview();
          return;
        }

        if (data.type === "chat") {
          var text = String(data.text == null ? "" : data.text).trim();
          var attsIn = Array.isArray(data.attachments) ? data.attachments : [];
          var attachments = [];
          for (var ai = 0; ai < attsIn.length && attachments.length < MAX_ATTACHMENTS; ai++) {
            var a = attsIn[ai];
            if (!a || !ATT_KEY_RE.test(String(a.key || ""))) continue;
            attachments.push({
              key: String(a.key),
              name: String(a.name || "file").slice(0, 120),
              size: Math.max(0, parseInt(a.size, 10) || 0),
              type: String(a.type || mimeFromKey(String(a.key))).slice(0, 80),
            });
          }
          if (!text && !attachments.length) return;
          if (text.length > MAX_TEXT_LENGTH) {
            ws.send(JSON.stringify({ type: "error", message: "消息过长，请精简后再发送。" }));
            return;
          }

          // 私聊配额：一条未被回复的消息之后必须先等对方说一句
          if (this.room.indexOf("dm") === 0) {
            var dmHist = (await this.state.storage.get("messages")) || [];
            var dmLast = dmHist[dmHist.length - 1];
            if (dmLast && dmLast.id === session.id) {
              ws.send(
                JSON.stringify({
                  type: "error",
                  message: "对方还没回复，等对方说一句才能继续发。",
                })
              );
              return;
            }
          }

          var now = Date.now();
          var last = this.lastTimestamps.get(ws) || 0;
          if (now - last < 500) {
            ws.send(JSON.stringify({ type: "error", message: "你说话太快了！" }));
            return;
          }
          this.lastTimestamps.set(ws, now);

          var today = new Date().toISOString().split("T")[0];
          var lastWriteDate = (await this.state.storage.get("lastWriteDate")) || today;
          var dailyWrites = (await this.state.storage.get("dailyWrites")) || 0;
          if (today !== lastWriteDate) {
            dailyWrites = 0;
            await this.state.storage.put("lastWriteDate", today);
          }
          if (dailyWrites >= 100000) {
            ws.send(JSON.stringify({ type: "error", message: "今天的话题已聊完，明天再来吧！" }));
            return;
          }

          var message = {
            messageId: crypto.randomUUID(),
            id: session.id,
            name: session.name,
            text: text,
            attachments: attachments,
            timestamp: now,
            isRetracted: false,
          };

          var currentHistory2 = (await this.state.storage.get("messages")) || [];
          currentHistory2.push(message);
          while (currentHistory2.length > HISTORY_LIMIT) {
            currentHistory2.shift();
          }

          await this.state.storage.transaction(async (txn) => {
            await txn.put("messages", currentHistory2);
            await txn.put("dailyWrites", dailyWrites + 1);
          });

          this.broadcast({ type: "message", ...message, avatar: session.avatar });
          this.pushPreview(message);
          await this.updateAndBroadcastStatus();
        }
      } catch (e) {
        // 忽略单条消息的异常，避免整个连接失效
      }
    });

    const closeOrErrorHandler = __name(() => {
      if (!session.quit) {
        session.quit = true;
        this.sessions = this.sessions.filter(function (s) {
          return s !== session;
        });
        this.lastTimestamps.delete(ws);
        if (session.identified) {
          this.broadcast({ type: "info", message: session.name + " 离开了。" });
          this.updateAndBroadcastStatus();
        }
      }
    }, "closeOrErrorHandler");

    ws.addEventListener("close", closeOrErrorHandler);
    ws.addEventListener("error", closeOrErrorHandler);
  }

  broadcast(message, excludeId = null) {
    var preparedMessage = JSON.stringify(message);
    this.sessions = this.sessions.filter(function (session) {
      if (!session.identified) return true;
      if (excludeId && session.id === excludeId) return true;
      try {
        session.ws.send(preparedMessage);
        return true;
      } catch (err) {
        session.quit = true;
        return false;
      }
    });
  }

  pushPreview(message) {
    var payload = JSON.stringify({
      type: "preview-update",
      room: this.room,
      message: message,
    });
    this.previews = this.previews.filter(function (ws) {
      try {
        ws.send(payload);
        return true;
      } catch (err) {
        return false;
      }
    });
  }

  clearPreview() {
    var payload = JSON.stringify({ type: "preview-cleared", room: this.room });
    this.previews = this.previews.filter(function (ws) {
      try {
        ws.send(payload);
        return true;
      } catch (err) {
        return false;
      }
    });
  }

  async updateAndBroadcastStatus() {
    var today = new Date().toISOString().split("T")[0];
    var lastWriteDate = (await this.state.storage.get("lastWriteDate")) || today;
    var dailyWrites = (await this.state.storage.get("dailyWrites")) || 0;
    if (today !== lastWriteDate) {
      dailyWrites = 0;
    }
    var remaining = 100000 - dailyWrites;
    var onlineCount = this.onlineCount();
    var statusMessage = JSON.stringify({
      type: "status",
      online: onlineCount,
      remaining: remaining > 0 ? remaining : 0,
    });
    this.sessions.forEach(function (session) {
      try {
        if (!session.quit) session.ws.send(statusMessage);
      } catch (err) {
        session.quit = true;
      }
    });
    this.sessions = this.sessions.filter(function (s) {
      return !s.quit;
    });
  }
};
__name(ChatRoom, "ChatRoom");

// 身份头：Worker 校验令牌后写入，浏览器无法伪造
function encodeIdentity(user) {
  var json = JSON.stringify({ id: user.id, name: user.nickname || user.username, avatar: user.avatar || "" });
  try {
    return btoa(unescape(encodeURIComponent(json)));
  } catch (e) {
    return "";
  }
}

function readIdentityHeader(request) {
  var raw = request.headers.get("x-zchat-user") || "";
  if (!raw) return null;
  try {
    var json = decodeURIComponent(escape(atob(raw)));
    var parsed = JSON.parse(json);
    if (!parsed || !parsed.id) return null;
    return { id: String(parsed.id).slice(0, 64), name: String(parsed.name || "").slice(0, 20), avatar: sanitizeAvatar(parsed.avatar) };
  } catch (e) {
    return null;
  }
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    nickname: user.nickname,
    avatar: user.avatar || "",
    isAdmin: !!user.isAdmin,
    createdAt: user.createdAt || 0,
  };
}

var src_default = {
  async fetch(request, env) {
    try {
      var url = new URL(request.url);
      var registryId = env.CHAT_ROOM.idFromName(REGISTRY_NAME);

      // WebSocket：先用会话令牌换取身份，校验不过直接拒绝
      if (request.headers.get("Upgrade") === "websocket") {
        var wsToken = url.searchParams.get("token") || "";
        var verifyRes = await env.CHAT_ROOM.get(registryId).fetch(
          new Request("https://registry.local/api/auth", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ action: "verify-session", token: wsToken }),
          })
        );
        var verified = await verifyRes.json();
        if (!verified || !verified.ok || !verified.user) {
          return new Response("未登录或登录已失效", { status: 401 });
        }
        var roomId = sanitizeRoomId(url.searchParams.get("room"));

        // 私聊房间：只有会话双方能连
        if (roomId.indexOf("dm") === 0) {
          var dmCheck = await env.CHAT_ROOM.get(registryId).fetch(
            new Request("https://registry.local/api/dm", {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ action: "check", roomId: roomId, token: wsToken }),
            })
          );
          var dmOk = await dmCheck.json();
          if (!dmOk || !dmOk.ok) return new Response("无权进入这个会话", { status: 403 });
        }

        var roomStub = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(roomStoreName(roomId)));
        // 用 new Request(request) 克隆，保留 WebSocket 升级语义，再附加身份头
        var wsHeaders = new Headers(request.headers);
        wsHeaders.set("x-zchat-user", encodeIdentity(verified.user));
        var forwarded = new Request(request, { headers: wsHeaders });
        return roomStub.fetch(forwarded);
      }

      if (url.pathname === "/api/auth") {
        if (request.method !== "POST") {
          return jsonResponse({ ok: false, error: "请求方式不正确" }, 405);
        }
        var authBody = {};
        try {
          authBody = (await request.json()) || {};
        } catch (e) {
          authBody = {};
        }
        return env.CHAT_ROOM.get(registryId).fetch(
          new Request("https://registry.local/api/auth", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(authBody),
          })
        );
      }

      // 附件上传：multipart/form-data，file 为文件本体，token 可放表单或查询串
      if (url.pathname === "/api/upload") {
        if (request.method !== "POST") {
          return jsonResponse({ ok: false, error: "请求方式不正确" }, 405);
        }
        var upForm;
        try {
          upForm = await request.formData();
        } catch (e) {
          return jsonResponse({ ok: false, error: "上传格式不正确" }, 400);
        }
        var upToken =
          url.searchParams.get("token") ||
          String((request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "")) ||
          String(upForm.get("token") || "");
        var upWho = await verifyChatToken(env, upToken);
        if (!upWho) return jsonResponse({ ok: false, error: "请先登录" }, 401);
        var upFile = upForm.get("file");
        return await handleUpload(env, upFile);
      }

      // 附件读取：/f/att/YYYYMM/<随机>.<扩展名>
      if (url.pathname.indexOf("/f/") === 0) {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return new Response("Method not allowed", { status: 405 });
        }
        return await handleFileFetch(env, url);
      }

      if (url.pathname === "/api/info") {
        var infoRoom = sanitizeRoomId(url.searchParams.get("room"));
        var stubInfo = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(roomStoreName(infoRoom)));
        var res = await stubInfo.fetch(new Request("https://room.local/?room=" + infoRoom));
        return new Response(await res.text(), {
          headers: { "content-type": "application/json;charset=UTF-8" },
        });
      }

      // 群组注册表：列表 / 搜索 / 加入 / 创建 / 改名 / 改密码 / 删除
      if (url.pathname === "/api/rooms") {
        var init = { method: request.method, headers: { "content-type": "application/json" } };
        if (request.method === "POST") {
          var raw = await request.text();
          init.body = raw || "{}";
        }
        return env.CHAT_ROOM.get(registryId).fetch(
          new Request("https://registry.local/api/rooms", init)
        );
      }

      // 好友：列表 / 关注 / 取消关注
      if (url.pathname === "/api/friends") {
        if (request.method !== "POST") {
          return jsonResponse({ ok: false, error: "请求方式不正确" }, 405);
        }
        var friendBody = {};
        try {
          friendBody = (await request.json()) || {};
        } catch (e) {
          friendBody = {};
        }
        return env.CHAT_ROOM.get(registryId).fetch(
          new Request("https://registry.local/api/friends", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(friendBody),
          })
        );
      }

      // 批量创建协作者账号（自动加入创建者的私人群）
      if (url.pathname === "/api/bulk") {
        if (request.method !== "POST") {
          return jsonResponse({ ok: false, error: "请求方式不正确" }, 405);
        }
        var bulkBody = {};
        try {
          bulkBody = (await request.json()) || {};
        } catch (e) {
          bulkBody = {};
        }
        return env.CHAT_ROOM.get(registryId).fetch(
          new Request("https://registry.local/api/bulk", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(bulkBody),
          })
        );
      }

      // 私聊：开启会话 / 列表
      if (url.pathname === "/api/dm") {
        if (request.method !== "POST") {
          return jsonResponse({ ok: false, error: "请求方式不正确" }, 405);
        }
        var dmBody = {};
        try {
          dmBody = (await request.json()) || {};
        } catch (e) {
          dmBody = {};
        }
        return env.CHAT_ROOM.get(registryId).fetch(
          new Request("https://registry.local/api/dm", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(dmBody),
          })
        );
      }

      // 管理员删除单条消息：先在这里校验令牌，再把身份转发给房间
      if (url.pathname === "/api/message/delete") {
        if (request.method !== "POST") {
          return jsonResponse({ ok: false, error: "请求方式不正确" }, 405);
        }
        var delBody = {};
        try {
          delBody = (await request.json()) || {};
        } catch (e) {
          delBody = {};
        }
        var delRoom = sanitizeRoomId(delBody.room);
        var delMessageId = String(delBody.messageId || "").trim().slice(0, 80);
        var delToken = String(delBody.token || "").trim();
        if (!delMessageId) return jsonResponse({ ok: false, error: "缺少消息标识" }, 400);
        if (!delToken) return jsonResponse({ ok: false, error: "请先登录" }, 401);

        var delVerify = await env.CHAT_ROOM.get(registryId).fetch(
          new Request("https://registry.local/api/auth", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ action: "verify-session", token: delToken }),
          })
        );
        var delWho = await delVerify.json();
        if (!delWho || !delWho.ok || !delWho.user) {
          return jsonResponse({ ok: false, error: "登录状态已失效，请重新登录" }, 401);
        }
        if (!delWho.user.isAdmin) {
          return jsonResponse({ ok: false, error: "需要管理员权限" }, 403);
        }

        var roomStub = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName(roomStoreName(delRoom)));
        var delHeaders = new Headers();
        delHeaders.set("x-zchat-admin", "1");
        var delRes = await roomStub.fetch(
          new Request(
            "https://room.local/?delete=" + encodeURIComponent(delMessageId),
            { headers: delHeaders }
          )
        );
        return new Response(await delRes.text(), {
          headers: { "content-type": "application/json;charset=UTF-8" },
        });
      }

      return new Response(HTML, {
        headers: {
          "Content-Type": "text/html;charset=UTF-8",
          // 页面本身不缓存，改名/改版后刷新即可看到，不用等 CDN
          "Cache-Control": "no-store, must-revalidate",
          "X-ZCD-Build": BUILD,
        },
      });
    } catch (e) {
      return new Response(e.message);
    }
  },
};

var HTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<script>
/* 启动哨兵：任何脚本错误立刻画在页面顶部，不用开控制台 */
window.__ZCD_BUILD='${BUILD}';
(function(){
  function paint(msg,color){
    try{
      var d=document.getElementById('zcd-fatal');
      if(!d){
        d=document.createElement('div');
        d.id='zcd-fatal';
        d.style.cssText='position:fixed;left:0;right:0;top:0;z-index:2147483647;background:'+color+';color:#fff;font:13px/1.55 -apple-system,BlinkMacSystemFont,sans-serif;padding:12px 14px;white-space:pre-wrap;word-break:break-word;max-height:50vh;overflow:auto;-webkit-user-select:text;user-select:text';
        (document.body||document.documentElement).appendChild(d);
      }
      d.textContent='zchat&draw 启动失败 (build '+window.__ZCD_BUILD+')\\n\\n'+msg;
    }catch(e){}
  }
  window.__zcdFatal=paint;
  /* randomUUID 在 iOS 15.4 以下不存在，这里给一个永远能用的替代 */
  window.__zcdUid=function(n){
    var s='';
    try{ if(window.crypto&&typeof crypto.randomUUID==='function') s=crypto.randomUUID().replace(/-/g,''); }catch(e){}
    if(!s){
      try{
        var a=new Uint8Array(16); crypto.getRandomValues(a);
        for(var i=0;i<a.length;i++){ s+=('0'+a[i].toString(16)).slice(-2); }
      }catch(e2){ s=String(Math.random()).slice(2)+String(Date.now()); }
    }
    return n?s.slice(0,n):s;
  };
  window.addEventListener('error',function(e){
    if(e&&e.target&&e.target!==window&&e.target.tagName){return;}
    paint('脚本错误: '+((e&&e.message)||'unknown')+'  @'+(e&&e.lineno||0)+':'+(e&&e.colno||0),'#c0392b');
  },true);
  window.addEventListener('unhandledrejection',function(e){
    var r=e&&e.reason;
    paint('Promise 未处理: '+((r&&(r.message||r))||''),'#b9770e');
  });
  window.addEventListener('load',function(){
    setTimeout(function(){
      if(!window.__ZCD_BOOTED){
        paint('主脚本 2.5 秒内没有完成初始化。\\n常见原因：浏览器版本偏旧（iOS/iPadOS 需 15.4 以上），或脚本解析失败。\\n请把这一屏截图给开发者。','#c0392b');
      }
    },2500);
  });
})();
</script>
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>zchat&amp;draw</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%2317171a' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M21 11.5a8.4 8.4 0 0 1-8.5 8.3 9 9 0 0 1-3.4-.6L4 21l1.8-4.4a8 8 0 0 1-1.3-4.6A8.4 8.4 0 0 1 13 3.7 8.4 8.4 0 0 1 21 11.5Z'/%3E%3C/svg%3E">
<style>
:root {
  /* 浅色（默认）：纯黑白灰，不再有蓝调 */
  --page: #f4f4f5;
  --bg: #ffffff;
  --panel: #ffffff;
  --sidebar-bg: #fafafa;
  --line: #e7e7ea;
  --line-strong: #d9d9de;
  --text: #17171a;
  --text-2: #3f3f46;
  --text-3: #52525b;
  --muted: #71717a;
  --hover: #f4f4f6;
  --active: #ebebef;
  --accent: #17171a;
  --accent-dark: #000000;
  --accent-soft: rgba(23, 23, 26, .07);
  --accent-ink: #3f3f46;
  --bubble-mine: #17171a;
  --bubble-theirs: #f1f1f3;
  --danger: #b42318;
  --danger-soft: rgba(180, 35, 24, .08);
  --ok: #15803d;
  --ok-soft: rgba(21, 128, 61, .12);
  --warn: #a16207;
  --icon: #71717a;
  --soft: #f7f7f8;
  --soft2: #fbfbfc;
  --on-accent: #ffffff;
  color-scheme: light;
}
body[data-theme="dark"] {
  /* 深色就是纯黑灰，不带蓝调 */
  --page: #000000;
  --bg: #0b0b0c;
  --panel: #111113;
  --sidebar-bg: #0d0d0f;
  --line: #232327;
  --line-strong: #3a3a40;
  --text: #f2f2f3;
  --text-2: #c9c9cf;
  --text-3: #a1a1a8;
  --muted: #8a8a92;
  --hover: #1a1a1d;
  --active: #26262b;
  --accent: #f2f2f3;
  --accent-dark: #ffffff;
  --accent-soft: rgba(255, 255, 255, .10);
  --accent-ink: #c9c9cf;
  --bubble-mine: #2a2a2e;
  --bubble-theirs: #1c1c20;
  --danger: #f05252;
  --danger-soft: rgba(240, 82, 82, .14);
  --ok: #34d399;
  --ok-soft: rgba(52, 211, 153, .16);
  --warn: #e3b341;
  --icon: #9a9aa2;
  --soft: #17171a;
  --soft2: #131316;
  --on-accent: #0b0b0c;
  color-scheme: dark;
}
/* 深色下强调色是浅色，按钮文字要反过来 */
body[data-theme="dark"] .send-btn,
body[data-theme="dark"] .auth-btn,
body[data-theme="dark"] .primary-btn,
body[data-theme="dark"] .send-btn:hover,
body[data-theme="dark"] .auth-btn:hover,
body[data-theme="dark"] .primary-btn:hover { color: #0b0b0c; }

* { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
html, body { height: 100%; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Segoe UI", Roboto, sans-serif;
  background: var(--page);
  color: var(--text);
  overflow: hidden;
  font-size: 14px;
}
img { display: block; }
button, input, textarea { font-family: inherit; }
::-webkit-scrollbar { width: 8px; height: 8px; }
::-webkit-scrollbar-thumb { background: var(--line-strong); border-radius: 4px; }
::-webkit-scrollbar-thumb:hover { background: var(--line-strong); }
::-webkit-scrollbar-track { background: transparent; }

/* ---------- 线稿图标 ---------- */
.ic { display: inline-flex; align-items: center; justify-content: center; line-height: 1; }
.ic svg { width: 18px; height: 18px; display: block; }
.ic-sm svg { width: 14px; height: 14px; }

/* ---------- 布局 ---------- */
.app { display: flex; height: 100vh; height: 100dvh; width: 100%; background: var(--panel); }
.sidebar {
  width: 286px; flex: 0 0 286px; background: var(--sidebar-bg);
  border-right: 1px solid var(--line); display: flex; flex-direction: column;
  transition: margin-left .26s cubic-bezier(.4,0,.2,1), transform .26s cubic-bezier(.4,0,.2,1);
  z-index: 30;
}
.app.collapsed .sidebar { margin-left: -286px; }
/* 第二侧栏：画板 */
.boardbar {
  width: 286px; flex: 0 0 286px; background: var(--sidebar-bg);
  border-right: 1px solid var(--line); display: flex; flex-direction: column;
  min-height: 0; z-index: 28;
}
.app.boards-collapsed .boardbar { display: none; }
.boardbar-head { flex: none; display: flex; align-items: center; gap: 8px; padding: 16px 10px 10px 16px; }
.boardbar-title { flex: 1 1 auto; font-size: 14px; font-weight: 600; letter-spacing: .2px; }
.side-hide { flex: none; width: 28px; height: 28px; }
.side-hide svg { width: 17px; height: 17px; }
#btn-toggle-boards { display: none; }
.app.boards-collapsed #btn-toggle-boards { display: inline-flex; }
.chat { flex: 1 1 auto; min-width: 0; display: flex; flex-direction: column; background: var(--bg); }

/* ---------- 侧栏 ---------- */
.sidebar-top { display: flex; align-items: center; gap: 8px; padding: 16px 14px 8px; }
.me-card {
  display: flex; align-items: center; gap: 10px; flex: 1 1 auto; min-width: 0;
  padding: 6px; border-radius: 8px; cursor: pointer; transition: background .15s; border: none; background: transparent;
  text-align: left; color: inherit;
}
.me-card:hover { background: var(--hover); }
.me-info { min-width: 0; }
.me-name { font-size: 14px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.me-id { font-size: 11px; color: var(--muted); margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.icon-btn {
  border: none; background: transparent; cursor: pointer; color: var(--icon);
  width: 32px; height: 32px; border-radius: 7px;
  display: inline-flex; align-items: center; justify-content: center; transition: background .15s, color .15s;
}
.icon-btn:hover { background: var(--hover); color: var(--text); }

.search-box { padding: 0 14px 10px; }
.search-wrap { position: relative; }
.search-wrap .ic { position: absolute; left: 9px; top: 50%; transform: translateY(-50%); color: var(--muted); }
.search-wrap input {
  width: 100%; border: 1px solid transparent; background: var(--soft); border-radius: 7px;
  padding: 8px 11px 8px 30px; font-size: 13px; outline: none; color: var(--text);
}
.search-wrap input:focus { border-color: var(--accent); }
.search-wrap input::placeholder { color: var(--muted); }
.search-hit {
  display: flex; align-items: center; gap: 10px; padding: 9px 8px; border-radius: 7px;
  cursor: pointer; color: var(--accent); font-size: 13px; background: var(--accent-soft);
  margin: 2px 0 6px;
}
.search-hit:hover { background: var(--accent-soft); }

.conv-scroll { flex: 1 1 auto; overflow-y: auto; padding: 2px 8px 10px; }
.conv-group {
  font-size: 11px; color: var(--muted); padding: 12px 8px 6px; letter-spacing: .4px;
  display: flex; align-items: center; justify-content: space-between;
}
.conv-item {
  display: flex; align-items: center; gap: 10px; padding: 9px 8px; border-radius: 7px;
  cursor: pointer; transition: background .12s; position: relative;
}
.conv-item:hover { background: var(--hover); }
.conv-item.active { background: var(--active); }
.conv-main { flex: 1 1 auto; min-width: 0; }
.conv-row { display: flex; align-items: center; gap: 6px; }
.conv-name { flex: 1 1 auto; font-size: 14px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.conv-time { font-size: 11px; color: var(--muted); flex-shrink: 0; }
.conv-snippet { flex: 1 1 auto; min-width: 0; font-size: 12px; color: var(--muted); margin-top: 4px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.conv-lock { color: var(--muted); display: inline-flex; align-items: center; flex-shrink: 0; }
.conv-lock svg { width: 12px; height: 12px; }
.badge {
  min-width: 17px; height: 17px; padding: 0 5px; border-radius: 9px; background: var(--danger);
  color: #fff; font-size: 11px; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
}
.sidebar-foot { padding: 10px 14px 14px; border-top: 1px solid var(--line); display: flex; gap: 8px; }
.new-room-btn {
  flex: 1 1 auto; border: 1px dashed var(--line-strong); background: transparent; color: var(--text-3);
  border-radius: 7px; padding: 9px; font-size: 13px; cursor: pointer; transition: all .15s;
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
}
.new-room-btn:hover { border-color: var(--accent); color: var(--accent); background: var(--accent-soft); }
.join-btn {
  border: 1px solid var(--line-strong); background: transparent; color: var(--text-3); border-radius: 7px;
  width: 40px; flex: 0 0 40px; cursor: pointer; display: inline-flex; align-items: center; justify-content: center;
}
.join-btn:hover { border-color: var(--accent); color: var(--accent); background: var(--accent-soft); }
.admin-shortcut {
  border: 1px solid var(--line-strong); background: transparent; color: var(--text-3); border-radius: 7px;
  width: 40px; flex: 0 0 40px; cursor: pointer; display: none; align-items: center; justify-content: center;
}
.admin-shortcut:hover { border-color: var(--accent); color: var(--accent); }

/* ---------- 顶栏 ---------- */
.chat-header {
  height: 58px; flex-shrink: 0; display: flex; align-items: center; gap: 10px;
  padding: 0 16px 0 10px; background: var(--bg); border-bottom: 1px solid var(--line);
}
.chat-title { flex: 1 1 auto; min-width: 0; line-height: 1.25; }
.chat-name { font-size: 15px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.chat-sub { font-size: 11px; color: var(--muted); margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.chat-actions { display: flex; align-items: center; gap: 4px; }

/* ---------- 消息区 ---------- */
.message-scroll { flex: 1 1 auto; overflow-y: auto; padding: 16px 22px 6px; display: flex; flex-direction: column; }
.messages-inner { flex: 0 0 auto; margin-top: auto; }
.day-sep { text-align: center; margin: 16px 0 18px; }
.day-sep span { font-size: 11px; color: var(--text-3); background: var(--line-strong); padding: 2px 9px; border-radius: 5px; }
.msg { display: flex; gap: 10px; margin-bottom: 16px; align-items: flex-start; }
.msg.mine { flex-direction: row-reverse; }
.msg-body { max-width: min(560px, 68%); display: flex; flex-direction: column; align-items: flex-start; }
.msg.mine .msg-body { align-items: flex-end; }
.msg-name { font-size: 11px; color: var(--muted); margin: 0 0 4px 2px; }
.msg-line { display: flex; align-items: center; gap: 6px; }
.msg.mine .msg-line { flex-direction: row-reverse; }
.bubble {
  position: relative; background: var(--bubble-theirs); border-radius: 8px; padding: 9px 12px;
  font-size: 15px; line-height: 1.6; word-break: break-word; white-space: normal;
  color: var(--text);
}
.msg.mine .bubble { background: var(--bubble-mine); color: #fff; }
.bubble::after {
  content: ''; position: absolute; top: 12px; left: -5px; width: 0; height: 0;
  border-top: 5px solid transparent; border-bottom: 5px solid transparent; border-right: 5px solid var(--bubble-theirs);
}
.msg.mine .bubble::after { left: auto; right: -5px; border-right: 0; border-left: 5px solid var(--bubble-mine); }
.bubble p { margin: 0 0 6px; }
.bubble p:last-child { margin-bottom: 0; }
.bubble a { color: var(--accent-ink); }
.bubble code { background: rgba(0,0,0,.28); padding: 1px 5px; border-radius: 4px; font-size: 13px; }
.bubble pre { background: rgba(0,0,0,.32); padding: 9px 11px; border-radius: 6px; overflow-x: auto; }
.bubble.retracted { color: var(--muted); font-style: italic; background: var(--soft); }
.msg.mine .bubble.retracted { background: var(--soft); color: var(--muted); }
.msg.mine .bubble.retracted::after { border-left-color: var(--soft); }
.msg.theirs .bubble.retracted::after { border-right-color: var(--soft); }
.msg-tools {
  display: flex; align-items: center; gap: 2px; opacity: 0; transition: opacity .15s; user-select: none;
}
.msg:hover .msg-tools { opacity: 1; }
.msg-tool {
  border: none; background: transparent; font-size: 11px; color: var(--muted);
  cursor: pointer; padding: 2px 6px; border-radius: 5px; white-space: nowrap;
  display: inline-flex; align-items: center; gap: 3px; line-height: 1.6;
}
.msg-tool svg { width: 12px; height: 12px; }
.msg-tool:hover { background: var(--line-strong); color: var(--text-2); }
.msg-tool.danger:hover { background: var(--danger-soft); color: var(--danger); }
@media (hover: none) { .msg-tools { opacity: .75; } }
.sys-msg { text-align: center; margin: 10px 0; }
.sys-msg span {
  font-size: 11px; color: var(--text-2); background: var(--line-strong);
  padding: 3px 9px; border-radius: 5px; display: inline-block; max-width: 80%;
}
.sys-msg.error span { color: var(--danger); background: var(--danger-soft); }
.typing-line { height: 0; overflow: hidden; font-size: 11px; color: var(--muted); padding: 0 24px; transition: height .15s; }
.typing-line.on { height: 20px; padding-top: 4px; }

/* ---------- 输入区 ---------- */
.composer {
  flex-shrink: 0; border-top: 1px solid var(--line); background: var(--bg);
  padding: 10px 16px 14px; display: flex; align-items: flex-end; gap: 8px; position: relative; flex-wrap: wrap;
}
.composer-tools { display: flex; align-items: center; gap: 2px; padding-bottom: 4px; }
/* 待发送的附件条 */
.attach-tray { flex: 1 0 100%; display: flex; gap: 8px; overflow-x: auto; padding: 0 2px 8px; }
.attach-tray[hidden] { display: none; }
.attach-chip {
  position: relative; flex: none; display: flex; align-items: center; gap: 8px;
  max-width: 210px; padding: 6px 26px 6px 7px; border: 1px solid var(--line);
  border-radius: 10px; background: var(--soft2); font-size: 12px;
}
.attach-chip img { width: 38px; height: 38px; object-fit: cover; border-radius: 7px; flex: none; background: var(--soft); }
.attach-chip .ac-ic {
  width: 38px; height: 38px; border-radius: 7px; flex: none; background: var(--soft);
  display: flex; align-items: center; justify-content: center; color: var(--text-3);
}
.attach-chip .ac-meta { min-width: 0; line-height: 1.35; }
.attach-chip .ac-name { display: block; max-width: 130px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--text-2); }
.attach-chip .ac-size { display: block; font-size: 10.5px; color: var(--muted); }
.attach-chip .ac-del {
  position: absolute; top: 2px; right: 2px; width: 20px; height: 20px; border: 0;
  background: transparent; color: var(--muted); cursor: pointer; font-size: 14px; line-height: 1;
  display: flex; align-items: center; justify-content: center; border-radius: 50%;
}
.attach-chip .ac-del:hover { background: var(--line); color: var(--text); }
/* 消息里的附件 */
.msg-atts { display: flex; flex-direction: column; gap: 6px; margin-top: 6px; max-width: 100%; }
.msg-atts:first-child { margin-top: 0; }
.bubble .msg-atts:first-child { margin-top: 0; }
.bubble:has(.att-img) { padding: 5px; background: var(--soft2); border-color: var(--line); }
.att-img-link { display: block; line-height: 0; border-radius: 8px; overflow: hidden; }
.att-img { display: block; max-width: min(320px, 100%); max-height: 300px; width: auto; height: auto; border-radius: 8px; object-fit: cover; cursor: zoom-in; }
.att-file {
  display: inline-flex; align-items: center; gap: 9px; max-width: min(320px, 100%);
  padding: 8px 11px; border-radius: 9px; border: 1px solid var(--line);
  background: var(--soft2); color: var(--text-2); text-decoration: none;
}
.att-file:hover { border-color: var(--accent); color: var(--text); }
.att-file .af-ic {
  width: 32px; height: 32px; border-radius: 7px; flex: none; background: var(--panel);
  border: 1px solid var(--line); display: flex; align-items: center; justify-content: center; color: var(--text-3);
}
.att-file .af-ic svg { width: 17px; height: 17px; }
.att-file .af-meta { min-width: 0; line-height: 1.35; }
.att-file .af-name { display: block; max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12.5px; font-weight: 500; }
.att-file .af-size { display: block; font-size: 10.5px; color: var(--muted); }
.msg.mine .att-file { background: rgba(255,255,255,.16); border-color: rgba(255,255,255,.25); color: #fff; }
.msg.mine .att-file .af-ic { background: rgba(255,255,255,.18); border-color: transparent; color: #fff; }
.msg.mine .att-file .af-size { color: rgba(255,255,255,.7); }
.msg.mine .bubble:has(.att-img) { background: rgba(255,255,255,.16); border-color: rgba(255,255,255,.25); }
#message-input {
  flex: 1 1 auto; border: 1px solid transparent; outline: none; resize: none; background: var(--soft);
  border-radius: 8px; padding: 10px 12px; font-size: 15px; line-height: 1.5;
  max-height: 132px; min-height: 40px; color: var(--text);
}
#message-input:focus { border-color: var(--accent); }
#message-input::placeholder { color: var(--muted); }
.send-btn {
  border: none; background: var(--accent); color: #fff; border-radius: 8px;
  padding: 0 18px; height: 40px; font-size: 14px; cursor: pointer; transition: background .15s; flex-shrink: 0;
}
.send-btn:hover { background: var(--accent-dark); }
.send-btn:disabled { background: var(--line-strong); color: var(--muted); cursor: default; }
.emoji-picker {
  position: absolute; bottom: 68px; left: 16px; background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; box-shadow: 0 12px 32px rgba(0,0,0,.45); padding: 8px; display: none;
  grid-template-columns: repeat(8, 32px); gap: 4px; z-index: 40;
}
.emoji-picker.visible { display: grid; }
.emoji-picker span { cursor: pointer; font-size: 19px; text-align: center; line-height: 32px; border-radius: 5px; }
.emoji-picker span:hover { background: var(--hover); }

/* ---------- 头像 ---------- */
.av { border-radius: 7px; overflow: hidden; flex-shrink: 0; display: flex; align-items: center; justify-content: center; user-select: none; font-weight: 600; }
.av img { width: 100%; height: 100%; object-fit: cover; }
.av-40 { width: 40px; height: 40px; font-size: 16px; }
.av-36 { width: 36px; height: 36px; font-size: 15px; }
.av-44 { width: 44px; height: 44px; font-size: 17px; }
.av-42 { width: 42px; height: 42px; font-size: 17px; }
.av-64 { width: 64px; height: 64px; font-size: 24px; border-radius: 10px; }
.av-letter { color: #fff; }
.av-emoji { background: var(--soft); }
.av-pick { width: 34px; height: 34px; border-radius: 8px; cursor: pointer; border: 2px solid transparent; background: var(--soft); color: var(--muted); }
.av-pick svg { width: 70%; height: 70%; }
.av-pick.sel { border-color: var(--accent); background: var(--accent-soft); color: var(--accent-ink); }
.room-av { background: var(--soft); color: var(--accent-ink); border-radius: 9px; }
.room-av svg { width: 56%; height: 56%; }

/* ---------- 登录层 ---------- */
.auth-layer {
  position: fixed; inset: 0; z-index: 100; display: flex; align-items: stretch; justify-content: center;
  background: var(--bg);
  padding: 0; overflow-y: auto;
}
/* 左右分屏：左边介绍，右边填信息 */
.auth-split {
  display: grid; grid-template-columns: 1fr 1fr;
  width: 100%; height: 100dvh; min-height: 100vh; border-radius: 0; overflow: hidden;
  background: var(--panel); border: 0; box-shadow: none;
}
.auth-intro {
  position: relative; overflow: hidden; color: #f4f4f5;
  background: #17171a;
  background-image:
    radial-gradient(520px 340px at 15% 0%, rgba(255,255,255,.10), transparent 70%),
    radial-gradient(circle at 1px 1px, rgba(255,255,255,.075) 1px, transparent 0);
  background-size: auto, 22px 22px;
  padding: clamp(28px, 4.5vw, 60px) clamp(28px, 6vw, 88px);
  display: flex; flex-direction: column; justify-content: center;
  min-height: 100%; height: 100%;
}
.ai-brand, .ai-head, .ai-desc, .ai-list, .ai-foot { width: 100%; max-width: 480px; }
body[data-theme="dark"] .auth-intro { background-color: #101012; border-right: 1px solid var(--line); }
.ai-brand { display: flex; align-items: center; gap: 12px; margin-bottom: 34px; }
.ai-brand .auth-logo { margin: 0; width: 44px; height: 44px; border-radius: 13px; box-shadow: none; background: #f4f4f5; color: #17171a; }
.ai-brand .auth-logo svg { width: 22px; height: 22px; }
.ai-name { font-size: 17px; font-weight: 600; letter-spacing: .4px; color: #fff; }
.ai-tag { font-size: 11.5px; color: rgba(255,255,255,.55); margin-top: 2px; }
.ai-head { font-size: clamp(28px, 3vw, 42px); line-height: 1.22; letter-spacing: -.5px; font-weight: 700; margin: 0 0 14px; color: #fff; }
.ai-desc { font-size: 13.5px; line-height: 1.75; color: rgba(255,255,255,.68); margin: 0 0 26px; max-width: 30em; }
.ai-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 16px; }
.ai-list li { display: flex; gap: 12px; align-items: flex-start; }
.ai-list b {
  flex: none; width: 46px; text-align: center; font-size: 11px; font-weight: 600;
  padding: 4px 0; border-radius: 6px; background: rgba(255,255,255,.12); color: #fff;
}
.ai-list span { font-size: 12.5px; line-height: 1.65; color: rgba(255,255,255,.66); }
.ai-foot { margin-top: 0; padding-top: 34px; font-size: 10.5px; letter-spacing: .06em; color: rgba(255,255,255,.32); }
.auth-card {
  width: 372px; max-width: 100%; background: var(--panel); border: 1px solid var(--line);
  border-radius: 16px; box-shadow: 0 24px 64px rgba(0,0,0,.5); padding: 32px 30px 26px;
  animation: pop .28s cubic-bezier(.2,.9,.3,1.1);
}
.auth-split .auth-card {
  width: auto; border: 0; border-radius: 0; box-shadow: none;
  padding: clamp(26px, 4vh, 46px) max(28px, calc((100% - 420px) / 2));
  display: flex; flex-direction: column; justify-content: center; animation: none;
}
.auth-split .auth-card.mode-register {
  padding-left: max(28px, calc((100% - 560px) / 2));
  padding-right: max(28px, calc((100% - 560px) / 2));
}
.auth-split .auth-card .auth-brand { display: none; }
@media (max-width: 860px), (orientation: portrait) and (max-width: 900px) {
  .auth-split { grid-template-columns: 1fr; width: 100%; height: 100dvh; }
  .auth-intro { display: none; }
  .auth-split .auth-card .auth-brand { display: block; }
  .auth-split .auth-card,
  .auth-split .auth-card.mode-register {
    padding: clamp(26px, 4vh, 46px) max(24px, calc((100% - 400px) / 2));
  }
}
@keyframes pop { from { opacity: 0; transform: translateY(10px) scale(.98); } to { opacity: 1; transform: none; } }
.auth-brand { text-align: center; margin-bottom: 24px; }
.auth-logo {
  width: 52px; height: 52px; margin: 0 auto 13px; border-radius: 15px;
  background: linear-gradient(145deg, var(--accent), var(--accent-dark)); color: #fff;
  display: flex; align-items: center; justify-content: center;
  box-shadow: 0 10px 22px var(--accent-soft);
}
.auth-logo svg { width: 26px; height: 26px; }
body[data-theme="dark"] .auth-logo { color: #0b0b0c; }
body[data-theme="dark"] .about-logo .auth-logo { color: #0b0b0c; }
.auth-title { font-size: 19px; font-weight: 600; letter-spacing: .5px; }
.auth-sub { font-size: 12px; color: var(--muted); margin-top: 6px; }
.auth-tools { position: absolute; top: 18px; right: 18px; display: flex; gap: 8px; z-index: 5; }
.tool-pill {
  display: inline-flex; align-items: center; justify-content: center; gap: 5px;
  min-width: 38px; height: 34px; padding: 0 11px; border-radius: 999px;
  border: 1px solid var(--line); background: var(--panel); color: var(--text-2);
  font-size: 12.5px; font-weight: 600; cursor: pointer;
}
.tool-pill:hover { background: var(--hover); color: var(--text); }
.tool-pill svg { width: 16px; height: 16px; }
.auth-build { margin-top: 14px; text-align: center; font-size: 10.5px; color: var(--muted); opacity: .85; letter-spacing: .06em; }
.auth-lead { font-size: 12.5px; color: var(--text-3); line-height: 1.7; margin: 0 0 16px; text-align: center; }
.auth-label { display: block; font-size: 12px; color: var(--text-2); margin: 13px 0 6px; }
.auth-input {
  width: 100%; border: 1px solid var(--line-strong); border-radius: 9px; padding: 11px 12px;
  font-size: 14px; outline: none; transition: border-color .15s, box-shadow .15s;
  color: var(--text); background: var(--soft2);
}
.auth-input::placeholder { color: var(--muted); }
.auth-input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
.auth-btn {
  width: 100%; border: none; background: var(--accent); color: #fff; border-radius: 9px;
  padding: 12px; font-size: 15px; cursor: pointer; margin-top: 20px; transition: background .15s;
}
.auth-btn:hover { background: var(--accent-dark); }
.auth-btn:disabled { background: var(--line-strong); color: var(--muted); cursor: default; }
.auth-error { font-size: 12px; color: var(--danger); min-height: 16px; margin-top: 10px; }
.auth-hint { font-size: 11px; color: var(--muted); text-align: center; margin-top: 4px; line-height: 1.7; }
.auth-tip { font-size: 11px; color: var(--muted); line-height: 1.6; margin-top: 6px; }
.auth-tip b { color: var(--accent-ink); font-weight: 600; }
.auth-switch {
  text-align: center; margin-top: 16px; font-size: 12.5px; color: var(--muted);
}
.auth-switch button {
  border: none; background: transparent; color: var(--accent); cursor: pointer;
  font-size: 12.5px; padding: 0 2px; font-weight: 600;
}
.auth-switch button:hover { text-decoration: underline; }
.auth-card.mode-login .reg-only { display: none; }
.auth-card.mode-register .login-only { display: none; }
.avatar-row { display: flex; align-items: center; gap: 12px; margin-top: 4px; flex-wrap: wrap; }
.avatar-upload {
  border: 1px solid var(--line-strong); background: var(--soft2); border-radius: 8px; padding: 7px 12px;
  font-size: 12px; color: var(--text-3); cursor: pointer; transition: all .15s;
  display: inline-flex; align-items: center; gap: 6px;
}
.avatar-upload:hover { border-color: var(--accent); color: var(--accent); }
.avatar-tip { font-size: 11px; color: var(--muted); line-height: 1.6; }
.icon-row { display: flex; flex-wrap: wrap; gap: 6px; }

/* ---------- 设置抽屉 ---------- */
.drawer-mask {
  position: fixed; inset: 0; background: rgba(0,0,0,.62); z-index: 80;
  opacity: 0; pointer-events: none; transition: opacity .25s;
}
.drawer-mask.open { opacity: 1; pointer-events: auto; }
.drawer {
  position: fixed; top: 0; right: 0; height: 100%; width: 372px; max-width: 92vw; background: var(--panel);
  border-left: 1px solid var(--line); box-shadow: -16px 0 44px rgba(0,0,0,.44); z-index: 90;
  display: flex; flex-direction: column;
  transform: translateX(102%); transition: transform .28s cubic-bezier(.4,0,.2,1);
}
.drawer.open { transform: none; }
.drawer-head {
  display: flex; align-items: center; justify-content: space-between; padding: 16px 18px 0;
  font-size: 15px; font-weight: 600; flex-shrink: 0;
}
.drawer-tabs { display: flex; gap: 18px; padding: 12px 18px 0; border-bottom: 1px solid var(--line); flex-shrink: 0; }
.drawer-tab {
  border: none; background: transparent; color: var(--muted); font-size: 13.5px; cursor: pointer;
  padding: 8px 0 10px; border-bottom: 2px solid transparent; margin-bottom: -1px;
}
.drawer-tab.active { color: var(--accent); border-bottom-color: var(--accent); font-weight: 600; }
.drawer-body { padding: 16px 18px 26px; overflow-y: auto; }
.drawer-pane { display: none; }
.drawer-pane.active { display: block; }
.field-label { font-size: 12px; color: var(--text-2); margin: 18px 0 8px; display: flex; align-items: center; gap: 6px; }
.field-label:first-child { margin-top: 0; }
.text-input {
  width: 100%; border: 1px solid var(--line-strong); border-radius: 8px; padding: 9px 11px;
  font-size: 14px; outline: none; color: var(--text); background: var(--soft2);
}
.text-input::placeholder { color: var(--muted); }
.text-input:focus { border-color: var(--accent); }
.text-input:disabled { background: var(--soft); color: var(--muted); }
.primary-btn {
  width: 100%; border: none; background: var(--accent); color: #fff; border-radius: 8px;
  padding: 11px; font-size: 14px; cursor: pointer; margin-top: 22px;
}
.primary-btn:hover { background: var(--accent-dark); }
.ghost-btn {
  border: 1px solid var(--line-strong); background: var(--soft2); border-radius: 8px; padding: 9px 12px;
  font-size: 13px; color: var(--text-2); cursor: pointer; transition: all .15s;
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
}
.ghost-btn:hover { border-color: var(--line-strong); background: var(--soft); }
.ghost-btn.block { display: flex; width: 100%; margin-top: 12px; }
.danger-btn {
  display: flex; width: 100%; align-items: center; justify-content: center; gap: 6px;
  border: 1px solid var(--line-strong); background: var(--danger-soft); color: var(--danger);
  border-radius: 8px; padding: 10px; font-size: 13px; cursor: pointer; margin-top: 10px;
}
.danger-btn:hover { background: var(--danger-soft); }
.switch-row { display: flex; align-items: center; justify-content: space-between; font-size: 13px; color: var(--text-2); }
.switch { position: relative; display: inline-block; width: 44px; height: 24px; flex-shrink: 0; }
.switch input { opacity: 0; width: 0; height: 0; }
.slider {
  position: absolute; cursor: pointer; inset: 0; background: var(--line-strong); transition: .3s; border-radius: 24px;
}
.slider:before {
  position: absolute; content: ""; height: 18px; width: 18px; left: 3px; bottom: 3px;
  background: var(--line-strong); transition: .3s; border-radius: 50%;
}
input:checked + .slider { background: var(--accent); }
input:checked + .slider:before { transform: translateX(20px); background: #fff; }
.tip { font-size: 11px; color: var(--muted); line-height: 1.8; margin-top: 18px; }
.admin-badge {
  display: inline-flex; align-items: center; gap: 4px; font-size: 11px; color: var(--accent-ink);
  background: var(--accent-soft); border-radius: 5px; padding: 2px 6px;
}
.about-block { font-size: 13px; color: var(--text-2); line-height: 1.9; }
.about-block h5 { margin: 20px 0 8px; font-size: 12.5px; color: var(--text-2); font-weight: 600; }
.about-block h5:first-child { margin-top: 0; }
.about-block p { margin: 0 0 8px; }
.about-block ul { margin: 0; padding-left: 18px; }
.about-block li { margin-bottom: 5px; }
.about-logo { display: flex; align-items: center; gap: 12px; margin-bottom: 14px; }
.about-logo .auth-logo { margin: 0; width: 44px; height: 44px; border-radius: 13px; }
.about-logo .auth-logo svg { width: 22px; height: 22px; }
.about-ver { font-size: 11px; color: var(--muted); margin-top: 3px; }

/* ---------- 模态框 ---------- */
.modal-mask {
  position: fixed; inset: 0; background: rgba(0,0,0,.66); z-index: 110;
  display: none; align-items: center; justify-content: center; padding: 20px;
}
.modal-mask.open { display: flex; }
#admin-modal { z-index: 112; }
#join-modal { z-index: 116; }
#room-modal, #pw-modal { z-index: 118; }
.modal {
  width: 368px; max-width: 100%; background: var(--panel); border: 1px solid var(--line);
  border-radius: 14px; padding: 22px; box-shadow: 0 22px 60px rgba(0,0,0,.6);
  animation: pop .24s ease-out; max-height: calc(100dvh - 40px); display: flex; flex-direction: column;
}
.modal.wide { width: 480px; }
.modal h4 { margin: 0 0 6px; font-size: 15px; font-weight: 600; }
.modal p { margin: 0 0 14px; font-size: 12px; color: var(--muted); line-height: 1.65; }
.modal-actions { display: flex; gap: 10px; justify-content: space-between; margin-top: 18px; align-items: center; }
.modal-actions .right { display: flex; gap: 10px; }
.modal-actions .ghost-btn, .modal-actions .primary-btn { width: auto; margin: 0; padding: 8px 18px; }
.modal-actions .danger-btn { width: auto; margin: 0; padding: 8px 14px; }
.modal .auth-label { margin-top: 12px; }
.modal-error { font-size: 12px; color: var(--danger); min-height: 16px; margin-top: 8px; }
.check-row { display: flex; align-items: center; gap: 8px; font-size: 13px; color: var(--text-2); margin-top: 12px; }
.check-row input { width: 16px; height: 16px; accent-color: var(--accent); }

.admin-list { overflow-y: auto; margin: 4px -4px 0; padding: 0 4px; }
.admin-row { display: flex; align-items: center; gap: 10px; padding: 9px 6px; border-radius: 8px; }
.admin-row:hover { background: var(--hover); }
.admin-row-main { flex: 1 1 auto; min-width: 0; }
.admin-row-name { font-size: 13px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.admin-row-meta { font-size: 11px; color: var(--muted); margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.admin-row-actions { display: flex; gap: 2px; flex-shrink: 0; }
.admin-row .icon-btn { width: 28px; height: 28px; }
.admin-row .icon-btn svg { width: 16px; height: 16px; }

/* ---------- 好友面板 ---------- */
#friends-modal { z-index: 114; }
#del-modal { z-index: 118; }
.friend-kill {
  width: 30px; height: 30px; flex: 0 0 30px; border-radius: 7px;
  border: 1px solid var(--line); background: transparent; color: var(--muted);
  display: inline-flex; align-items: center; justify-content: center; cursor: pointer; transition: .16s;
}
.friend-kill svg { width: 14px; height: 14px; }
.friend-kill:hover { color: var(--danger); border-color: var(--danger-soft); background: var(--danger-soft); }
.friend-search {
  display: flex; align-items: center; gap: 8px; height: 36px; padding: 0 10px;
  background: var(--bg); border: 1px solid var(--line); border-radius: 9px; margin-bottom: 10px;
}
.friend-search .ic { color: var(--muted); flex: 0 0 auto; }
.friend-search input { flex: 1 1 auto; min-width: 0; background: transparent; border: 0; outline: 0; color: var(--text); font-size: 13px; }
.friend-search input::placeholder { color: var(--muted); }
.friend-tabs { display: flex; gap: 6px; margin-bottom: 8px; }
.friend-tab {
  flex: 1 1 0; background: transparent; border: 1px solid var(--line); color: var(--muted);
  border-radius: 8px; padding: 7px 4px; font-size: 12.5px; cursor: pointer; transition: .16s;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.friend-tab:hover { color: var(--text-2); border-color: var(--line-strong); }
.friend-tab.active { background: var(--accent-soft); border-color: var(--accent-soft); color: var(--text-2); }
.friend-tab b { font-weight: 600; opacity: .8; margin-left: 2px; }
.friend-list { flex: 1 1 auto; min-height: 0; overflow-y: auto; margin: 0 -4px; padding: 0 4px; }
.friend-row { display: flex; align-items: center; gap: 10px; padding: 8px 6px; border-radius: 8px; }
.friend-row:hover { background: var(--hover); }
.friend-main { flex: 1 1 auto; min-width: 0; }
.friend-name { display: flex; align-items: center; gap: 6px; font-size: 13px; font-weight: 600; }
.friend-name .fn-text { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.friend-tag {
  font-size: 9.5px; font-weight: 500; color: var(--accent-ink); background: var(--accent-soft);
  border-radius: 4px; padding: 1px 5px; flex: 0 0 auto;
}
.friend-sub { font-size: 11px; color: var(--muted); margin-top: 3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.friend-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--ok); box-shadow: 0 0 0 2px var(--ok-soft); flex: 0 0 auto; }
.friend-dot.off { background: var(--line-strong); box-shadow: none; }
.friend-empty { font-size: 12px; color: var(--muted); text-align: center; padding: 28px 0; line-height: 1.7; }
.follow-btn {
  display: inline-flex; align-items: center; gap: 5px; flex: 0 0 auto;
  background: transparent; border: 1px solid var(--line); color: var(--muted);
  border-radius: 7px; padding: 5px 10px; font-size: 12px; cursor: pointer; transition: .16s;
}
.follow-btn:hover { color: var(--text-2); border-color: var(--line-strong); }
.follow-btn.on { color: var(--warn); border-color: var(--accent-soft); background: var(--accent-soft); }
.follow-btn svg { width: 13px; height: 13px; display: block; }

.join-scroll { max-height: 52vh; overflow: auto; margin: 2px -4px 0; padding: 0 4px; -webkit-overflow-scrolling: touch; }
.join-sec { margin-top: 14px; }
.join-sec-title { font-size: 11.5px; color: var(--muted); font-weight: 600; margin-bottom: 7px; display: flex; align-items: center; gap: 6px; }
.join-hint { font-weight: 400; opacity: .8; }
.join-list { display: flex; flex-direction: column; gap: 6px; }
.join-item { display: flex; align-items: center; gap: 10px; padding: 8px 10px; border: 1px solid var(--line); border-radius: 10px; }
.join-main { flex: 1; min-width: 0; }
.join-name-txt { font-size: 13.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.join-meta-txt { font-size: 11px; color: var(--muted); margin-top: 2px; }
.join-go { flex-shrink: 0; padding: 5px 12px; font-size: 12px; }
.join-go.off { opacity: .45; pointer-events: none; }
.join-empty { font-size: 12px; color: var(--muted); padding: 4px 2px; }
.rm-board-actions { display: flex; gap: 8px; margin-top: 8px; }
.rm-board-actions .ghost-btn { flex: 1; }

/* ---------- toast ---------- */
.toast-layer { position: fixed; left: 50%; bottom: 34px; transform: translateX(-50%); z-index: 200; display: flex; flex-direction: column; gap: 8px; align-items: center; pointer-events: none; }
.toast {
  background: rgba(24,24,27,.96); color: #f4f4f5; font-size: 13px; padding: 9px 16px; border-radius: 8px;
  border: 1px solid rgba(255,255,255,.14); max-width: 78vw; line-height: 1.5; animation: toastIn .2s ease-out;
  box-shadow: 0 8px 22px rgba(0,0,0,.45);
}
@keyframes toastIn { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: none; } }

/* ---------- 移动端 / 窄屏 ---------- */
.sidebar-mask {
  position: fixed; inset: 0; background: rgba(0,0,0,.6); z-index: 29;
  opacity: 0; pointer-events: none; transition: opacity .25s;
}
@media (max-width: 820px) {
  .sidebar { position: fixed; left: 0; top: 0; bottom: 0; margin-left: 0 !important; transform: translateX(-102%); }
  .app.mobile-open .sidebar { transform: none; }
  .boardbar {
    position: fixed; left: 0; top: 0; bottom: 0; width: 286px; max-width: 86vw; z-index: 30;
    transform: translateX(-102%); transition: transform .26s cubic-bezier(.4,0,.2,1);
  }
  .app.boards-collapsed .boardbar { display: flex; transform: translateX(-102%); }
  .app:not(.boards-collapsed) .boardbar { display: flex; transform: none; }
  .app.mobile-open .sidebar-mask,
  .app:not(.boards-collapsed) .sidebar-mask { opacity: 1; pointer-events: auto; }
  .message-scroll { padding: 14px 14px 4px; }
  .msg-body { max-width: 76%; }
  .composer { padding: 8px 12px 12px; }
  .chat-header { padding: 0 12px 0 8px; }
  .bubble { font-size: 14.5px; }
  .drawer { width: 100%; max-width: 100%; }
  .auth-card { width: 100%; max-width: 400px; padding: 26px 22px 22px; }
}

/* ---------- 横屏：iPad / 电脑（高度足够时双栏） ---------- */
@media (orientation: landscape) and (min-width: 700px) and (min-height: 560px) {
  .auth-layer { padding: 0; overflow: hidden; }
  .auth-split { height: 100dvh; max-height: none; }
  .auth-intro { min-height: 0; height: 100%; padding: clamp(24px, 4vw, 52px) clamp(26px, 5vw, 72px); }
  .ai-head { font-size: clamp(30px, 3vw, 44px); }
  .auth-split .auth-card { overflow: auto; }
  .auth-split .auth-card.mode-register .auth-fields { display: grid; grid-template-columns: 1fr 1fr; column-gap: 14px; }
  .auth-split .auth-card .auth-label { margin: 10px 0 5px; font-size: 11.5px; }
  .auth-split .auth-card .auth-input { padding: 9px 11px; font-size: 13.5px; }
  .auth-split .auth-card .auth-tip { font-size: 10.5px; line-height: 1.5; margin-top: 5px; }
  .auth-split .auth-card .auth-btn { margin-top: 14px; padding: 11px; }
}

/* ---------- 横屏优化 ---------- */
@media (orientation: landscape) and (max-height: 559px) {
  .sidebar { width: 236px; flex: 0 0 236px; }
  .app.collapsed .sidebar { margin-left: -236px; }
  .boardbar { width: 236px; flex: 0 0 236px; }
  .sidebar-top { padding: 9px 12px 6px; }
  .search-box { padding: 0 12px 6px; }
  .conv-group { padding: 8px 8px 4px; }
  .conv-item { padding: 6px 8px; }
  .conv-snippet { margin-top: 2px; }
  .sidebar-foot { padding: 7px 12px 9px; gap: 5px; }
  .new-room-btn { padding: 8px 4px; font-size: 12px; gap: 4px; white-space: nowrap; }
  .join-btn, .admin-shortcut { width: 34px; flex: 0 0 34px; }

  .chat-header { height: 46px; }
  .chat-sub { font-size: 10.5px; margin-top: 1px; }
  .message-scroll { padding: 10px 16px 2px; }
  .msg { margin-bottom: 10px; }
  .msg-body { max-width: min(520px, 74%); }
  .bubble { padding: 7px 11px; font-size: 14px; line-height: 1.55; }
  .day-sep { margin: 8px 0 10px; }
  .composer { padding: 6px 14px 9px; gap: 6px; }
  #message-input { min-height: 34px; padding: 7px 10px; font-size: 14px; max-height: 76px; }
  .send-btn { height: 34px; padding: 0 15px; font-size: 13px; }
  .composer-tools { padding-bottom: 1px; }
  .emoji-picker { bottom: 54px; grid-template-columns: repeat(8, 30px); }

  .drawer { width: 330px; }
  .drawer-head { padding: 12px 16px 0; }
  .drawer-tabs { padding: 10px 16px 0; }
  .drawer-body { padding: 12px 16px 18px; }
  .field-label { margin: 12px 0 6px; }
  .text-input { padding: 7px 10px; font-size: 13px; }
  .primary-btn { margin-top: 14px; padding: 9px; }
  .ghost-btn.block, .danger-btn { margin-top: 8px; padding: 8px; }

  .auth-layer { align-items: stretch; padding: 0; }
  .auth-card { width: 470px; padding: 14px 20px 10px; margin: auto; }
  .auth-brand { margin-bottom: 12px; display: flex; align-items: center; justify-content: center; gap: 10px; }
  .auth-logo { width: 38px; height: 38px; margin: 0; border-radius: 11px; }
  .auth-logo svg { width: 20px; height: 20px; }
  .auth-title { font-size: 16px; }
  .auth-sub { display: none; }
  .auth-label { margin: 8px 0 5px; font-size: 11.5px; }
  .auth-input { padding: 8px 10px; font-size: 13px; border-radius: 8px; }
  .auth-btn { margin-top: 12px; padding: 10px; font-size: 14px; }
  .auth-error { margin-top: 6px; min-height: 14px; }
  .auth-switch { margin-top: 8px; }
  .av-64 { width: 48px; height: 48px; }
  .av-pick { width: 30px; height: 30px; }
  .avatar-row { gap: 10px; }
  .modal { padding: 16px 18px; }
  .modal-actions { margin-top: 12px; }
  .auth-card .avatar-row.icon-row { flex-wrap: nowrap; overflow-x: auto; padding-bottom: 2px; }
  .auth-card .avatar-tip { display: none; }
}
@media (orientation: landscape) and (max-height: 430px) {
  .auth-brand { display: flex; margin-bottom: 8px; gap: 9px; }
  .auth-brand .auth-logo { width: 30px; height: 30px; border-radius: 9px; }
  .auth-brand .auth-logo svg { width: 16px; height: 16px; }
  .auth-title { font-size: 14px; }
  .auth-sub { display: none; }
  .auth-card { padding: 10px 18px 8px; }
  .chat-sub { display: none; }
}

/* ================= 画板区（合进来的模块） ================= */
.wb-panel {
  flex: 1 1 auto; min-height: 0;
  padding: 2px 8px 14px;
  overflow-y: auto;
  -webkit-overflow-scrolling: touch;
}
.wb-head {
  display: flex; align-items: center; gap: 6px;
  padding: 8px 6px 4px;
  font-size: 11.5px; color: var(--muted);
}
.wb-head span { flex: 1 1 auto; }
.wb-head .wb-room { display: flex; align-items: center; gap: 5px; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.wb-head .wb-room svg { width: 12px; height: 12px; flex: none; opacity: .7; }
.wb-head.wb-room-head { padding-top: 12px; border-top: 1px solid var(--line); margin-top: 6px; }
.wb-head.wb-room-head:first-child { border-top: 0; margin-top: 0; }
.wb-add {
  width: 21px; height: 21px; border-radius: 6px; padding: 0;
  border: 1px solid var(--line); background: transparent; color: var(--muted);
  cursor: pointer; display: inline-flex; align-items: center; justify-content: center;
  transition: all .15s;
}
.wb-add:hover { color: var(--text); border-color: var(--line-strong); background: var(--hover); }
.wb-add svg { width: 12px; height: 12px; }
.wb-item {
  display: flex; align-items: center; gap: 8px;
  padding: 7px 8px; border-radius: 7px;
  color: var(--text-2); font-size: 13.5px; cursor: pointer;
  transition: background .12s;
}
.wb-item:hover { background: var(--hover); }
.wb-item.active { background: var(--active); color: var(--text); }
.wb-item svg { width: 15px; height: 15px; flex: none; opacity: .85; }
.wb-name { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.wb-more {
  flex: none; width: 22px; height: 22px; padding: 0; border: 0; border-radius: 6px;
  background: transparent; color: var(--muted); display: none; align-items: center; justify-content: center;
}
.wb-more svg { width: 14px; height: 14px; }
.wb-item:hover .wb-more { display: inline-flex; }
.wb-more:hover { background: var(--active); color: var(--text); display: inline-flex; }
.wb-menu {
  position: fixed; z-index: 200; min-width: 120px; padding: 5px;
  background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  box-shadow: 0 12px 30px -12px rgba(0,0,0,.45);
}
.wb-menu button {
  display: block; width: 100%; text-align: left; padding: 9px 11px; border: 0;
  border-radius: 7px; background: transparent; color: var(--text-2); font-size: 13px;
}
.wb-menu button:hover { background: var(--hover); color: var(--text); }
.wb-menu button.danger { color: var(--danger); }
.bulk-input { width: 100%; min-height: 140px; resize: vertical; line-height: 1.7; font-size: 13px; }
.dm-btn { flex: none; }
#message-input[data-dm-locked] { opacity: .65; }
#message-input[data-dm-locked]::placeholder { color: var(--warn); }
.wb-item span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.wb-empty { padding: 5px 8px 8px; font-size: 12px; color: var(--muted); }

/* 主区上的画板视图 */
main.chat { position: relative; }
#wb-view {
  position: absolute; inset: 0; z-index: 40;
  background: #fbfaf7; display: none;
}
#wb-view.on { display: block; }
#wb-view iframe { width: 100%; height: 100%; border: 0; display: block; }
#wb-close {
  position: absolute; top: 10px; right: 12px; z-index: 2;
  width: 34px; height: 34px; border-radius: 50%; padding: 0;
  border: 1px solid rgba(0,0,0,.12); background: rgba(255,255,255,.95);
  color: #33312d; cursor: pointer;
  display: inline-flex; align-items: center; justify-content: center;
  box-shadow: 0 2px 10px rgba(0,0,0,.14);
}
#wb-close svg { width: 15px; height: 15px; }

/* ===== iPad / 触屏适配 ===== */
/* 1. 触屏没有 hover：只靠 :hover 才出现的按钮，在 iPad 上等于不存在 */
@media (hover: none) {
  .wb-more { display: inline-flex; opacity: .7; }
  .msg-tools { opacity: .7; }
}
/* 2. 触控目标至少 40px，手指才点得准；放在最后是为了盖掉前面的窄屏规则 */
@media (pointer: coarse) {
  button, [role="button"], a, .wb-item, .conv, .follow-btn {
    touch-action: manipulation;
    -webkit-user-select: none;
    user-select: none;
  }
  .icon-btn { width: 40px; height: 40px; border-radius: 9px; }
  .icon-btn svg, .icon-btn .ic { width: 19px; height: 19px; }
  .msg-tool { padding: 7px 11px; font-size: 12.5px; }
  .wb-more { display: inline-flex; width: 32px; height: 32px; opacity: .7; }
  .wb-item { padding-top: 10px; padding-bottom: 10px; }
  .wb-menu button { padding: 13px 14px; font-size: 14px; }
  .send-btn { min-width: 52px; }
  /* iOS 对 <16px 的输入框会自动放大整页，键盘一弹布局就歪，这里统一 16px */
  .auth-input, .text-input, #message-input, .search-wrap input,
  .friend-search input, .bulk-input { font-size: 16px; }
  .tool-pill { min-width: 44px; height: 40px; }
}
/* 3. iOS 上长按会弹「拷贝/查询」，聊天区放开，按钮区禁掉 */
.msg-body, .bubble { -webkit-user-select: text; user-select: text; }
</style>
</head>
<body>

<div class="app" id="app" style="display:none">
  <aside class="sidebar" id="sidebar">
    <div class="sidebar-top">
      <button class="me-card" id="me-card" title="打开个人设置">
        <div id="me-avatar"></div>
        <div class="me-info">
          <div class="me-name" id="me-name">未登录</div>
          <div class="me-id" id="me-id">点击进入设置</div>
        </div>
      </button>
      <button class="icon-btn side-hide" id="btn-hide-sidebar" type="button" title="隐藏对话栏">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M9 4v16"/><path d="M16.5 9.5 14 12l2.5 2.5"/></svg>
      </button>
    </div>
    <div class="search-box">
      <div class="search-wrap">
        <span class="ic ic-sm" data-icon="search"></span>
        <input id="search-input" placeholder="搜索会话或群组" autocomplete="off">
      </div>
    </div>
    <div class="conv-scroll" id="conv-list"></div>
    <div class="sidebar-foot">
      <button class="new-room-btn" id="btn-new-room"><span class="ic ic-sm" data-icon="plus"></span>新建群组</button>
      <button class="join-btn" id="btn-friends" title="查看好友"><span class="ic ic-sm" data-icon="users"></span></button>
      <button class="join-btn" id="btn-join-room" title="加入群组"><span class="ic ic-sm" data-icon="key"></span></button>
      <button class="admin-shortcut" id="btn-admin" title="群组管理"><span class="ic" data-icon="shield"></span></button>
    </div>
  </aside>

  <!-- 画板栏：和对话列表等宽等高，紧挨在右侧 -->
  <aside class="boardbar" id="boardbar">
    <div class="boardbar-head">
      <div class="boardbar-title">画板</div>
      <button class="icon-btn side-hide" id="btn-hide-boards" type="button" title="隐藏画板栏">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M15 4v16"/><path d="M7.5 9.5 10 12l-2.5 2.5"/></svg>
      </button>
    </div>
    <div class="wb-panel" id="wb-panel"></div>
  </aside>

  <div class="sidebar-mask" id="sidebar-mask"></div>

  <main class="chat">
    <header class="chat-header">
      <button class="icon-btn" id="btn-toggle-sidebar" title="收起 / 展开侧栏"><span class="ic" data-icon="menu"></span></button>
      <button class="icon-btn" id="btn-toggle-boards" type="button" title="显示画板栏"><svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M15 4v16"/></svg></button>
      <div class="chat-title">
        <div class="chat-name" id="chat-name">大厅</div>
        <div class="chat-sub" id="chat-sub">正在连接...</div>
      </div>
      <div class="chat-actions">
        <button class="icon-btn" data-theme-btn type="button" title="深色模式">
          <svg class="ic-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5Z"/></svg>
          <svg class="ic-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" style="display:none"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19"/></svg>
        </button>
        <button class="icon-btn" data-lang-btn type="button" title="Switch to English" style="font-size:12px;font-weight:600;min-width:34px">EN</button>
        <button class="icon-btn" id="btn-room-manage" title="群组设置" style="display:none"><span class="ic" data-icon="edit"></span></button>
      </div>
    </header>
    <div class="message-scroll" id="messages"><div class="messages-inner" id="messages-inner"></div></div>
    <div class="typing-line" id="typing-indicator"></div>
    <div class="composer">
      <div class="attach-tray" id="attach-tray" hidden></div>
      <div class="composer-tools">
        <button class="icon-btn" id="attach-btn" type="button" title="发送图片或文件"><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21.4 11.1l-8.5 8.5a5 5 0 1 1-7.1-7.1l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7l-8.5 8.5a1.7 1.7 0 0 1-2.4-2.4l7.8-7.8"/></svg></button>
        <button class="icon-btn" id="emoji-toggle" title="表情"><span class="ic" data-icon="smile"></span></button>
      </div>
      <input type="file" id="attach-input" multiple hidden>
      <textarea id="message-input" rows="1" placeholder="发消息" autocomplete="off" enterkeyhint="send" autocapitalize="sentences"></textarea>
      <button class="send-btn" id="send-button">发送</button>
      <div class="emoji-picker" id="emoji-picker"></div>
    </div>

    <div id="wb-view">
      <button id="wb-close" title="回到聊天"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg></button>
      <iframe id="wb-frame" title="画板"></iframe>
    </div>
  </main>
</div>

<div class="auth-layer" id="auth-layer">
  <div class="auth-tools">
    <button class="tool-pill" data-theme-btn type="button" title="深色模式">
      <svg class="ic-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5Z"/></svg>
      <svg class="ic-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" style="display:none"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19"/></svg>
    </button>
    <button class="tool-pill" data-lang-btn type="button" title="Switch to English">EN</button>
  </div>
  <div class="auth-split">
    <section class="auth-intro">
      <div class="ai-brand">
        <div class="auth-logo"><span class="ic" data-icon="bubble"></span></div>
        <div>
          <div class="ai-name">zchat&amp;draw</div>
          <div class="ai-tag">聊天 + 无限画布</div>
        </div>
      </div>
      <h1 class="ai-head">一个站点，两件事</h1>
      <p class="ai-desc">频道聊天与无限画板放在同一处：登录一次，在群里说话、建私人频道、拉上朋友在画布上一起画。</p>
      <ul class="ai-list">
        <li><b>聊天</b><span>公共频道、私人群组、好友私聊，支持发送图片与文件</span></li>
        <li><b>画板</b><span>无限画布、压感笔迹、形状与文字，多人实时同步</span></li>
        <li><b>云端</b><span>账号、消息、画板都存在云端，换设备看到同一份</span></li>
      </ul>
      <div class="ai-foot"></div>
    </section>
    <section class="auth-card mode-login" id="auth-card">
    <div class="auth-brand">
      <div class="auth-logo"><span class="ic" data-icon="bubble"></span></div>
      <div class="auth-title">zchat&amp;draw</div>
      <div class="auth-sub">聊天 + 无限画布</div>
    </div>

    <!-- 首次部署：自己设置管理员密码 -->
    <div id="setup-block" style="display:none">
      <p class="auth-lead">还没有管理员账号，先设置一个密码<br>只有设置的人能成为管理员</p>
      <label class="auth-label">昵称（可选）</label>
      <input class="auth-input" id="setup-nick" maxlength="12" placeholder="管理员">
      <label class="auth-label">管理员密码</label>
      <input class="auth-input" id="setup-pass" type="password" maxlength="64" placeholder="至少 6 位" autocomplete="new-password">
      <label class="auth-label">确认密码</label>
      <input class="auth-input" id="setup-pass2" type="password" maxlength="64" placeholder="再输入一次" autocomplete="new-password">
      <div class="auth-error" id="setup-error"></div>
      <button class="auth-btn" id="setup-submit">创建管理员并进入</button>
    </div>

    <div id="auth-block">
      <div class="reg-only">
        <label class="auth-label">头像</label>
        <div class="avatar-row">
          <div id="reg-avatar-preview"></div>
          <div>
            <button class="avatar-upload" id="reg-upload-btn" type="button"><span class="ic ic-sm" data-icon="image"></span>导入图片</button>
            <input type="file" id="reg-avatar-file" accept="image/*" style="display:none">
            <div class="avatar-tip">或选一个线稿</div>
          </div>
        </div>
        <div class="avatar-row icon-row" id="reg-icon-row" style="margin-top:8px"></div>
      </div>

      <div class="auth-fields">
        <div>
          <label class="auth-label">账号</label>
          <input class="auth-input" id="auth-user" maxlength="16" placeholder="2-16 位字母或数字" autocomplete="username" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="next">
        </div>
        <div class="reg-only">
          <label class="auth-label">昵称</label>
          <input class="auth-input" id="auth-nick" maxlength="12" placeholder="聊天中显示的名字" enterkeyhint="next">
        </div>
        <div>
          <label class="auth-label">密码</label>
          <input class="auth-input" id="auth-pass" type="password" maxlength="64" placeholder="至少 6 位" autocomplete="current-password" enterkeyhint="go">
        </div>
        <div class="reg-only">
          <label class="auth-label">邀请码</label>
          <input class="auth-input" id="auth-invite" maxlength="64" placeholder="请输入邀请码" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="done">
          <div class="auth-tip">没有邀请码？联系 <b>zhangzhangfish@163.com</b></div>
        </div>
      </div>

      <div class="auth-error" id="auth-error"></div>
      <button class="auth-btn" id="auth-submit">登录</button>
      <div class="auth-switch" id="auth-switch">
        <span class="login-only">还没有账号？</span>
        <button type="button" id="auth-toggle">去注册</button>
      </div>
    </div>
    <div class="auth-build" id="auth-build">build ${BUILD}</div>
    </section>
  </div>
</div>

<div class="drawer-mask" id="drawer-mask"></div>
<div class="drawer" id="settings-drawer">
  <div class="drawer-head">
    <span>设置</span>
    <button class="icon-btn" id="drawer-close"><span class="ic" data-icon="close"></span></button>
  </div>
  <div class="drawer-tabs">
    <button class="drawer-tab active" data-pane="profile">个人信息</button>
    <button class="drawer-tab" data-pane="about">关于</button>
  </div>
  <div class="drawer-body">
    <div class="drawer-pane active" id="pane-profile">
      <div class="field-label">头像</div>
      <div class="avatar-row">
        <div id="set-avatar-preview"></div>
        <div>
          <button class="ghost-btn" id="set-upload-btn" type="button"><span class="ic ic-sm" data-icon="image"></span>导入图片</button>
          <input type="file" id="set-avatar-file" accept="image/*" style="display:none">
          <div class="avatar-tip">图片会自动裁成方形并压缩</div>
        </div>
      </div>
      <div class="avatar-row icon-row" id="set-icon-row" style="margin-top:10px"></div>

      <div class="field-label">账号 <span id="admin-flag" class="admin-badge" style="display:none"><span class="ic ic-sm" data-icon="shield"></span>管理员</span></div>
      <input class="text-input" id="set-user" maxlength="16" placeholder="登录账号">
      <div class="field-label">昵称</div>
      <input class="text-input" id="set-name" maxlength="12" placeholder="聊天中显示的名字">
      <button class="primary-btn" id="save-settings">保存修改</button>

      <div class="field-label">修改密码</div>
      <input class="text-input" id="set-old-pass" type="password" maxlength="64" placeholder="当前密码" autocomplete="off">
      <input class="text-input" id="set-new-pass" type="password" maxlength="64" placeholder="新密码（至少 6 位）" style="margin-top:8px" autocomplete="new-password">
      <input class="text-input" id="set-new-pass2" type="password" maxlength="64" placeholder="再次输入新密码" style="margin-top:8px" autocomplete="new-password">
      <div class="modal-error" id="pass-error" style="margin-top:6px"></div>
      <button class="ghost-btn block" id="btn-change-pass"><span class="ic ic-sm" data-icon="key"></span>更新密码</button>

      <div class="field-label">协作者</div>
      <button class="ghost-btn block" id="btn-bulk"><span class="ic ic-sm" data-icon="users"></span>批量创建协作者</button>

      <div class="field-label">显示</div>
      <div class="switch-row">
        <span>渲染富文本（Markdown / HTML）</span>
        <label class="switch"><input type="checkbox" id="render-html-toggle"><span class="slider"></span></label>
      </div>
      <div class="field-label">加载历史条数</div>
      <input class="text-input" id="history-limit-input" type="number" min="1" max="100" value="50">

      <div class="field-label" style="margin-top:26px">账号操作</div>
      <button class="ghost-btn block" id="btn-logout"><span class="ic ic-sm" data-icon="logout"></span>退出登录</button>
      <button class="danger-btn" id="btn-delete-self" style="width:100%;margin-top:8px"><span class="ic ic-sm" data-icon="trash"></span>注销账号</button>
      <p class="tip">退出后本机不再保留登录状态，下次需要重新输入账号密码。注销账号会永久删除账号、关注关系与私人画板，无法恢复。</p>
    </div>

    <div class="drawer-pane" id="pane-about">
      <div class="about-logo">
        <div class="auth-logo"><span class="ic" data-icon="bubble"></span></div>
        <div>
          <div class="auth-title" style="font-size:16px">zchat&amp;draw</div>
          <div class="about-ver" id="about-version">build ${BUILD}</div>
        </div>
      </div>
      <div class="about-block">
        <p>zchat&amp;draw 是一个跑在 Cloudflare Workers 上的实时聊天 + 无限画布。账号、消息、画板都存在云端，换设备登录看到的是同一份。</p>
        <h5>账号与数据</h5>
        <ul>
          <li>账号、昵称、头像、密码哈希存放在 Cloudflare（Durable Object）</li>
          <li>密码用 PBKDF2-SHA256 加盐哈希，任何地方都不保存明文</li>
          <li>每个群组保留最近 100 条聊天记录，登录状态有效期 7 天</li>
          <li>账号注销后无法恢复，名下的私人画板会一并删除</li>
        </ul>
        <h5>群组</h5>
        <ul>
          <li>公共群组：所有人都能进，只有管理员能创建，不需要密码</li>
          <li>私人群组：需要密码才能加入，密码由群主设置</li>
          <li>群主可以「暂停加入」，暂停后新人进不来，已在群里的照常</li>
        </ul>
        <h5>画板</h5>
        <ul>
          <li>每个聊天室最多挂 3 块画板，由群主新建或连接</li>
          <li>只能连接自己名下的画板，画板顶部会标明归属于哪个聊天室</li>
          <li>超过 3 块时先移出一块旧的，再挂新的</li>
          <li>双人私聊同样可以挂画板</li>
        </ul>
        <h5>邀请码</h5>
        <p>注册需要邀请码，联系 <b>zhangzhangfish@163.com</b> 获取。</p>
      </div>
    </div>
  </div>
</div>

<!-- 新建 / 编辑群组 -->
<div class="modal-mask" id="room-modal">
  <div class="modal">
    <h4 id="rm-title">新建群组</h4>
    <p id="rm-desc">私人群组需要密码，其他人加入时输入密码即可；公共群组只有管理员能建，谁都能进。</p>
    <label class="auth-label">群组名称</label>
    <input class="text-input" id="rm-name" maxlength="16" placeholder="例如：周末聚会">
    <label class="check-row" id="rm-public-row" style="display:none"><input type="checkbox" id="rm-public">设为公共群组（所有人可见、无需密码）</label>
    <label class="auth-label" id="rm-pass-label">进入密码</label>
    <input class="text-input" id="rm-pass" maxlength="64" placeholder="至少 4 位，其他人首次加入要填">
    <label class="check-row" id="rm-clear-row" style="display:none"><input type="checkbox" id="rm-clear">清除已有密码</label>
    <label class="check-row" id="rm-closed-row" style="display:none"><input type="checkbox" id="rm-closed">暂停加入（新成员暂时不能加入，已加入的照常）</label>

    <div id="rm-boards-wrap" style="display:none">
      <label class="auth-label">画板 <span class="join-hint" id="rm-boards-count"></span></label>
      <div class="join-list" id="rm-boards-list"></div>
      <p class="tip" id="rm-boards-tip"></p>
      <div class="rm-board-actions">
        <button class="ghost-btn" id="rm-board-new" type="button"><span class="ic ic-sm" data-icon="plus"></span>新建画板</button>
        <button class="ghost-btn" id="rm-board-link" type="button"><span class="ic ic-sm" data-icon="key"></span>连接已有</button>
      </div>
    </div>
    <div class="modal-error" id="rm-error"></div>
    <div class="modal-actions">
      <button class="danger-btn" id="rm-delete" style="display:none"><span class="ic ic-sm" data-icon="trash"></span>删除</button>
      <div class="right">
        <button class="ghost-btn" id="rm-cancel">取消</button>
        <button class="primary-btn" id="rm-ok">创建</button>
      </div>
    </div>
  </div>
</div>

<!-- 加入群组 -->
<div class="modal-mask" id="join-modal">
  <div class="modal">
    <h4>加入群组</h4>
    <div class="join-scroll">
      <div class="join-sec">
        <div class="join-sec-title">公共群组</div>
        <div class="join-list" id="join-list-public"></div>
      </div>
      <div class="join-sec">
        <div class="join-sec-title">私有群组<span class="join-hint">需要密码</span></div>
        <div class="join-list" id="join-list-private"></div>
      </div>
      <div class="join-sec">
        <div class="join-sec-title">已关闭加入<span class="join-hint">群主暂停了加入</span></div>
        <div class="join-list" id="join-list-closed"></div>
      </div>
    </div>
    <div class="modal-error" id="join-error"></div>
    <div class="modal-actions">
      <span></span>
      <div class="right"><button class="ghost-btn" id="join-cancel">关闭</button></div>
    </div>
  </div>
</div>

<!-- 连接已有画板 -->
<div class="modal-mask" id="pick-modal">
  <div class="modal">
    <h4>连接已有画板</h4>
    <p class="tip">只显示你自己名下、还没归属任何聊天室的画板。</p>
    <div class="join-scroll"><div class="join-list" id="pick-list"></div></div>
    <div class="modal-error" id="pick-error"></div>
    <div class="modal-actions">
      <span></span>
      <div class="right"><button class="ghost-btn" id="pick-cancel">取消</button></div>
    </div>
  </div>
</div>

<!-- 群组密码 -->
<div class="modal-mask" id="pw-modal">
  <div class="modal">
    <h4 id="pw-title">输入群组密码</h4>
    <p id="pw-desc">该群组设置了进入密码。</p>
    <input class="text-input" id="pw-input" type="password" maxlength="64" placeholder="群组密码">
    <div class="modal-error" id="pw-error"></div>
    <div class="modal-actions">
      <span></span>
      <div class="right">
        <button class="ghost-btn" id="pw-cancel">取消</button>
        <button class="primary-btn" id="pw-ok">进入</button>
      </div>
    </div>
  </div>
</div>

<!-- 好友 -->
<div class="modal-mask" id="friends-modal">
  <div class="modal wide">
    <h4>好友</h4>
    <p>「在线」是最近 5 分钟活跃的人，「已关注」是你标记过的人，点关注键可随时取消。管理员可以删除其他人的账号。</p>
    <div class="friend-search">
      <span class="ic ic-sm" data-icon="search"></span>
      <input id="friend-search-input" placeholder="搜索好友：账号或昵称" autocomplete="off">
    </div>
    <div class="friend-tabs">
      <button class="friend-tab active" data-tab="online">在线</button>
      <button class="friend-tab" data-tab="following">已关注</button>
      <button class="friend-tab" data-tab="all">全部好友</button>
    </div>
    <div class="friend-list" id="friend-list"></div>
    <div class="modal-actions">
      <span></span>
      <div class="right">
        <button class="ghost-btn" id="friends-close">关闭</button>
      </div>
    </div>
  </div>
</div>

<!-- 注销账号 -->
<div class="modal-mask" id="del-modal">
  <div class="modal">
    <h4>注销账号</h4>
    <p>账号、头像与关注关系会被永久删除，无法恢复。已发出的聊天记录会保留。</p>
    <input class="text-input" id="del-pass" type="password" maxlength="64" placeholder="输入当前密码确认">
    <div class="modal-error" id="del-error"></div>
    <div class="modal-actions">
      <span></span>
      <div class="right">
        <button class="ghost-btn" id="del-cancel">取消</button>
        <button class="danger-btn" id="del-ok">确认注销</button>
      </div>
    </div>
  </div>
</div>

<!-- 管理员：群组管理 -->
<div class="modal-mask" id="admin-modal">
  <div class="modal wide">
    <h4>群组管理</h4>
    <p>管理员可以修改任意群组的名称与密码，或直接删除。删除会连同该群的聊天记录一起清除。</p>
    <div class="admin-list" id="admin-list"></div>
    <div class="modal-actions">
      <button class="ghost-btn" id="admin-create"><span class="ic ic-sm" data-icon="plus"></span>新建群组</button>
      <div class="right">
        <button class="ghost-btn" id="admin-close">关闭</button>
      </div>
    </div>
  </div>
</div>

<div class="modal-mask" id="bulk-modal">
  <div class="modal wide">
    <h4>批量创建协作者</h4>
    <p>一行一个，账号和密码用空格或逗号分开。建好的账号会自动加入你的私人群聊和私人画板，对方用这组账号直接登录即可。</p>
    <textarea class="text-input bulk-input" id="bulk-input" rows="7" placeholder="zhangsan 123456&#10;lisi 123456"></textarea>
    <div class="modal-error" id="bulk-error"></div>
    <div class="modal-actions">
      <button class="ghost-btn" id="bulk-cancel">取消</button>
      <div class="right"><button class="primary-btn" id="bulk-run">创建</button></div>
    </div>
  </div>
</div>

<div class="toast-layer" id="toast-layer"></div>

<script>
(function () {
  'use strict';

  var LS = {
    lastUser: 'zchat_last_user',
    active: 'zchat_active_room',
    settings: 'zchat_client_settings',
    collapsed: 'zchat_sidebar_collapsed',
    boardsCollapsed: 'zchat_boards_collapsed',
    seen: 'zchat_seen',
    unlock: 'zchat_unlock'
  };

  // ---------------- 线稿图标（统一 24 网格 / 1.7 描边 / 圆头） ----------------
  var ICONS = {
    gear: '<circle cx="12" cy="12" r="3"/><path d="M19.3 14.9a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.6 1Z"/>',
    menu: '<path d="M4 7h16"/><path d="M4 12h16"/><path d="M4 17h16"/>',
    more: '<circle cx="12" cy="5.5" r="1.3" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.3" fill="currentColor" stroke="none"/><circle cx="12" cy="18.5" r="1.3" fill="currentColor" stroke="none"/>',
    close: '<path d="m6 6 12 12"/><path d="M18 6 6 18"/>',
    search: '<circle cx="11" cy="11" r="6.6"/><path d="m20 20-4.2-4.2"/>',
    plus: '<path d="M12 5.5v13"/><path d="M5.5 12h13"/>',
    users: '<path d="M15.5 20v-1.4a4 4 0 0 0-4-4h-4a4 4 0 0 0-4 4V20"/><circle cx="9.5" cy="7.3" r="3.3"/><path d="M21 20v-1.4a4 4 0 0 0-3-3.9"/><path d="M16.4 4.2a3.3 3.3 0 0 1 0 6.2"/>',
    lock: '<rect x="4.5" y="10" width="15" height="10.5" rx="2.4"/><path d="M8.2 10V7.2a3.8 3.8 0 0 1 7.6 0V10"/>',
    trash: '<path d="M4 7h16"/><path d="M9.5 7V5.2a1.2 1.2 0 0 1 1.2-1.2h2.6a1.2 1.2 0 0 1 1.2 1.2V7"/><path d="m6.5 7 .9 12.1a1.4 1.4 0 0 0 1.4 1.3h6.4a1.4 1.4 0 0 0 1.4-1.3L17.5 7"/>',
    edit: '<path d="M4 20h3.8L20 7.8a2.5 2.5 0 0 0-3.6-3.5L4 16.2V20Z"/><path d="m14.8 5.8 3.4 3.4"/>',
    logout: '<path d="m15.5 16.5 4.5-4.5-4.5-4.5"/><path d="M20 12H9.5"/><path d="M12 20H6.5A2.5 2.5 0 0 1 4 17.5v-11A2.5 2.5 0 0 1 6.5 4H12"/>',
    image: '<rect x="3.5" y="4.5" width="17" height="15" rx="2.4"/><circle cx="9" cy="10" r="1.6"/><path d="m4.5 17.5 4.6-4.2 3.4 3 3-2.6 4 3.6"/>',
    shield: '<path d="M12 3.4 19 6v5.6c0 4.6-3.1 7.9-7 8.9-3.9-1-7-4.3-7-8.9V6l7-2.6Z"/><path d="m9.2 12 2 2 3.6-3.8"/>',
    smile: '<circle cx="12" cy="12" r="8.4"/><path d="M8.8 14.2a4.2 4.2 0 0 0 6.4 0"/><circle cx="9.4" cy="9.8" r=".9" fill="currentColor" stroke="none"/><circle cx="14.6" cy="9.8" r=".9" fill="currentColor" stroke="none"/>',
    check: '<path d="m5.5 12.5 4.2 4.2L18.5 7.8"/>',
    key: '<circle cx="8.2" cy="15.2" r="3.6"/><path d="m10.8 12.6 7.4-7.4"/><path d="m16.2 7.2 2.2 2.2"/><path d="m14 9.4 2.2 2.2"/>',
    refresh: '<path d="M20 12a8 8 0 1 1-2.6-5.9"/><path d="M20 4.5V9h-4.5"/>',
    bubble: '<path d="M21 11.5a8.4 8.4 0 0 1-8.5 8.3 9 9 0 0 1-3.4-.6L4 21l1.8-4.4a8 8 0 0 1-1.3-4.6A8.4 8.4 0 0 1 13 3.7 8.4 8.4 0 0 1 21 11.5Z"/>',
    chat: '<path d="M20.5 11.4c0 4-3.8 7.2-8.5 7.2-1 0-2-.1-2.9-.4L4 20l1.3-3.4a7 7 0 0 1-1.8-4.9c0-4 3.8-7.2 8.5-7.2s8.5 3.2 8.5 6.9Z"/>',
    hall: '<path d="M4 21V6.8A2.8 2.8 0 0 1 6.8 4H13a2 2 0 0 1 2 2v15"/><path d="M15 21V11h3.4A2.6 2.6 0 0 1 21 13.6V21"/><path d="M3 21h18"/><path d="M8 8.2h2M8 12h2M8 15.8h2"/>',
    code: '<path d="m9 9.2-3 2.8 3 2.8"/><path d="m15 9.2 3 2.8-3 2.8"/><path d="M13.2 7.4 10.8 16.6"/>',
    cap: '<path d="M3 9.3 12 5.2l9 4.1-9 4.1-9-4.1Z"/><path d="M6.6 11.4V15c0 1.9 2.4 3.2 5.4 3.2s5.4-1.3 5.4-3.2v-3.6"/><path d="M21 9.6V14"/>',
    dot: '<circle cx="12" cy="12" r="3"/>'
  };

  // 头像线稿（同样 24 网格，选中后栅格化成 base64 PNG 上传）
  var AVATAR_ICONS = [
    { id: 'cat', paths: '<path d="M5.6 9.2 5 4.6l4 2.4"/><path d="M18.4 9.2 19 4.6l-4 2.4"/><path d="M4.6 12.6a7.4 7.4 0 0 1 14.8 0v1.2a6 6 0 0 1-6 6h-2.8a6 6 0 0 1-6-6Z"/><circle cx="9.6" cy="12" r=".9" fill="currentColor" stroke="none"/><circle cx="14.4" cy="12" r=".9" fill="currentColor" stroke="none"/><path d="M11 16.2h2"/><path d="M2.4 13.4h2.2M19.4 13.4h2.2"/>' },
    { id: 'panda', paths: '<circle cx="12" cy="12.6" r="7.4"/><circle cx="5.2" cy="6.8" r="2.3"/><circle cx="18.8" cy="6.8" r="2.3"/><circle cx="9.5" cy="11.8" r="1.4" fill="currentColor" stroke="none"/><circle cx="14.5" cy="11.8" r="1.4" fill="currentColor" stroke="none"/><path d="M10.2 16.2c.7.9 2.9.9 3.6 0"/>' },
    { id: 'fox', paths: '<path d="M4.6 6.5 8 9.8"/><path d="M19.4 6.5 16 9.8"/><path d="M4.6 6.5c-.4 4.6.6 8.1 3 10.3 1.4 1.3 2.9 2 4.4 2s3-.7 4.4-2c2.4-2.2 3.4-5.7 3-10.3"/><circle cx="9.7" cy="12.4" r=".9" fill="currentColor" stroke="none"/><circle cx="14.3" cy="12.4" r=".9" fill="currentColor" stroke="none"/><path d="M10.8 16.3h2.4"/>' },
    { id: 'whale', paths: '<path d="M3.6 12.6c0-3 2.9-5.4 6.5-5.4h4c1.1 0 2.1.4 2.9 1"/><path d="M17.6 9.4c1.7 1.3 2.8 3 2.8 4.6 0 2.7-2.4 4.8-5.4 4.8-1.9 0-3.6-.8-4.6-2"/><path d="m20.4 14 2 1-1.6 1.9"/><circle cx="8.8" cy="11.6" r=".9" fill="currentColor" stroke="none"/><path d="M9.4 6.4c0-1.2 1-2.2 2.2-2.2"/>' },
    { id: 'robot', paths: '<rect x="5" y="8" width="14" height="11" rx="3"/><path d="M12 4.6V8"/><circle cx="12" cy="3.6" r="1.2"/><circle cx="9.4" cy="13" r="1.1" fill="currentColor" stroke="none"/><circle cx="14.6" cy="13" r="1.1" fill="currentColor" stroke="none"/><path d="M9.8 16.4h4.4"/><path d="M2.8 12.2v3M21.2 12.2v3"/>' },
    { id: 'ghost', paths: '<path d="M6.2 19V11a5.8 5.8 0 0 1 11.6 0v8l-1.9-1.4-1.9 1.4-2-1.4-1.9 1.4-2-1.4-1.9 1.4Z"/><circle cx="9.6" cy="11" r=".9" fill="currentColor" stroke="none"/><circle cx="14.4" cy="11" r=".9" fill="currentColor" stroke="none"/>' },
    { id: 'alien', paths: '<path d="M12 3.6c3.5 0 6.3 2.9 6.3 6.6 0 4.4-4.3 9.2-6.3 9.2s-6.3-4.8-6.3-9.2c0-3.7 2.8-6.6 6.3-6.6Z"/><path d="M8.3 10.6c.9-1.2 2-1.2 2.9 0"/><path d="M12.8 10.6c.9-1.2 2-1.2 2.9 0"/><path d="M10.7 15.4h2.6"/>' },
    { id: 'flower', paths: '<circle cx="12" cy="12" r="2.5"/><path d="M12 9.5c0-2.6 1-4 2.6-4s2.1 3.2-.5 5"/><path d="M12 14.5c0 2.6-1 4-2.6 4s-2.1-3.2.5-5"/><path d="M9.5 12c-2.6 0-4-1-4-2.6s3.2-2.1 5 .5"/><path d="M14.5 12c2.6 0 4 1 4 2.6s-3.2 2.1-5-.5"/>' },
    { id: 'leaf', paths: '<path d="M5.4 18.6c-.6-7.8 4.6-13 13.2-13 .4 8-5 13.6-13.2 13Z"/><path d="M5.8 18.2c2.4-4 5.9-6.9 9.8-8.4"/>' },
    { id: 'headset', paths: '<path d="M4.6 15v-2.6a7.4 7.4 0 0 1 14.8 0V15"/><rect x="2.9" y="13.9" width="4.2" height="6.2" rx="2.1"/><rect x="16.9" y="13.9" width="4.2" height="6.2" rx="2.1"/>' },
    { id: 'mushroom', paths: '<path d="M4.3 12.4c0-4 3.5-7 7.7-7s7.7 3 7.7 7c0 1-1 1.6-2.4 1.6H6.7c-1.4 0-2.4-.6-2.4-1.6Z"/><path d="M9.5 14v4.3c0 1.2 1.1 2.2 2.5 2.2s2.5-1 2.5-2.2V14"/>' },
    { id: 'shield', paths: '<path d="M12 3.4 19 6v5.6c0 4.6-3.1 7.9-7 8.9-3.9-1-7-4.3-7-8.9V6l7-2.6Z"/><path d="m9.2 12 2 2 3.6-3.8"/>' },
    { id: 'star', paths: '<path d="m12 4 2.4 5.1 5.4.8-3.9 3.8 1 5.5-4.9-2.7-4.9 2.7 1-5.5L4.2 9.9l5.4-.8L12 4Z"/>' }
  ];

  var EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🙏', '🎉', '🔥', '💯', '🤔', '😊', '🥳', '🤯', '🤣', '🙌', '✨'];

  var el = function (id) { return document.getElementById(id); };

  var state = {
    token: '',
    user: null,
    myId: '',
    isAdmin: false,
    rooms: [],
    activeId: '',
    avatars: {},
    messages: {},
    conns: {},
    typingUsers: new Map(),
    typingTimer: null,
    renderHtml: false,
    historyLimit: 50,
    pendingFiles: [],
    uploading: false,
    regAvatar: '',
    setAvatar: '',
    lastRenderedTs: 0,
    pendingRoomId: '',
    editingRoom: null,
    roomFormMode: 'create',
    authMode: 'login',
    friendTab: 'online',
    friendQuery: '',
    friends: null,
    friendsLoading: false,
    theme: 'light',
    lang: 'zh',
    pendingJoinId: '',
    inviteRequired: true,
    dmRooms: [],
  };

  // ---------------- 主题 / 语言 ----------------
  // 颜色：浅色（白）与深色（黑）两套，统一在 CSS 变量里；这里只切 body 上的标记
  function applyTheme(next, persist) {
    if (next === 'dark' || next === 'light') state.theme = next;
    document.body.setAttribute('data-theme', state.theme);
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', state.theme === 'dark' ? '#0b0b0c' : '#ffffff');
    document.querySelectorAll('[data-theme-btn]').forEach(function (b) {
      b.setAttribute('aria-pressed', state.theme === 'dark' ? 'true' : 'false');
      b.setAttribute('title', state.theme === 'dark' ? '浅色模式' : '深色模式');
      var useDark = b.querySelector('.ic-moon');
      var useLight = b.querySelector('.ic-sun');
      if (useDark) useDark.style.display = state.theme === 'dark' ? 'none' : '';
      if (useLight) useLight.style.display = state.theme === 'dark' ? '' : 'none';
    });
    var frame = document.getElementById('wb-frame');
    if (frame && frame.contentWindow) {
      try { frame.contentWindow.postMessage({ type: 'zcd-theme', theme: state.theme }, '*'); } catch (e) {}
    }
    if (persist) { try { localStorage.setItem('zcd_theme', state.theme); } catch (e) {} }
  }

  function toggleTheme() {
    applyTheme(state.theme === 'dark' ? 'light' : 'dark', true);
  }

  // 中文/英文：界面文案逐节点替换，保留原始中文，切回来时还原
  var I18N = {
    dict: {
      '新建群组': 'New group',
      '搜索': 'Search',
      '公共频道': 'Public',
      '我的群组': 'My groups',
      '公共画板': 'Public boards',
      '私人画板': 'My boards',
      '私聊': 'Direct messages',
      '还没有': 'None yet',
      '发消息': 'Message',
      '发送': 'Send',
      '表情': 'Emoji',
      '群组设置': 'Group settings',
      '收起 / 展开侧栏': 'Collapse sidebar',
      '查看好友': 'Friends',
      '加入群组': 'Join a group',
      '群组管理': 'Admin',
      '正在连接...': 'Connecting…',
      '账号': 'Account',
      '昵称': 'Nickname',
      '密码': 'Password',
      '昵称（可选）': 'Nickname (optional)',
      '管理员密码': 'Admin password',
      '确认密码': 'Confirm password',
      '邀请码': 'Invite code',
      '头像': 'Avatar',
      '登录': 'Sign in',
      '去注册': 'Sign up',
      '还没有账号？': 'No account yet?',
      '创建账号': 'Create account',
      '已有账号？': 'Already registered?',
      '去登录': 'Sign in',
      '注册并进入': 'Create & enter',
      '设置密码（至少 6 位）': 'Set password (6+ chars)',
      '已经有账号了？': 'Already have an account?',
      '导入图片': 'Upload image',
      '或选一个线稿': 'or pick a line icon',
      '聊天 + 无限画布': 'Chat + infinite canvas',
      '一个站点，两件事': 'One site, two things',
      '频道聊天与无限画板放在同一处：登录一次，在群里说话、建私人频道、拉上朋友在画布上一起画。': 'Channel chat and an infinite canvas in one place. Sign in once, talk in groups, start private rooms, and draw together on a shared board.',
      '聊天': 'Chat',
      '公共频道、私人群组、好友私聊，支持发送图片与文件': 'Public channels, private groups, direct messages, with image and file sharing',
      '无限画布、压感笔迹、形状与文字，多人实时同步': 'Infinite canvas, pressure strokes, shapes and text, live multiplayer sync',
      '云端': 'Cloud',
      '账号、消息、画板都存在云端，换设备看到同一份': 'Accounts, messages and boards live in the cloud — any device sees the same thing',
      '发送图片或文件': 'Send image or file',
      '发送中…': 'Sending…',
      '图片': 'Image',
      '文件': 'File',
      '移除': 'Remove',
      '文件太大，单个最大': 'File too large, max per file',
      '上传失败': 'Upload failed',
      '设置': 'Settings',
      '个人信息': 'Profile',
      '关于': 'About',
      '保存修改': 'Save',
      '修改密码': 'Change password',
      '更新密码': 'Update password',
      '当前密码': 'Current password',
      '显示': 'Display',
      '渲染富文本（Markdown / HTML）': 'Render rich text (Markdown / HTML)',
      '加载历史条数': 'History limit',
      '退出登录': 'Sign out',
      '注销账号': 'Delete account',
      '管理员': 'Admin',
      '成员': 'Member',
      '在线': 'Online',
      '关注': 'Follow',
      '已关注': 'Following',
      '取消关注': 'Unfollow',
      '私聊': 'Message',
      '语言': 'Language',
      '深色模式': 'Dark',
      '浅色模式': 'Light',
      '公共': 'Public',
      '删除': 'Delete',
      '重命名': 'Rename',
      '取消': 'Cancel',
      '确定': 'OK',
      '保存': 'Save',
      '批量创建协作者': 'Bulk-create teammates',
      '一行一个，用空格或逗号分开账号和密码': 'One per line: username password',
      '创建': 'Create',
      '返回': 'Back',
      '2-16 位字母或数字': '2–16 letters or digits',
      '请输入密码': 'Enter password',
      '聊天中显示的名字': 'Display name',
      '请输入邀请码': 'Invite code',
      '至少 6 位': 'At least 6 characters',
      '再次输入新密码': 'Repeat new password',
      '再次输入密码': 'Repeat password',
      '新密码（至少 6 位）': 'New password (6+ chars)',
      '搜索会话或群组': 'Search chats or groups',
      '加入群组': 'Join a group',
      '收起 / 展开侧栏': 'Collapse sidebar',
      '群组设置': 'Group settings',
      '群组名称': 'Group name',
      '群组密码': 'Group password',
      '保存修改': 'Save changes',
      '当前密码': 'Current password',
      '登录账号': 'Account',
      '全部好友': 'All',
      '正在加载...': 'Loading…',

      // —— 补全遗漏词条（设置抽屉 / 各类弹窗 / 关于面板）——
      '未登录': 'Not signed in',
      '点击进入设置': 'Tap to open settings',
      '大厅': 'Lobby',
      '还没有管理员账号，先设置一个密码': 'No admin account yet — set a password first',
      '只有设置的人能成为管理员': 'Only whoever sets it becomes the admin',
      '创建管理员并进入': 'Create admin and enter',
      '没有邀请码？联系': 'No invite code? Contact',
      '图片会自动裁成方形并压缩': 'The image is cropped to a square and compressed',
      '协作者': 'Collaborators',
      '账号与数据': 'Account and data',
      '一个跑在 Cloudflare Workers 上的轻量实时聊天室：每个群组是一个独立的 Durable Object，消息与账号都存放在云端，换设备登录也能看到同一份数据。': 'A lightweight realtime chat on Cloudflare Workers. Each group is its own Durable Object; messages and accounts live in the cloud, so any device sees the same history.',
      '账号、昵称、头像、密码哈希存放在 Cloudflare（Durable Object）': 'Account, nickname, avatar and password hash live in Cloudflare Durable Objects',
      '密码用 PBKDF2-SHA256 加盐哈希，任何地方都不保存明文': 'Passwords are salted and hashed with PBKDF2-SHA256; no plaintext is ever stored',
      '聊天记录每个群组保留最近 100 条': 'Each group keeps its latest 100 messages',
      '登录状态有效期 7 天，换浏览器需要重新登录': 'A sign-in lasts 7 days; another browser needs a new sign-in',
      '管理员可以删除其他账号；普通用户可以注销自己的账号，账号一经删除不可恢复': 'Admins can delete other accounts; users can delete their own. Deletion is permanent',
      '群组': 'Groups',
      '公共群组：所有登录用户都能进入': 'Public groups: any signed-in user can enter',
      '私人群组：需要密码才能加入': 'Private groups: password needed to join',
      '注册需要邀请码，联系': 'Registration needs an invite code. Contact',
      '获取。': 'to get one.',
      '退出后本机不再保留登录状态，下次需要重新输入账号密码。注销账号会永久删除账号与关注关系，无法恢复。': 'Signing out clears this device’s session. Deleting your account permanently removes it and all follows, with no recovery.',
      '私人群组需要密码，其他人加入时输入密码即可。': 'Private groups need a password to join.',
      '设为公共群组（所有人可见、无需密码）': 'Make it public (visible to all, no password)',
      '进入密码': 'Entry password',
      '清除已有密码': 'Clear existing password',
      '加入群组': 'Join group',
      '查找': 'Search',
      '输入群组密码': 'Enter group password',
      '该群组设置了进入密码。': 'This group requires a password.',
      '进入': 'Enter',
      '好友': 'Friends',
      '「在线」是最近 5 分钟活跃的人，「已关注」是你标记过的人，点关注键可随时取消。管理员可以删除其他人的账号。': '“Online” means active in the last 5 minutes. “Following” lists people you marked; tap again to unfollow. Admins can delete other accounts.',
      '关闭': 'Close',
      '账号、头像与关注关系会被永久删除，无法恢复。已发出的聊天记录会保留。': 'Your account, avatar and follows will be permanently deleted. Messages already sent stay.',
      '确认注销': 'Delete account',
      '管理员可以修改任意群组的名称与密码，或直接删除。删除会连同该群的聊天记录一起清除。': 'Admins can rename any group, change its password, or delete it. Deleting also wipes that group’s messages.',
      '一行一个，账号和密码用空格或逗号分开。建好的账号会自动加入你的私人群聊和私人画板，对方用这组账号直接登录即可。': 'One per line: username and password separated by a space or comma. New accounts join your private chat and board automatically.',
      '账号操作': 'Account',
      '退出后本机不再保留登录状态，下次需要重新输入账号密码。注销账号会永久删除账号、关注关系与私人画板，无法恢复。': 'Signing out clears this device. Deleting your account permanently removes it, its follows and private boards.',
      'zchat&draw 是一个跑在 Cloudflare Workers 上的实时聊天 + 无限画布。账号、消息、画板都存在云端，换设备登录看到的是同一份。': 'zchat&draw is a realtime chat plus infinite canvas on Cloudflare Workers. Accounts, messages and boards all live in the cloud, so any device sees the same thing.',
      '每个群组保留最近 100 条聊天记录，登录状态有效期 7 天': 'Each group keeps its latest 100 messages; a sign-in lasts 7 days',
      '账号注销后无法恢复，名下的私人画板会一并删除': 'A deleted account cannot be restored, and its private boards go with it',
      '公共群组：所有人都能进，只有管理员能创建，不需要密码': 'Public groups: open to everyone, admin-created, no password',
      '私人群组：需要密码才能加入，密码由群主设置': 'Private groups: joining needs a password set by the owner',
      '群主可以「暂停加入」，暂停后新人进不来，已在群里的照常': 'Owners can pause joining: no newcomers, existing members keep access',
      '画板': 'Boards',
      '隐藏对话栏': 'Hide chats',
      '隐藏画板栏': 'Hide boards',
      '显示画板栏': 'Show boards',
      '每个聊天室最多挂 3 块画板，由群主新建或连接': 'Each chat room holds up to 3 boards, created or linked by the owner',
      '只能连接自己名下的画板，画板顶部会标明归属于哪个聊天室': 'You can only link boards you own; the board header shows which chat it belongs to',
      '超过 3 块时先移出一块旧的，再挂新的': 'With 3 already linked, remove one before adding another',
      '双人私聊同样可以挂画板': 'Direct chats can hold boards too',
      '私人群组需要密码，其他人加入时输入密码即可；公共群组只有管理员能建，谁都能进。': 'Private groups need a password to join. Public groups can only be created by admins and anyone can enter.',
      '暂停加入（新成员暂时不能加入，已加入的照常）': 'Pause joining (no newcomers, existing members unaffected)',
      '新建画板': 'New board',
      '连接已有': 'Link existing',
      '公共群组': 'Public groups',
      '私有群组': 'Private groups',
      '需要密码': 'Password',
      '已关闭加入': 'Joining paused',
      '群主暂停了加入': 'Owner paused joining',
      '连接已有画板': 'Link an existing board',
      '只显示你自己名下、还没归属任何聊天室的画板。': 'Only boards you own that are not yet linked to any chat room.',
      '暂无': 'None',
      '加入': 'Join',
      '打开': 'Open',
      '移出': 'Remove',
      '已在群里': 'Joined',
      '群主': 'Owner',
      '还没有画板': 'No boards yet',
      '每个聊天室最多 3 块画板。挂上的画板会出现在这个群的顶部。': 'Up to 3 boards per chat. Linked boards appear at the top of this group.',
      '只有群主可以给这个群挂画板。': 'Only the group owner can link boards here.',
      '只有群主可以挂画板': 'Only the owner can link boards',
      '只能挂自己名下的画板': 'You can only link your own boards',
      '这块画板已经属于别的聊天室': 'This board already belongs to another chat',
      '每个聊天室最多 3 块，先移出一块': 'Up to 3 per chat, remove one first',
      '聊天室不存在': 'Chat room not found',
      '登录状态失效了': 'Session expired',
      '操作失败': 'Something went wrong',
      '连接': 'Link',
      '新画板名称': 'New board name',
      '没有空闲的私人画板，先新建一块。': 'No free private boards. Create one first.',
      '已关闭': 'Closed',
      '画板 3 块': '3 boards',
    },
    t: function (k) { return state.lang === 'en' ? (this.dict[k] || k) : k; },
    // 把一段文字按字典翻译；英文状态下只处理完全匹配，避免误伤用户消息
    tr: function (text) {
      if (state.lang !== 'en') return null;
      var key = String(text).trim();
      if (!key) return null;
      return this.dict[key] || null;
    }
  };

  // 走查界面文字节点：第一次翻译时把原文记在 __zh 上，切回中文就还原
  function walkText(root, fn) {
    if (!root) return;
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode: function (node) {
        if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
        var p = node.parentElement;
        if (!p) return NodeFilter.FILTER_REJECT;
        var tag = p.tagName;
        if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'TEXTAREA') return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    var nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach(fn);
  }

  function applyLang(next, persist) {
    if (next === 'zh' || next === 'en') state.lang = next;
    document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';

    var zh = state.lang !== 'en';
    // 整个 body 都走一遍：设置抽屉、各种弹窗都在 #app 外面，
    // 只遍历 #app 会漏掉一大片。用户自己产生的内容（消息正文、昵称、群名）跳过。
    var SKIP = '.msg-text,.msg-name,.msg-time,.conv-name,.conv-last,.friend-name,.room-name,.board-name,.dm-preview,.wb-name,.wb-room,#zcd-fatal';
    var roots = [document.body];
    roots.forEach(function (root) {
      if (!root) return;
      walkText(root, function (node) {
        var pe = node.parentElement;
        try { if (pe && pe.closest && pe.closest(SKIP)) return; } catch (e) { return; }
        if (zh) {
          if (node.__zh) { node.nodeValue = node.__zh; delete node.__zh; }
        } else {
          var out = I18N.tr(node.nodeValue);
          if (out) {
            if (!node.__zh) node.__zh = node.nodeValue;
            var lead = node.nodeValue.match(/^\\s*/)[0];
            var tail = node.nodeValue.match(/\\s*$/)[0];
            node.nodeValue = lead + out + tail;
          }
        }
      });
      root.querySelectorAll('[placeholder], [title]').forEach(function (el2) {
        ['placeholder', 'title'].forEach(function (attr) {
          var cur = el2.getAttribute(attr);
          if (!cur) return;
          var key = '__' + attr + 'Zh';
          if (zh) {
            if (el2[key]) { el2.setAttribute(attr, el2[key]); delete el2[key]; }
          } else {
            var out2 = I18N.tr(cur);
            if (out2) {
              if (!el2[key]) el2[key] = cur;
              el2.setAttribute(attr, out2);
            }
          }
        });
      });
    });

    document.querySelectorAll('[data-lang-btn]').forEach(function (b) {
      b.textContent = state.lang === 'zh' ? 'EN' : '中';
      b.setAttribute('title', state.lang === 'zh' ? 'Switch to English' : '切换为中文');
    });

    var frame = document.getElementById('wb-frame');
    if (frame && frame.contentWindow) {
      try { frame.contentWindow.postMessage({ type: 'zcd-lang', lang: state.lang }, '*'); } catch (e) {}
    }
    if (persist) { try { localStorage.setItem('zcd_lang', state.lang); } catch (e) {} }
  }

  function toggleLang() {
    applyLang(state.lang === 'zh' ? 'en' : 'zh', true);
  }

  // ---------------- 工具 ----------------
  function escapeHtml(value) {
    if (typeof value !== 'string') value = String(value == null ? '' : value);
    return value
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function firstChar(name) {
    var text = String(name || '?').trim();
    if (!text) return '?';
    var ch = text.charAt(0);
    if (/[a-zA-Z]/.test(ch)) return ch.toUpperCase();
    return ch;
  }

  function colorFor(name) {
    var palette = ['#33333a', '#4a3f36', '#37423c', '#453a44', '#3f3b33', '#2f3437', '#4a3630', '#3d3a47', '#33403c', '#45413a'];
    var text = String(name || '');
    var hash = 0;
    for (var i = 0; i < text.length; i++) hash = (hash * 31 + text.charCodeAt(i)) % 100000;
    return palette[hash % palette.length];
  }

  // ---------------- 极简富文本 ----------------
  // 以前这里靠 CDN 的 marked + DOMPurify。jsDelivr 在国内经常连不上，
  // 那两个 defer 脚本会把 DOMContentLoaded 一起拖住，整页按钮就全死了。
  // 现在自己渲染：先整体转义，再做有限几种标记，天然没有 XSS 面。
  function renderRich(text) {
    var BT = String.fromCharCode(96);
    var raw = String(text == null ? '' : text);
    var lines = raw.split('\\n');
    var out = [];
    var inCode = false;
    var buf = [];

    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (line.slice(0, 3) === BT + BT + BT) {
        if (inCode) {
          out.push('<pre><code>' + escapeHtml(buf.join('\\n')) + '</code></pre>');
          buf = [];
          inCode = false;
        } else {
          inCode = true;
        }
        continue;
      }
      if (inCode) { buf.push(line); continue; }
      out.push(inlineMd(line));
    }
    if (inCode) out.push('<pre><code>' + escapeHtml(buf.join('\\n')) + '</code></pre>');
    return out.join('<br>');
  }

  function inlineMd(line) {
    var BT = String.fromCharCode(96);
    var out = escapeHtml(line);

    // 行内代码先把内容抽出来占位，避免里面的 * 被当成粗体
    var codes = [];
    out = out.replace(new RegExp(BT + '([^' + BT + ']+)' + BT, 'g'), function (_, c) {
      codes.push(c);
      return String.fromCharCode(1) + (codes.length - 1) + String.fromCharCode(2);
    });

    out = out.replace(/\\*\\*([^*]+)\\*\\*/g, '<b>$1</b>');
    out = out.replace(/__([^_]+)__/g, '<b>$1</b>');
    out = out.replace(/~~([^~]+)~~/g, '<s>$1</s>');
    out = out.replace(/(^|\\s)\\*([^*]+)\\*/g, '$1<i>$2</i>');
    out = out.replace(/\\[([^\\]]+)\\]\\((https?:\\/\\/[^\\s)]+)\\)/g, function (_, label, url) {
      return '<a href="' + url + '" target="_blank" rel="noopener noreferrer">' + label + '</a>';
    });

    var markRe = new RegExp(String.fromCharCode(1) + '([0-9]+)' + String.fromCharCode(2), 'g');
    out = out.replace(markRe, function (_, idx) {
      return '<code>' + codes[Number(idx)] + '</code>';
    });
    return out;
  }

  function iconSvg(name) {
    var body = ICONS[name] || ICONS.dot;
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + body + '</svg>';
  }

  function iconSvgPathOnly(paths) {
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + paths + '</svg>';
  }

  function paintIcons(root) {
    var scope = root || document;
    var nodes = scope.querySelectorAll('[data-icon]');
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      if (node.getAttribute('data-painted') === '1') continue;
      node.innerHTML = iconSvg(node.getAttribute('data-icon'));
      node.setAttribute('data-painted', '1');
    }
  }

  function avatarIconById(id) {
    for (var i = 0; i < AVATAR_ICONS.length; i++) {
      if (AVATAR_ICONS[i].id === id) return AVATAR_ICONS[i];
    }
    return AVATAR_ICONS[0];
  }

  var iconAvatarCache = {};
  function iconAvatarUrl(id) {
    if (iconAvatarCache[id]) return Promise.resolve(iconAvatarCache[id]);
    return new Promise(function (resolve) {
      var item = avatarIconById(id);
      var svg = '<svg xmlns="http://www.w3.org/2000/svg" width="72" height="72" viewBox="0 0 72 72">' +
        '<rect width="72" height="72" rx="12" fill="#232327"/>' +
        '<g transform="translate(14 14) scale(1.83)" fill="none" stroke="#d4d4d8" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">' +
        item.paths + '</g></svg>';
      var img = new Image();
      img.onload = function () {
        try {
          var canvas = document.createElement('canvas');
          canvas.width = 72;
          canvas.height = 72;
          var ctx = canvas.getContext('2d');
          ctx.drawImage(img, 0, 0, 72, 72);
          var url = canvas.toDataURL('image/png');
          iconAvatarCache[id] = url;
          resolve(url);
        } catch (e) {
          resolve('');
        }
      };
      img.onerror = function () { resolve(''); };
      img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
    });
  }

  function safeAvatar(value) {
    if (typeof value !== 'string') return '';
    if (value.indexOf('data:image/') === 0) {
      var lower = value.toLowerCase();
      var ok = lower.indexOf('data:image/png;base64,') === 0 ||
        lower.indexOf('data:image/jpeg;base64,') === 0 ||
        lower.indexOf('data:image/jpg;base64,') === 0 ||
        lower.indexOf('data:image/gif;base64,') === 0 ||
        lower.indexOf('data:image/webp;base64,') === 0;
      return ok ? value : '';
    }
    if (value.indexOf('https://') === 0 || value.indexOf('http://') === 0) return value;
    return value.slice(0, 8);
  }

  function buildAvatar(avatar, name, sizeClass) {
    var box = document.createElement('div');
    box.className = 'av ' + (sizeClass || 'av-40');
    var safe = safeAvatar(avatar || '');
    if (safe.indexOf('data:image/') === 0 || safe.indexOf('http') === 0) {
      var img = document.createElement('img');
      img.src = safe;
      img.alt = '';
      box.appendChild(img);
    } else if (safe) {
      box.classList.add('av-emoji');
      box.textContent = safe;
    } else {
      box.classList.add('av-letter');
      box.style.background = colorFor(name);
      box.textContent = firstChar(name);
    }
    return box;
  }

  function roomAvatar(room, sizeClass) {
    var box = document.createElement('div');
    box.className = 'av room-av ' + (sizeClass || 'av-42');
    box.innerHTML = iconSvg(room.icon || 'chat');
    return box;
  }

  function pad2(n) { return n < 10 ? '0' + n : '' + n; }

  function listTime(ts) {
    if (!ts) return '';
    var d = new Date(ts);
    var now = new Date();
    if (d.toDateString() === now.toDateString()) return pad2(d.getHours()) + ':' + pad2(d.getMinutes());
    var yesterday = new Date(now.getTime() - 86400000);
    if (d.toDateString() === yesterday.toDateString()) return '昨天';
    return (d.getMonth() + 1) + '月' + d.getDate() + '日';
  }

  function dayText(ts) {
    var d = new Date(ts);
    var now = new Date();
    var clock = pad2(d.getHours()) + ':' + pad2(d.getMinutes());
    if (d.toDateString() === now.toDateString()) return clock;
    var yesterday = new Date(now.getTime() - 86400000);
    if (d.toDateString() === yesterday.toDateString()) return '昨天 ' + clock;
    return (d.getMonth() + 1) + '月' + d.getDate() + '日 ' + clock;
  }

  function readJSON(key, fallback) {
    try {
      var raw = localStorage.getItem(key);
      if (!raw) return fallback;
      var parsed = JSON.parse(raw);
      return parsed == null ? fallback : parsed;
    } catch (e) {
      return fallback;
    }
  }

  function writeJSON(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) {}
  }

  function fileToAvatar(file) {
    return new Promise(function (resolve, reject) {
      if (!file || !file.type || file.type.indexOf('image/') !== 0) {
        reject(new Error('请选择图片文件'));
        return;
      }
      if (file.size > 12 * 1024 * 1024) {
        reject(new Error('图片太大，请选择 12MB 以内的图片'));
        return;
      }
      var reader = new FileReader();
      reader.onload = function () {
        var img = new Image();
        img.onload = function () {
          try {
            var size = 72;
            var canvas = document.createElement('canvas');
            canvas.width = size;
            canvas.height = size;
            var ctx = canvas.getContext('2d');
            ctx.fillStyle = '#111113';
            ctx.fillRect(0, 0, size, size);
            var scale = Math.max(size / img.width, size / img.height);
            var w = img.width * scale;
            var h = img.height * scale;
            ctx.drawImage(img, (size - w) / 2, (size - h) / 2, w, h);
            resolve(canvas.toDataURL('image/jpeg', 0.74));
          } catch (err) {
            reject(new Error('图片处理失败'));
          }
        };
        img.onerror = function () { reject(new Error('图片解析失败')); };
        img.src = reader.result;
      };
      reader.onerror = function () { reject(new Error('读取文件失败')); };
      reader.readAsDataURL(file);
    });
  }

  function toast(text) {
    var layer = el('toast-layer');
    var node = document.createElement('div');
    node.className = 'toast';
    node.textContent = text;
    layer.appendChild(node);
    setTimeout(function () {
      if (node.parentNode) node.parentNode.removeChild(node);
    }, 2600);
  }

  function api(path, body) {
    var opts = { method: 'GET', headers: {} };
    if (body) {
      opts.method = 'POST';
      opts.headers['content-type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (res) {
      return res.json().then(function (data) {
        return data || {};
      }).catch(function () {
        return { ok: false, error: '服务返回异常' };
      });
    }).catch(function () {
      return { ok: false, error: '网络异常，请稍后再试' };
    });
  }

  function authApi(body) {
    return api('/chat/api/auth', body);
  }

  function roomApi(body) {
    body = body || {};
    body.token = state.token;
    return api('/chat/api/rooms', body);
  }

  // ---------------- 登录 / 注册 / 首次初始化 ----------------
  function setAuthMode(mode) {
    var prev = state.authMode;
    state.authMode = mode;
    if (mode === 'register' && prev !== 'register') {
      var last = '';
      try { last = localStorage.getItem(LS.lastUser) || ''; } catch (e) {}
      if (last && el('auth-user').value === last) el('auth-user').value = '';
    }
    el('auth-card').className = 'auth-card mode-' + mode;
    el('auth-submit').textContent = mode === 'register' ? '注册并进入' : '登录';
    el('auth-pass').placeholder = mode === 'register' ? '设置密码（至少 6 位）' : '请输入密码';
    el('auth-error').textContent = '';
    el('auth-toggle').textContent = mode === 'register' ? '去登录' : '去注册';
    var hint = el('auth-switch').querySelector('.login-only');
    if (hint) hint.textContent = mode === 'register' ? '已经有账号了？' : '还没有账号？';
    // 切到英文时，上面这些动态文案要重新翻一遍，否则会掉回中文
    if (state.lang === "en") applyLang("en", false);
  }

  function renderRegAvatar() {
    var preview = el('reg-avatar-preview');
    preview.innerHTML = '';
    preview.appendChild(buildAvatar(state.regAvatar, el('auth-nick').value || el('auth-user').value || 'Z', 'av-64'));
  }

  function renderIconRow(rowId, current, onPick) {
    var row = el(rowId);
    row.innerHTML = '';
    AVATAR_ICONS.forEach(function (item) {
      var box = document.createElement('div');
      box.className = 'av av-pick' + (iconAvatarCache[item.id] && current === iconAvatarCache[item.id] ? ' sel' : '');
      box.innerHTML = iconSvgPathOnly(item.paths);
      box.addEventListener('click', function () {
        iconAvatarUrl(item.id).then(function (url) {
          if (!url) return;
          onPick(url);
        });
      });
      row.appendChild(box);
    });
  }

  function renderRegIconRow() {
    renderIconRow('reg-icon-row', state.regAvatar, function (url) {
      state.regAvatar = url;
      renderRegAvatar();
      renderRegIconRow();
    });
  }

  function renderSetIconRow() {
    renderIconRow('set-icon-row', state.setAvatar, function (url) {
      state.setAvatar = url;
      renderSetAvatar();
      renderSetIconRow();
    });
  }

  function showAuthError(text) {
    el('auth-error').textContent = text || '';
  }

  function submitSetup() {
    var pass = el('setup-pass').value || '';
    var pass2 = el('setup-pass2').value || '';
    var nick = (el('setup-nick').value || '').trim();
    var box = el('setup-error');
    box.textContent = '';
    if (pass.length < 6) { box.textContent = '密码至少 6 位'; return; }
    if (pass !== pass2) { box.textContent = '两次输入的密码不一致'; return; }
    var btn = el('setup-submit');
    btn.disabled = true;
    authApi({ action: 'setup', password: pass, nickname: nick || '管理员' }).then(function (res) {
      btn.disabled = false;
      if (!res.ok) { box.textContent = res.error || '创建失败'; return; }
      adoptSession(res);
      toast('管理员账号已创建');
    });
  }

  function submitAuth() {
    var username = (el('auth-user').value || '').trim();
    var password = el('auth-pass').value || '';
    showAuthError('');
    if (!username) { showAuthError('请输入账号'); return; }
    if (password.length < 6) { showAuthError('密码至少 6 位'); return; }

    var btn = el('auth-submit');
    btn.disabled = true;

    if (state.authMode === 'register') {
      var nickname = (el('auth-nick').value || '').trim();
      var invite = (el('auth-invite').value || '').trim();
      if (!/^[A-Za-z0-9_]{2,16}$/.test(username)) {
        btn.disabled = false;
        showAuthError('账号需为 2-16 位字母、数字或下划线');
        return;
      }
      if (username.toLowerCase() === 'admin') {
        btn.disabled = false;
        showAuthError('admin 为系统保留账号');
        return;
      }
      if (!nickname) {
        btn.disabled = false;
        showAuthError('请输入昵称');
        return;
      }
      if (!invite && state.inviteRequired) {
        btn.disabled = false;
        showAuthError('请输入邀请码，可联系 zhangzhangfish@163.com 获取');
        return;
      }
      authApi({
        action: 'register',
        username: username,
        nickname: nickname,
        password: password,
        invite: invite,
        avatar: state.regAvatar || ''
      }).then(function (res) {
        btn.disabled = false;
        if (!res.ok) {
          showAuthError(res.error || '注册失败');
          return;
        }
        adoptSession(res);
        toast('注册成功，欢迎加入');
      });
      return;
    }

    authApi({ action: 'login', username: username, password: password }).then(function (res) {
      btn.disabled = false;
      if (!res.ok) {
        showAuthError(res.error || '登录失败');
        return;
      }
      adoptSession(res);
    });
  }

  // ================= 画板区（合进来的模块） =================
  // 账号由聊天这边统一，白板令牌通过 /api/bridge 换，用户不用登录第二次。
  var wbToken = '';
  var wbBoards = [];

  var WB_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
    '<path d="M4 20h4L18 10a2.1 2.1 0 0 0-3-3L5 17v3z"/><path d="M14.5 6.5l3 3"/></svg>';

  function wbPost(path, body) {
    return fetch(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body || {})
    }).then(function (r) { return r.json(); });
  }

  var wbBridgeDone = false;
  function wbBridge() {
    if (wbToken && wbBridgeDone) return Promise.resolve(wbToken);
    return wbPost('/api/bridge', { token: state.token })
      .then(function (res) {
        if (res && res.ok) {
          wbToken = res.token;
          wbBridgeDone = true;
          try { localStorage.setItem('wb.token', wbToken); } catch (e) {}
        }
        return wbToken;
      })
      .catch(function () { return wbToken || ''; });
  }

  function loadBoardSection() {
    return wbBridge().then(function (tk) {
      if (!tk) return;
      return wbPost('/api/boards', { token: tk })
        .then(function (res) {
          if (res && res.ok) {
            wbBoards = res.boards || [];
            renderBoardSection();
          }
        })
        .catch(function () {});
    });
  }

  function renderBoardSection() {
    var panel = el('wb-panel');
    if (!panel) return;

    var pub = [];
    var own = [];
    var byRoom = {};
    (wbBoards || []).forEach(function (b) {
      var rid = b.chatRoomId || '';
      if (rid) {
        if (!byRoom[rid]) byRoom[rid] = [];
        byRoom[rid].push(b);
      } else if (b.kind === 'public') {
        pub.push(b);
      } else {
        own.push(b);
      }
    });

    function itemHtml(b) {
      var menu = b.canManage
        ? '<button class="wb-more" data-more="' + b.id + '" title="重命名 / 删除">' +
          '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/></svg>' +
          '</button>'
        : '';
      return '<div class="wb-item" data-id="' + b.id + '">' + WB_ICON +
        '<span class="wb-name">' + escapeHtml(b.name || '未命名') + '</span>' + menu + '</div>';
    }

    function roomGroup(title, list) {
      var h = '<div class="wb-head wb-room-head"><span class="wb-room">' +
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
        '<path d="M21 11.5a8.4 8.4 0 0 1-8.5 8.3 9 9 0 0 1-3.4-.6L4 21l1.8-4.4a8 8 0 0 1-1.3-4.6A8.4 8.4 0 0 1 13 3.7 8.4 8.4 0 0 1 21 11.5Z"/></svg>' +
        escapeHtml(title || '聊天室') + '</span></div>';
      return h + list.map(itemHtml).join('');
    }

    function group(title, list, kind) {
      var h = '<div class="wb-head"><span>' + title + '</span>' +
        '<button class="wb-add" data-kind="' + kind + '" title="新建' + title + '">' +
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>' +
        '</button></div>';
      if (!list.length) return h + '<div class="wb-empty">还没有</div>';
      return h + list.map(itemHtml).join('');
    }

    // 顺序跟左栏会话一致：聊天室挂的画板归到所属会话下面，剩余没归属的再按公共/私人分组
    var html = '';
    var shown = {};
    (state.rooms || []).forEach(function (room) {
      var list = byRoom[room.id];
      if (!list || !list.length) return;
      shown[room.id] = true;
      html += roomGroup(room.name, list);
    });
    Object.keys(byRoom).forEach(function (rid) {
      if (shown[rid]) return;
      html += roomGroup(byRoom[rid][0].chatRoomName || '聊天室', byRoom[rid]);
    });
    html += group('公共画板', pub, 'public');
    html += group('私人画板', own, 'private');

    panel.innerHTML = html;

    panel.querySelectorAll('.wb-item').forEach(function (item) {
      item.addEventListener('click', function (e) {
        if (e.target.closest('.wb-more')) return;
        openBoardView(item.dataset.id);
      });
    });
    panel.querySelectorAll('.wb-more').forEach(function (btn) {
      btn.addEventListener('click', function (e) {
        e.stopPropagation();
        openBoardMenu(btn.dataset.more, btn);
      });
    });
    panel.querySelectorAll('.wb-add').forEach(function (btn) {
      btn.addEventListener('click', function () { createBoard(btn.dataset.kind); });
    });
  }

  // 画板条目的 ⋯ 菜单：重命名 / 删除（权限由后端返回的 canManage 决定）
  function openBoardMenu(id, anchor) {
    closeBoardMenu();
    var board = null;
    for (var i = 0; i < wbBoards.length; i++) {
      if (wbBoards[i].id === id) { board = wbBoards[i]; break; }
    }
    if (!board) return;

    var menu = document.createElement('div');
    menu.className = 'wb-menu';
    menu.id = 'wb-menu';
    menu.innerHTML =
      '<button data-act="rename">' + I18N.t('重命名') + '</button>' +
      '<button data-act="delete" class="danger">' + I18N.t('删除') + '</button>';
    document.body.appendChild(menu);

    var rect = anchor.getBoundingClientRect();
    menu.style.top = Math.min(rect.bottom + 6, window.innerHeight - 110) + 'px';
    menu.style.left = Math.min(rect.right - 120, window.innerWidth - 132) + 'px';

    menu.querySelector('[data-act="rename"]').addEventListener('click', function () {
      closeBoardMenu();
      var name = prompt(I18N.t('重命名'), board.name || '');
      if (!name || !name.trim() || name.trim() === board.name) return;
      wbPost('/api/renameBoard', { token: wbToken, boardId: board.id, name: name.trim() })
        .then(function (res) {
          if (!res || !res.ok) return alert((res && res.error) || '重命名失败');
          return loadBoardSection();
        })
        .catch(function () { alert('重命名失败'); });
    });

    menu.querySelector('[data-act="delete"]').addEventListener('click', function () {
      closeBoardMenu();
      if (!confirm('删除画板「' + (board.name || '') + '」？画布内容会一起清掉，无法恢复。')) return;
      wbPost('/api/deleteBoard', { token: wbToken, boardId: board.id })
        .then(function (res) {
          if (!res || !res.ok) return alert((res && res.error) || '删除失败');
          if (el('wb-frame') && el('wb-frame').src.indexOf(board.id) >= 0) closeBoardView();
          return loadBoardSection();
        })
        .catch(function () { alert('删除失败'); });
    });

    setTimeout(function () {
      document.addEventListener('click', closeBoardMenu, { once: true });
    }, 0);
  }

  function closeBoardMenu() {
    var m = el('wb-menu');
    if (m) m.remove();
  }

  function createBoard(kind) {
    if (kind === 'public' && !state.isAdmin) {
      alert('只有管理员能新建公共画板');
      return;
    }
    var name = prompt(kind === 'public' ? '公共画板名称' : '私人画板名称', '');
    if (!name) return;
    wbPost('/api/createBoard', { token: wbToken, name: name.trim(), kind: kind })
      .then(function (res) {
        if (!res || !res.ok) {
          alert((res && res.error) || '创建失败');
          return;
        }
        return loadBoardSection();
      })
      .catch(function () { alert('创建失败'); });
  }

  function openBoardView(id) {
    var view = el('wb-view');
    var frame = el('wb-frame');
    if (!view || !frame) return;
    frame.src = '/board?b=' + encodeURIComponent(id) +
      '&theme=' + encodeURIComponent(state.theme) +
      '&lang=' + encodeURIComponent(state.lang);
    view.classList.add('on');
    if (isMobile()) el('app').classList.add('boards-collapsed');
    document.querySelectorAll('#wb-panel .wb-item').forEach(function (n) {
      n.classList.toggle('active', n.dataset.id === id);
    });
  }

  // 调试钩子：控制台可以直接刷画板列表、打开某块板
  window.__wb = {
    refresh: function () { return loadBoardSection(); },
    open: openBoardView,
    close: closeBoardView,
    boards: function () { return wbBoards; },
    renderRich: renderRich,
    theme: function (t) { applyTheme(t, true); },
    lang: function (l) { applyLang(l, true); }
  };

  function closeBoardView() {
    var view = el('wb-view');
    if (view) view.classList.remove('on');
    document.querySelectorAll('#wb-panel .wb-item.active').forEach(function (n) {
      n.classList.remove('active');
    });
  }

  // 登录成功后统一收口：保存会话、切到主界面
  function adoptSession(res) {
    state.token = res.token;
    state.user = res.user;
    state.myId = res.user.id;
    state.isAdmin = !!res.user.isAdmin;
    try { localStorage.setItem(LS.lastUser, res.user.username); } catch (e) {}
    enterApp();
    loadBoardSection();
  }

  function enterApp() {
    state.regAvatar = state.user.avatar || '';
    el('auth-layer').style.display = 'none';
    el('app').style.display = 'flex';
    paintIcons();

    renderMeCard();
    loadSettings();
    bindAppEvents();
    updatePlaceholder();
    startPresence();

    if (state.isAdmin) {
      el('btn-admin').style.display = 'inline-flex';
      el('admin-flag').style.display = 'inline-flex';
      el('set-user').disabled = true;
    } else {
      el('btn-admin').style.display = 'none';
      el('admin-flag').style.display = 'none';
      el('set-user').disabled = false;
    }

    refreshRooms().then(loadDmRooms).then(function () {
      // 会话列表到位后再排一次画板栏，保证聊天室分组顺序与左栏一致
      if (wbBoards && wbBoards.length) renderBoardSection();
      var saved = localStorage.getItem(LS.active);
      var target = saved && roomById(saved) ? saved : '';
      if (!target) {
        for (var i = 0; i < state.rooms.length; i++) {
          var room = state.rooms[i];
          if (!room.locked || isUnlocked(room.id)) { target = room.id; break; }
        }
      }
      if (!target && state.rooms.length) target = state.rooms[0].id;
      if (target) openRoom(target);
    });
  }

  function renderMeCard() {
    if (!state.user) return;
    el('me-name').textContent = state.user.nickname || state.user.username;
    el('me-id').textContent = (state.isAdmin ? '管理员 · ' : '') + '@' + state.user.username;
    var box = el('me-avatar');
    box.innerHTML = '';
    box.appendChild(buildAvatar(state.user.avatar, state.user.nickname || state.user.username, 'av-44'));
  }

  function logout() {
    if (!confirm('确定要退出登录吗？')) return;
    var token = state.token;
    if (token) authApi({ action: 'logout', token: token });
    Object.keys(state.conns).forEach(closeConn);
    stopPresence();
    state.friends = null;
    state.friendQuery = '';
    state.friendTab = 'online';
    state.conns = {};
    state.token = '';
    state.user = null;
    state.myId = '';
    state.isAdmin = false;
    state.rooms = [];
    state.messages = {};
    state.avatars = {};
    state.activeId = '';
    el('app').style.display = 'none';
    el('auth-layer').style.display = 'flex';
    el('setup-block').style.display = 'none';
    el('auth-block').style.display = 'block';
    el('auth-pass').value = '';
    el('set-old-pass').value = '';
    el('set-new-pass').value = '';
    el('set-new-pass2').value = '';
    closeDrawer();
    setAuthMode('login');
    fillLastUser();
  }

  function fillLastUser() {
    var last = '';
    try { last = localStorage.getItem(LS.lastUser) || ''; } catch (e) {}
    if (last) el('auth-user').value = last;
  }

  // ---------------- 群组列表 ----------------
  function roomById(id) {
    for (var i = 0; i < state.rooms.length; i++) {
      if (state.rooms[i].id === id) return state.rooms[i];
    }
    return null;
  }

  function mergeRooms(list) {
    var prev = {};
    state.rooms.forEach(function (room) { prev[room.id] = room; });
    var seen = readJSON(LS.seen, {}) || {};
    state.rooms = list.map(function (item) {
      var old = prev[item.id];
      return {
        id: item.id,
        name: item.name,
        icon: item.icon || 'chat',
        group: item.group || '我的群组',
        locked: !!item.locked,
        visibility: item.visibility || 'public',
        builtin: !!item.builtin,
        ownerId: item.ownerId || '',
        ownerName: item.ownerName || '',
        mine: !!item.mine,
        joined: item.joined !== false,
        unread: old ? (old.unread || 0) : 0,
        online: old ? (old.online || 0) : 0,
        last: old ? (old.last || null) : null,
        seenTs: (old && old.seenTs) || seen[item.id] || Date.now()
      };
    });

    // 私聊会话接在频道后面（单独一组）
    state.dmRooms.forEach(function (dm) {
      var oldDm = prev[dm.id];
      state.rooms.push({
        id: dm.id,
        name: dm.nickname || dm.peer,
        icon: 'chat',
        group: I18N.t('私聊'),
        locked: false,
        visibility: 'private',
        builtin: false,
        ownerId: '',
        ownerName: dm.peer,
        mine: false,
        joined: true,
        dm: true,
        peer: dm.peer,
        unread: oldDm ? (oldDm.unread || 0) : 0,
        online: oldDm ? (oldDm.online || 0) : 0,
        last: oldDm ? (oldDm.last || null) : null,
        seenTs: (oldDm && oldDm.seenTs) || seen[dm.id] || Date.now()
      });
    });

    Object.keys(state.conns).forEach(function (rid) {
      if (!roomById(rid)) closeConn(rid);
    });

    renderConvs();
    updateHeader();
    if (state.activeId && !roomById(state.activeId)) {
      state.activeId = '';
      if (state.rooms.length) openRoom(state.rooms[0].id);
      else renderMessages();
    }
  }

  function refreshRooms() {
    return roomApi({ action: 'list' }).then(function (res) {
      if (!res || !res.ok || !Array.isArray(res.rooms)) return;
      mergeRooms(res.rooms);
    });
  }

  // ---------------- 私聊 ----------------
  function loadDmRooms() {
    if (!state.token) return Promise.resolve();
    return api('/chat/api/dm', { action: 'list', token: state.token }).then(function (res) {
      if (res && res.ok && Array.isArray(res.rooms)) {
        state.dmRooms = res.rooms;
        if (state.rooms.length) mergeRooms(state.rooms.filter(function (r) { return !r.dm; }));
      }
    }).catch(function () {});
  }

  function openDm(username, nickname) {
    return api('/chat/api/dm', { action: 'open', token: state.token, username: username }).then(function (res) {
      if (!res || !res.ok) {
        toast(res && res.error ? res.error : '无法开启私聊');
        return;
      }
      var roomId = res.roomId;
      var exists = false;
      state.dmRooms.forEach(function (d) { if (d.id === roomId) exists = true; });
      if (!exists) {
        state.dmRooms.push({ id: roomId, peer: res.peer || username, nickname: res.nickname || nickname });
      }
      var modal = el('friends-modal');
      if (modal) modal.classList.remove('open');
      mergeRooms(state.rooms.filter(function (r) { return !r.dm; }));
      openRoom(roomId);
    });
  }

  // 私聊里"最后一条是自己发的"就锁输入框，等对方回复
  function dmLocked(roomId) {
    var room = roomById(roomId);
    if (!room || !room.dm) return false;
    var list = state.messages[roomId] || [];
    for (var i = list.length - 1; i >= 0; i--) {
      if (!list[i] || list[i].system) continue;
      return list[i].id === state.myId;
    }
    return false;
  }

  // ---------------- 批量创建协作者 ----------------
  function openBulk() {
    el('bulk-error').textContent = '';
    el('bulk-input').value = '';
    el('bulk-modal').classList.add('open');
  }

  function parseBulk(text) {
    var out = [];
    String(text || '').split(/\\n/).forEach(function (line) {
      var raw = line.trim();
      if (!raw) return;
      var parts = raw.split(/[\\s,，\\t]+/).filter(Boolean);
      if (parts.length < 2) return;
      out.push({ username: parts[0], password: parts[1] });
    });
    return out;
  }

  function runBulk() {
    var members = parseBulk(el('bulk-input').value);
    var err = el('bulk-error');
    if (!members.length) {
      err.textContent = '至少写一行「账号 密码」';
      return;
    }
    var btn = el('bulk-run');
    btn.disabled = true;
    err.textContent = '';

    api('/chat/api/bulk', { token: state.token, members: members }).then(function (res) {
      if (!res || !res.ok) {
        btn.disabled = false;
        err.textContent = (res && res.error) || '创建失败';
        return;
      }
      var created = res.created || [];
      var failed = res.failed || [];
      // 接着把这批人加进自己的私人画板（白板侧账号由 bridge/inviteMembers 负责）
      return wbBridge().then(function (tk) {
        if (!tk || !created.length) return null;
        return wbPost('/api/inviteMembers', {
          token: tk,
          allBoards: true,
          members: created.map(function (u) { return { username: u.username }; })
        });
      }).then(function () {
        btn.disabled = false;
        el('bulk-modal').classList.remove('open');
        var msg = '已创建 ' + created.length + ' 个账号，并加入你的私人群聊与私人画板';
        if (failed.length) {
          msg += '；' + failed.length + ' 个失败：' + failed.map(function (f) {
            return f.username + '(' + f.error + ')';
          }).join('、');
        }
        toast(msg);
      });
    }).catch(function () {
      btn.disabled = false;
      err.textContent = '网络异常，请重试';
    });
  }

  function updateDmHint(roomId) {
    var input = el('message-input');
    if (!input) return;
    var room = roomById(roomId);
    if (!room || !room.dm) {
      input.removeAttribute('data-dm-locked');
      input.placeholder = '发消息';
      return;
    }
    if (dmLocked(roomId)) {
      input.setAttribute('data-dm-locked', '1');
      input.placeholder = '等对方回复后才能再发';
    } else {
      input.removeAttribute('data-dm-locked');
      input.placeholder = '发消息';
    }
  }

  function canManageRoom(room) {
    if (!room || !state.user) return false;
    if (state.isAdmin) return true;
    return !room.builtin && room.ownerId === state.myId;
  }

  function renderConvs() {
    var keyword = (el('search-input').value || '').trim().toLowerCase();
    var wrap = el('conv-list');
    wrap.innerHTML = '';

    var groups = [];
    state.rooms.forEach(function (room) {
      if (keyword && room.name.toLowerCase().indexOf(keyword) === -1) return;
      var groupName = room.group || '我的群组';
      var bucket = null;
      for (var i = 0; i < groups.length; i++) {
        if (groups[i].name === groupName) { bucket = groups[i]; break; }
      }
      if (!bucket) { bucket = { name: groupName, items: [] }; groups.push(bucket); }
      bucket.items.push(room);
    });

    if (!groups.length) {
      if (keyword) {
        var hit = document.createElement('div');
        hit.className = 'search-hit';
        hit.innerHTML = iconSvg('search') + '<span>没有匹配的群组，点这里去加入</span>';
        hit.addEventListener('click', function () { openJoinModal(); });
        wrap.appendChild(hit);
        return;
      }
      var empty = document.createElement('div');
      empty.className = 'conv-group';
      empty.textContent = '暂无群组，点击下方新建';
      wrap.appendChild(empty);
      return;
    }

    groups.forEach(function (group) {
      var title = document.createElement('div');
      title.className = 'conv-group';
      title.innerHTML = '<span>' + escapeHtml(group.name) + '</span><span>' + group.items.length + '</span>';
      wrap.appendChild(title);

      group.items.forEach(function (room) {
        var item = document.createElement('div');
        item.className = 'conv-item' + (room.id === state.activeId ? ' active' : '');
        item.setAttribute('data-room', room.id);
        item.appendChild(roomAvatar(room, 'av-42'));

        var main = document.createElement('div');
        main.className = 'conv-main';

        var row1 = document.createElement('div');
        row1.className = 'conv-row';
        var nameEl = document.createElement('div');
        nameEl.className = 'conv-name';
        nameEl.textContent = room.name;
        var timeEl = document.createElement('div');
        timeEl.className = 'conv-time';
        timeEl.textContent = room.last ? listTime(room.last.timestamp) : '';
        row1.appendChild(nameEl);
        row1.appendChild(timeEl);

        var row2 = document.createElement('div');
        row2.className = 'conv-row';
        row2.style.marginTop = '4px';
        var snippet = document.createElement('div');
        snippet.className = 'conv-snippet';
        if (room.last) {
          var text = room.last.isRetracted ? '此消息已被撤回' : String(room.last.text || '');
          if (!room.last.isRetracted) {
            var attCount = Array.isArray(room.last.attachments)
              ? room.last.attachments.length
              : (parseInt(room.last.attachments, 10) || 0);
            if (attCount) {
              var attTag = '[附件]';
              if (Array.isArray(room.last.attachments) && attCount === 1 && isImageAtt(room.last.attachments[0])) {
                attTag = '[图片]';
              }
              text = text ? text + ' ' + attTag : attTag;
            }
          }
          snippet.textContent = (room.last.name ? room.last.name + ': ' : '') + text;
        } else {
          snippet.textContent = room.locked && room.visibility === 'public' ? '需要密码进入' : '暂无消息';
        }
        row2.appendChild(snippet);
        if (room.locked) {
          var lock = document.createElement('span');
          lock.className = 'conv-lock';
          lock.innerHTML = iconSvg('lock');
          row2.appendChild(lock);
        }
        if (room.unread > 0) {
          var badge = document.createElement('span');
          badge.className = 'badge';
          badge.textContent = room.unread > 99 ? '99+' : String(room.unread);
          row2.appendChild(badge);
        }

        main.appendChild(row1);
        main.appendChild(row2);
        item.appendChild(main);

        item.addEventListener('click', function () {
          openRoom(room.id);
          closeMobileSidebar();
        });

        wrap.appendChild(item);
      });
    });
  }

  // ---------------- 群组密码门 ----------------
  function unlockedMap() {
    try { return JSON.parse(sessionStorage.getItem(LS.unlock) || '{}') || {}; } catch (e) { return {}; }
  }

  function isUnlocked(id) { return !!unlockedMap()[id]; }

  function markUnlocked(id) {
    var map = unlockedMap();
    map[id] = 1;
    try { sessionStorage.setItem(LS.unlock, JSON.stringify(map)); } catch (e) {}
  }

  function openRoom(id) {
    var room = roomById(id);
    if (!room) return;
    // 私人群组：成员之间不再重复验证密码；公共群的密码每次会话验一次
    var needPassword = room.locked && room.visibility === 'public' && !state.isAdmin && !isUnlocked(room.id);
    if (needPassword) {
      state.pendingRoomId = id;
      el('pw-title').textContent = '进入「' + room.name + '」';
      el('pw-desc').textContent = '该群组设置了进入密码，请输入密码继续。';
      el('pw-input').value = '';
      el('pw-error').textContent = '';
      el('pw-modal').classList.add('open');
      setTimeout(function () { el('pw-input').focus(); }, 60);
      return;
    }
    activateRoom(id);
  }

  function submitRoomPassword() {
    var password = el('pw-input').value || '';
    if (!password) { el('pw-error').textContent = '请输入密码'; return; }

    // 从「加入群组」里点私有群进来的
    if (state.pendingJoinId) {
      var targetId = state.pendingJoinId;
      roomApi({ action: 'join', id: targetId, password: password }).then(function (res) {
        if (!res.ok) { el('pw-error').textContent = res.error || '密码不正确'; return; }
        state.pendingJoinId = '';
        el('pw-modal').classList.remove('open');
        el('join-modal').classList.remove('open');
        markUnlocked(targetId);
        refreshRooms().then(function () { activateRoom(targetId); });
        toast('已加入「' + ((res.room && res.room.name) || '群组') + '」');
      });
      return;
    }

    var room = roomById(state.pendingRoomId);
    if (!room) return;
    roomApi({ action: 'join', id: room.id, password: password }).then(function (res) {
      if (!res.ok) {
        el('pw-error').textContent = res.error || '密码不正确';
        return;
      }
      markUnlocked(room.id);
      el('pw-modal').classList.remove('open');
      refreshRooms().then(function () { activateRoom(room.id); });
    });
  }

  // ---------------- 连接管理 ----------------
  function wsUrl(roomId, mode) {
    var protocol = window.location.protocol === 'https:' ? 'wss' : 'ws';
    return protocol + '://' + window.location.host + '/chat/ws?room=' + encodeURIComponent(roomId) +
      '&token=' + encodeURIComponent(state.token) +
      (mode === 'preview' ? '&preview=1' : '');
  }

  function closeConn(roomId) {
    var conn = state.conns[roomId];
    if (!conn) return;
    conn.manual = true;
    if (conn.timer) clearTimeout(conn.timer);
    try { if (conn.ws) conn.ws.close(); } catch (e) {}
    delete state.conns[roomId];
  }

  function connect(roomId, mode) {
    var existing = state.conns[roomId];
    if (existing && existing.mode === mode && existing.ws &&
      (existing.ws.readyState === 0 || existing.ws.readyState === 1)) {
      return;
    }
    closeConn(roomId);
    if (!state.token) return;

    var ws;
    try { ws = new WebSocket(wsUrl(roomId, mode)); } catch (e) { return; }

    var conn = { ws: ws, mode: mode, manual: false, retry: 0, timer: null };
    state.conns[roomId] = conn;

    // 身份由服务端在握手时确定，这里只同步昵称与头像
    ws.onopen = function () {
      conn.retry = 0;
      if (mode === 'full') sendIdentity(roomId);
    };

    ws.onmessage = function (event) {
      var data;
      try { data = JSON.parse(event.data); } catch (e) { return; }
      handleIncoming(roomId, mode, data);
    };

    ws.onclose = function () {
      if (conn.manual) return;
      if (state.conns[roomId] !== conn) return;
      conn.retry = Math.min(conn.retry + 1, 6);
      var delay = Math.min(15000, Math.pow(2, conn.retry) * 500) + Math.random() * 400;
      conn.timer = setTimeout(function () {
        if (state.conns[roomId] === conn) connect(roomId, mode);
      }, delay);
    };

    ws.onerror = function () {};
  }

  function identityPayload() {
    return {
      type: 'identity',
      name: state.user ? (state.user.nickname || state.user.username) : '',
      avatar: state.user ? (state.user.avatar || '') : ''
    };
  }

  function sendIdentity(roomId) {
    var conn = state.conns[roomId];
    if (!conn || !conn.ws || conn.ws.readyState !== 1) return;
    if (!state.user) return;
    conn.ws.send(JSON.stringify(identityPayload()));
  }

  function handleIncoming(roomId, mode, data) {
    var room = roomById(roomId);
    if (!room) return;
    var isActive = roomId === state.activeId;

    if (mode === 'preview') {
      if (data.type === 'preview' && data.info) {
        room.online = data.info.online || 0;
        var newer = data.info.last ? applyLast(room, data.info.last, isActive) : false;
        if (newer && !isActive && room.previewed && data.info.last.timestamp > (room.seenTs || 0)) {
          room.unread = (room.unread || 0) + 1;
        }
        room.previewed = true;
        renderConvs();
      } else if (data.type === 'preview-cleared') {
        room.last = null;
        room.unread = 0;
        renderConvs();
      } else if (data.type === 'preview-update' && data.message) {
        if (applyLast(room, data.message, isActive) && !isActive && data.message.timestamp > (room.seenTs || 0)) {
          room.unread = (room.unread || 0) + 1;
        }
        renderConvs();
      }
      return;
    }

    switch (data.type) {
      case 'history':
        state.messages[roomId] = Array.isArray(data.messages) ? data.messages : [];
        if (data.avatars) {
          Object.keys(data.avatars).forEach(function (uid) {
            state.avatars[uid] = data.avatars[uid];
          });
        }
        if (state.messages[roomId].length) {
          var lastMsg = state.messages[roomId][state.messages[roomId].length - 1];
          applyLast(room, lastMsg, true);
        }
        room.online = data.online || 0;
        if (isActive) renderMessages();
        renderConvs();
        updateHeader();
        break;

      case 'message':
        if (!state.messages[roomId]) state.messages[roomId] = [];
        state.messages[roomId].push(data);
        if (data.avatar !== undefined && data.id) {
          state.avatars[data.id] = { name: data.name, avatar: data.avatar };
        }
        applyLast(room, data, isActive);
        if (isActive) {
          appendMessage(data);
          scrollToBottom(true);
          markSeen(room);
        } else if (data.timestamp > (room.seenTs || 0)) {
          room.unread = (room.unread || 0) + 1;
        }
        renderConvs();
        break;

      case 'peer':
        if (data.user && data.user.id) {
          state.avatars[data.user.id] = { name: data.user.name, avatar: data.user.avatar };
          refreshAvatarInPlace(data.user.id, data.user.avatar, data.user.name);
        }
        break;

      case 'identity':
        if (data.id) {
          state.myId = data.id;
          if (state.user && !state.user.avatar && data.avatar) state.user.avatar = data.avatar;
        }
        break;

      case 'status':
        room.online = data.online || 0;
        room.remaining = data.remaining;
        renderConvs();
        updateHeader();
        break;

      case 'info':
        if (isActive) addSystemMessage(data.message, 'info');
        break;

      case 'error':
        if (isActive) addSystemMessage(data.message, 'error');
        break;

      case 'typing':
        if (isActive && data.id !== state.myId) showTyping(data.name);
        break;

      case 'retract':
        applyRetract(data.messageId);
        break;

      case 'deleted':
        applyDelete(data.messageId, roomId);
        break;

      case 'cleared':
        state.messages[roomId] = [];
        room.last = null;
        room.unread = 0;
        if (isActive) {
          state.lastRenderedTs = 0;
          renderMessages();
        }
        renderConvs();
        break;
    }
  }

  function applyLast(room, message, isActive) {
    var prevTs = room.last ? room.last.timestamp : 0;
    var isNew = message.timestamp > prevTs;
    if (isNew) room.last = message;
    if (isActive) {
      room.unread = 0;
      room.seenTs = message.timestamp;
    }
    return isNew;
  }

  function markSeen(room) {
    room.unread = 0;
    room.seenTs = Date.now();
    var seen = readJSON(LS.seen, {});
    seen[room.id] = room.seenTs;
    writeJSON(LS.seen, seen);
  }

  // ---------------- 房间切换 ----------------
  function activateRoom(roomId) {
    var room = roomById(roomId);
    if (!room) return;

    if (state.activeId && state.activeId !== roomId) {
      var oldRoom = roomById(state.activeId);
      if (oldRoom) markSeen(oldRoom);
    }

    if (state.activeId && state.activeId !== roomId && typeof clearPendingFiles === 'function') {
      clearPendingFiles();
    }
    state.activeId = roomId;
    try { localStorage.setItem(LS.active, roomId); } catch (e) {}
    if (typeof updateDmHint === 'function') updateDmHint(roomId);

    Object.keys(state.conns).forEach(function (rid) {
      var conn = state.conns[rid];
      if (rid !== roomId && conn.mode === 'full') {
        closeConn(rid);
        connect(rid, 'preview');
      }
      if (rid === roomId && conn.mode === 'preview') {
        closeConn(rid);
      }
    });

    connect(roomId, 'full');
    room.unread = 0;
    updateHeader();
    renderConvs();
    renderMessages();

    var previewCount = Object.keys(state.conns).filter(function (rid) {
      return state.conns[rid].mode === 'preview';
    }).length;
    state.rooms.forEach(function (item) {
      if (item.id === roomId || state.conns[item.id]) return;
      if (previewCount >= 6) return;
      previewCount++;
      connect(item.id, 'preview');
    });
  }

  function updateHeader() {
    var room = roomById(state.activeId);
    if (!room) {
      el('chat-name').textContent = '未选择群组';
      el('chat-sub').textContent = '请在左侧选择或新建一个群组';
      el('btn-room-manage').style.display = 'none';
      return;
    }
    el('chat-name').textContent = room.name;
    var parts = [];
    if (room.online) parts.push(room.online + ' 人在线');
    if (room.visibility === 'public') parts.push('公共群组');
    else parts.push('私人群组');
    if (typeof room.remaining === 'number') parts.push('今日剩余 ' + room.remaining.toLocaleString());
    el('chat-sub').textContent = parts.join(' · ');
    el('btn-room-manage').style.display = canManageRoom(room) ? 'inline-flex' : 'none';
  }

  // ---------------- 消息渲染 ----------------
  function renderMessages() {
    if (typeof updateDmHint === 'function') updateDmHint(state.activeId);
    var wrap = el('messages-inner');
    wrap.innerHTML = '';
    state.lastRenderedTs = 0;
    var list = state.messages[state.activeId] || [];
    var limit = state.historyLimit > 0 ? state.historyLimit : list.length;
    var visible = list.slice(-limit);

    if (!visible.length) {
      var hint = document.createElement('div');
      hint.className = 'sys-msg empty-hint';
      hint.innerHTML = '<span>还没有消息，来说第一句话吧</span>';
      wrap.appendChild(hint);
      return;
    }

    visible.forEach(function (msg) { appendMessage(msg); });
    scrollToBottom(false);
  }

  function appendMessage(msg) {
    var wrap = el('messages-inner');
    var placeholder = wrap.querySelector('.empty-hint');
    if (placeholder) placeholder.remove();
    if (!state.lastRenderedTs || msg.timestamp - state.lastRenderedTs > 5 * 60 * 1000) {
      var sep = document.createElement('div');
      sep.className = 'day-sep';
      var span = document.createElement('span');
      span.textContent = dayText(msg.timestamp);
      sep.appendChild(span);
      wrap.appendChild(sep);
    }
    state.lastRenderedTs = msg.timestamp;

    var mine = msg.id === state.myId;
    var item = document.createElement('div');
    item.className = 'msg ' + (mine ? 'mine' : 'theirs');
    item.setAttribute('data-message-id', msg.messageId || '');

    var peer = state.avatars[msg.id] || { name: msg.name, avatar: msg.avatar || '' };
    var avatarBox = buildAvatar(peer.avatar, msg.name, 'av-40');
    avatarBox.classList.add('msg-avatar');
    avatarBox.setAttribute('data-uid', msg.id || '');
    item.appendChild(avatarBox);

    var body = document.createElement('div');
    body.className = 'msg-body';

    if (!mine) {
      var nameEl = document.createElement('div');
      nameEl.className = 'msg-name';
      nameEl.textContent = msg.name || '匿名';
      body.appendChild(nameEl);
    }

    var line = document.createElement('div');
    line.className = 'msg-line';

    var bubble = document.createElement('div');
    bubble.className = 'bubble';

    if (msg.isRetracted) {
      bubble.classList.add('retracted');
      bubble.textContent = '此消息已被撤回';
    } else {
      var rawText = msg.text || '';
      if (rawText) {
        if (state.renderHtml) {
          try {
            bubble.innerHTML = renderRich(rawText);
          } catch (e) {
            bubble.textContent = rawText;
          }
        } else {
          bubble.innerHTML = escapeHtml(rawText).split('\\n').join('<br>');
        }
      }
      var atts = Array.isArray(msg.attachments) ? msg.attachments : [];
      if (atts.length) {
        var attBox = document.createElement('div');
        attBox.className = 'msg-atts';
        atts.forEach(function (att) {
          attBox.appendChild(buildAttachmentNode(att));
        });
        bubble.appendChild(attBox);
      }
    }

    line.appendChild(bubble);

    var tools = document.createElement('span');
    tools.className = 'msg-tools';

    if (mine && !msg.isRetracted && Date.now() - msg.timestamp < 120000) {
      var undoBtn = document.createElement('button');
      undoBtn.type = 'button';
      undoBtn.className = 'msg-tool';
      undoBtn.textContent = '撤回';
      undoBtn.addEventListener('click', function () {
        var conn = state.conns[state.activeId];
        if (!conn || !conn.ws || conn.ws.readyState !== 1) return;
        if (confirm('确定要撤回这条消息吗？')) {
          conn.ws.send(JSON.stringify({ type: 'retract', messageId: msg.messageId }));
        }
      });
      tools.appendChild(undoBtn);
    }

    // 管理员可以删除任意一条消息
    if (state.isAdmin && !msg.isRetracted) {
      var delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'msg-tool danger';
      delBtn.title = '删除这条消息';
      delBtn.innerHTML = iconSvg('trash') + '<span>删除</span>';
      delBtn.addEventListener('click', function () { deleteMessage(msg); });
      tools.appendChild(delBtn);
    }

    if (tools.children.length) line.appendChild(tools);

    body.appendChild(line);
    item.appendChild(body);
    wrap.appendChild(item);
  }

  function addSystemMessage(text, type) {
    var wrap = el('messages-inner');
    var placeholder = wrap.querySelector('.empty-hint');
    if (placeholder) placeholder.remove();
    var item = document.createElement('div');
    item.className = 'sys-msg ' + (type === 'error' ? 'error' : '');
    var span = document.createElement('span');
    span.textContent = text;
    item.appendChild(span);
    wrap.appendChild(item);
    state.lastRenderedTs = 0;
  }

  function applyRetract(messageId) {
    var list = state.messages[state.activeId] || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i].messageId === messageId) {
        list[i].isRetracted = true;
        list[i].text = '此消息已被撤回';
        list[i].attachments = [];
      }
    }
    var target = document.querySelector('[data-message-id="' + messageId + '"]');
    if (target) {
      var bubble = target.querySelector('.bubble');
      if (bubble) {
        bubble.className = 'bubble retracted';
        bubble.textContent = '此消息已被撤回';
      }
      var tools = target.querySelector('.msg-tools');
      if (tools) {
        var btns = tools.querySelectorAll('.msg-tool');
        for (var k = 0; k < btns.length; k++) {
          if (btns[k].textContent === '撤回') { btns[k].remove(); break; }
        }
        if (!tools.children.length) tools.remove();
      }
    }
  }

  function deleteMessage(msg) {
    if (!state.isAdmin) return;
    if (!confirm('删除这条消息？删除后所有成员都看不到了。')) return;
    var roomId = state.activeId;
    api('/chat/api/message/delete', {
      room: roomId,
      messageId: msg.messageId,
      token: state.token
    }).then(function (res) {
      if (!res || !res.ok) { toast((res && res.error) || '删除失败'); return; }
      applyDelete(msg.messageId, roomId);
      toast('消息已删除');
    }).catch(function () {
      toast('删除失败');
    });
  }

  function applyDelete(messageId, roomId) {
    var rid = roomId || state.activeId;
    var list = state.messages[rid] || [];
    var room = roomById(rid);
    var removedLast = false;
    for (var i = list.length - 1; i >= 0; i--) {
      if (list[i].messageId === messageId) {
        if (room && room.last && room.last.messageId === messageId) removedLast = true;
        list.splice(i, 1);
      }
    }
    if (rid === state.activeId) {
      var node = document.querySelector('.msg[data-message-id="' + messageId + '"]');
      if (node && node.parentNode) node.parentNode.removeChild(node);
      if (!list.length) renderMessages();
    }
    if (removedLast && room) room.last = list.length ? list[list.length - 1] : null;
    renderConvs();
  }

  function refreshAvatarInPlace(uid, avatar, name) {
    var nodes = document.querySelectorAll('[data-uid="' + uid + '"]');
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      var replacement = buildAvatar(avatar, name, 'av-40');
      replacement.classList.add('msg-avatar');
      replacement.setAttribute('data-uid', uid);
      node.parentNode.replaceChild(replacement, node);
    }
    if (state.user && state.user.id === uid && avatar) {
      state.user.avatar = avatar;
    }
  }

  function scrollToBottom(force) {
    var wrap = el('messages');
    var nearBottom = wrap.scrollTop + wrap.clientHeight >= wrap.scrollHeight - 160;
    if (force || nearBottom) wrap.scrollTop = wrap.scrollHeight;
  }

  function showTyping(name) {
    state.typingUsers.set(name, Date.now());
    updateTypingLine();
    if (state.typingTimer) clearTimeout(state.typingTimer);
    state.typingTimer = setTimeout(function () {
      var now = Date.now();
      state.typingUsers.forEach(function (ts, key) {
        if (now - ts > 3000) state.typingUsers.delete(key);
      });
      updateTypingLine();
    }, 3200);
  }

  function updateTypingLine() {
    var names = Array.from(state.typingUsers.keys());
    var box = el('typing-indicator');
    if (!names.length) {
      box.classList.remove('on');
      box.textContent = '';
      return;
    }
    box.classList.add('on');
    if (names.length === 1) box.textContent = names[0] + ' 正在输入...';
    else if (names.length === 2) box.textContent = names.join('、') + ' 正在输入...';
    else box.textContent = '多个人正在输入...';
  }

  // ---------------- 附件 ----------------
  var FILE_SVG =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
    '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/></svg>';

  function fmtSize(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }

  function isImageAtt(att) {
    if (!att) return false;
    var t = String(att.type || '').toLowerCase();
    if (t.indexOf('image/') === 0) return true;
    return /\\.(png|jpe?g|gif|webp|bmp)$/i.test(String(att.key || att.name || ''));
  }

  function isImageFile(file) {
    return !!(file && String(file.type || '').toLowerCase().indexOf('image/') === 0);
  }

  function clearPendingFiles() {
    (state.pendingFiles || []).forEach(function (item) {
      if (item && item.url) {
        try { URL.revokeObjectURL(item.url); } catch (e) {}
      }
    });
    state.pendingFiles = [];
    renderAttachTray();
  }

  function renderAttachTray() {
    var tray = el('attach-tray');
    if (!tray) return;
    var files = state.pendingFiles || [];
    tray.innerHTML = '';
    tray.hidden = !files.length;
    files.forEach(function (item, idx) {
      var chip = document.createElement('div');
      chip.className = 'attach-chip';
      if (item.url) {
        var img = document.createElement('img');
        img.src = item.url;
        img.alt = '';
        chip.appendChild(img);
      } else {
        var ic = document.createElement('div');
        ic.className = 'ac-ic';
        ic.innerHTML = FILE_SVG;
        chip.appendChild(ic);
      }
      var meta = document.createElement('div');
      meta.className = 'ac-meta';
      var nm = document.createElement('span');
      nm.className = 'ac-name';
      nm.textContent = item.file.name || 'file';
      var sz = document.createElement('span');
      sz.className = 'ac-size';
      sz.textContent = fmtSize(item.file.size);
      meta.appendChild(nm);
      meta.appendChild(sz);
      chip.appendChild(meta);
      var del = document.createElement('button');
      del.type = 'button';
      del.className = 'ac-del';
      del.textContent = '×';
      del.title = '移除';
      del.addEventListener('click', function () {
        var removed = state.pendingFiles.splice(idx, 1)[0];
        if (removed && removed.url) {
          try { URL.revokeObjectURL(removed.url); } catch (e) {}
        }
        renderAttachTray();
      });
      chip.appendChild(del);
      tray.appendChild(chip);
    });
  }

  function addPendingFiles(list) {
    var arr = Array.prototype.slice.call(list || []);
    arr.forEach(function (file) {
      if (!file) return;
      if (state.pendingFiles.length >= 5) {
        toast('每条消息最多 5 个附件');
        return;
      }
      var item = { file: file, url: '' };
      if (isImageFile(file) && window.URL && URL.createObjectURL) {
        try { item.url = URL.createObjectURL(file); } catch (e) {}
      }
      state.pendingFiles.push(item);
    });
    renderAttachTray();
  }

  function uploadOne(file) {
    var fd = new FormData();
    fd.append('token', state.token || '');
    fd.append('file', file, file.name || 'file');
    return fetch('/chat/api/upload', { method: 'POST', body: fd }).then(function (r) {
      return r.json();
    });
  }

  function buildAttachmentNode(att) {
    var url = '/chat/f/' + String(att.key || '');
    var name = att.name || 'file';
    if (isImageAtt(att)) {
      var a = document.createElement('a');
      a.className = 'att-img-link';
      a.href = url;
      a.target = '_blank';
      a.rel = 'noopener';
      var img = document.createElement('img');
      img.className = 'att-img';
      img.src = url;
      img.alt = name;
      img.loading = 'lazy';
      img.addEventListener('load', function () { scrollToBottom(false); });
      a.appendChild(img);
      return a;
    }
    var link = document.createElement('a');
    link.className = 'att-file';
    link.href = url;
    link.setAttribute('download', name);
    link.target = '_blank';
    link.rel = 'noopener';
    var ic = document.createElement('span');
    ic.className = 'af-ic';
    ic.innerHTML = FILE_SVG;
    link.appendChild(ic);
    var meta = document.createElement('span');
    meta.className = 'af-meta';
    var nm = document.createElement('span');
    nm.className = 'af-name';
    nm.textContent = name;
    var sz = document.createElement('span');
    sz.className = 'af-size';
    sz.textContent = fmtSize(att.size);
    meta.appendChild(nm);
    meta.appendChild(sz);
    link.appendChild(meta);
    return link;
  }

  // ---------------- 发送 ----------------
  function sendMessage() {
    var input = el('message-input');
    var text = (input.value || '').trim();
    var pending = state.pendingFiles || [];
    if (!text && !pending.length) return;
    if (state.uploading) return;
    if (dmLocked(state.activeId)) {
      toast('对方还没回复，先等一条回复再继续。');
      return;
    }
    var conn = state.conns[state.activeId];
    if (!conn || !conn.ws || conn.ws.readyState !== 1) {
      addSystemMessage('连接已断开，正在重连，请稍后再发送。', 'error');
      scrollToBottom(true);
      return;
    }
    var roomId = state.activeId;

    if (!pending.length) {
      conn.ws.send(JSON.stringify({ type: 'chat', text: text }));
      input.value = '';
      autoResize();
      return;
    }

    state.uploading = true;
    var btn = el('send-button');
    var isEn = state.lang === 'en';
    if (btn) { btn.disabled = true; btn.textContent = isEn ? 'Sending…' : '发送中…'; }
    var files = pending.map(function (p) { return p.file; });

    // 逐个上传，全部成功后再发消息；中途失败保留待发列表，方便重试
    var uploaded = [];
    var chain = Promise.resolve();
    files.forEach(function (file) {
      chain = chain.then(function () {
        return uploadOne(file).then(function (res) {
          if (!res || !res.ok) throw new Error((res && res.error) || '上传失败');
          uploaded.push(res.file);
        });
      });
    });

    chain
      .then(function () {
        var c2 = state.conns[roomId];
        if (!c2 || !c2.ws || c2.ws.readyState !== 1) {
          throw new Error('连接已断开，请稍后再发送。');
        }
        c2.ws.send(JSON.stringify({ type: 'chat', text: text, attachments: uploaded }));
        clearPendingFiles();
        input.value = '';
        autoResize();
      })
      .catch(function (err) {
        toast((err && err.message) || '上传失败');
      })
      .then(function () {
        state.uploading = false;
        if (btn) { btn.disabled = false; btn.textContent = isEn ? 'Send' : '发送'; }
      });
  }

  var typingSentAt = 0;
  function sendTyping() {
    var conn = state.conns[state.activeId];
    if (!conn || !conn.ws || conn.ws.readyState !== 1) return;
    var now = Date.now();
    if (now - typingSentAt < 2000) return;
    typingSentAt = now;
    conn.ws.send(JSON.stringify({ type: 'typing' }));
  }

  function autoResize() {
    var input = el('message-input');
    input.style.height = 'auto';
    var max = window.matchMedia('(orientation: landscape) and (max-height: 559px)').matches ? 76 : 132;
    input.style.height = Math.min(input.scrollHeight, max) + 'px';
  }

  // ---------------- 设置 ----------------
  function loadSettings() {
    var saved = readJSON(LS.settings, null) || {};
    state.renderHtml = saved.renderHtml === true;
    state.historyLimit = parseInt(saved.historyLimit, 10) || 50;
    el('render-html-toggle').checked = state.renderHtml;
    el('history-limit-input').value = state.historyLimit;
    el('set-user').value = state.user ? state.user.username : '';
    el('set-name').value = state.user ? state.user.nickname : '';
    state.setAvatar = state.user ? (state.user.avatar || '') : '';
    renderSetAvatar();
    renderSetIconRow();
  }

  function renderSetAvatar() {
    var box = el('set-avatar-preview');
    box.innerHTML = '';
    box.appendChild(buildAvatar(state.setAvatar, el('set-name').value || 'Z', 'av-64'));
  }

  function switchPane(pane) {
    var tabs = document.querySelectorAll('.drawer-tab');
    for (var i = 0; i < tabs.length; i++) {
      tabs[i].classList.toggle('active', tabs[i].getAttribute('data-pane') === pane);
    }
    el('pane-profile').classList.toggle('active', pane === 'profile');
    el('pane-about').classList.toggle('active', pane === 'about');
  }

  function saveSettings() {
    if (!state.user) return;
    var newUser = (el('set-user').value || '').trim();
    var newNick = (el('set-name').value || '').trim();

    if (!state.isAdmin) {
      if (!/^[A-Za-z0-9_]{2,16}$/.test(newUser)) { toast('账号需为 2-16 位字母、数字或下划线'); return; }
      if (newUser.toLowerCase() === 'admin') { toast('admin 为系统保留账号'); return; }
    }
    if (!newNick) { toast('请输入昵称'); return; }

    var payload = {
      action: 'update',
      token: state.token,
      nickname: newNick,
      avatar: state.setAvatar || ''
    };
    if (!state.isAdmin && newUser !== state.user.username) payload.username = newUser;

    authApi(payload).then(function (res) {
      if (!res.ok) { toast(res.error || '保存失败'); return; }
      state.user = res.user;
      state.myId = res.user.id;
      state.isAdmin = !!res.user.isAdmin;

      state.renderHtml = el('render-html-toggle').checked;
      state.historyLimit = parseInt(el('history-limit-input').value, 10) || 50;
      writeJSON(LS.settings, { renderHtml: state.renderHtml, historyLimit: state.historyLimit });
      try { localStorage.setItem(LS.lastUser, res.user.username); } catch (e) {}

      renderMeCard();
      // 昵称与头像变了，已连接的房间要同步
      state.rooms.forEach(function (room) {
        var conn = state.conns[room.id];
        if (conn && conn.ws && conn.ws.readyState === 1) {
          conn.ws.send(JSON.stringify(identityPayload()));
        }
      });

      renderMessages();
      renderSetIconRow();
      closeDrawer();
      toast('资料已更新');
    });
  }

  function changePassword() {
    if (!state.user) return;
    var box = el('pass-error');
    box.textContent = '';
    var oldPass = el('set-old-pass').value || '';
    var p1 = el('set-new-pass').value || '';
    var p2 = el('set-new-pass2').value || '';
    if (!oldPass) { box.textContent = '请输入当前密码'; return; }
    if (p1.length < 6) { box.textContent = '新密码至少 6 位'; return; }
    if (p1 !== p2) { box.textContent = '两次输入的新密码不一致'; return; }
    if (p1 === oldPass) { box.textContent = '新密码不能与当前密码相同'; return; }

    authApi({
      action: 'password',
      token: state.token,
      oldPassword: oldPass,
      newPassword: p1
    }).then(function (res) {
      if (!res.ok) { box.textContent = res.error || '修改失败'; return; }
      el('set-old-pass').value = '';
      el('set-new-pass').value = '';
      el('set-new-pass2').value = '';
      box.textContent = '';
      toast('密码已更新，下次登录请使用新密码');
    });
  }

  function openDrawer() {
    if (!state.user) return;
    el('set-user').value = state.user.username;
    el('set-name').value = state.user.nickname || '';
    state.setAvatar = state.user.avatar || '';
    renderSetAvatar();
    renderSetIconRow();
    switchPane('profile');
    el('settings-drawer').classList.add('open');
    el('drawer-mask').classList.add('open');
  }

  function closeDrawer() {
    el('settings-drawer').classList.remove('open');
    el('drawer-mask').classList.remove('open');
  }

  function openRoomModal(mode, room) {
    state.roomFormMode = mode;
    state.editingRoom = room || null;
    el('rm-error').textContent = '';
    el('rm-pass').value = '';
    el('rm-clear').checked = false;
    el('rm-closed').checked = false;

    if (mode === 'create') {
      el('rm-title').textContent = '新建群组';
      el('rm-desc').textContent = state.isAdmin
        ? '公共群组所有人都能进入；私人群组需要密码，别人输入密码才能加入。'
        : '私人群组需要密码，把密码告诉朋友，他们就能在「加入群组」里找到。';
      el('rm-name').value = '';
      el('rm-delete').style.display = 'none';
      el('rm-ok').textContent = '创建';
      el('rm-clear-row').style.display = 'none';
      el('rm-public-row').style.display = state.isAdmin ? 'flex' : 'none';
      el('rm-public').checked = false;
      el('rm-pass-label').textContent = '进入密码';
      el('rm-closed-row').style.display = 'none';
      el('rm-boards-wrap').style.display = 'none';
    } else {
      el('rm-title').textContent = '群组设置';
      el('rm-desc').textContent = room.visibility === 'private'
        ? '修改群组名称与密码，也可以暂停加入。'
        : '修改群组名称与进入密码。';
      el('rm-name').value = room.name;
      el('rm-delete').style.display = 'flex';
      el('rm-ok').textContent = '保存';
      el('rm-clear-row').style.display = room.locked && room.visibility === 'public' ? 'flex' : 'none';
      el('rm-public-row').style.display = 'none';
      el('rm-pass-label').textContent = room.visibility === 'private' ? '新密码（留空不修改）' : '进入密码（留空不修改）';
      el('rm-closed-row').style.display = room.builtin ? 'none' : 'flex';
      el('rm-closed').checked = !!room.closed;
      el('rm-boards-wrap').style.display = room.builtin ? 'none' : 'block';
      if (!room.builtin) loadRoomBoards(room.id);
    }
    el('room-modal').classList.add('open');
    setTimeout(function () { el('rm-name').focus(); }, 60);
  }

  // ---------------- 聊天室绑定的画板 ----------------
  var roomBoardList = [];

  function roomErrText(code) {
    var m = {
      not_owner: '只有群主可以挂画板',
      not_owner_board: '只能挂自己名下的画板',
      board_taken: '这块画板已经属于别的聊天室',
      limit: '每个聊天室最多 3 块，先移出一块',
      no_room: '聊天室不存在',
      auth: '登录状态失效了'
    };
    return m[code] || '操作失败';
  }

  function loadRoomBoards(roomId) {
    roomBoardList = [];
    renderRoomBoards(null);
    wbBridge().then(function (tk) {
      if (!tk) return;
      wbPost('/api/roomBoards', { token: tk, roomId: roomId }).then(function (res) {
        if (res && res.ok) {
          roomBoardList = res.boards || [];
          renderRoomBoards(res);
        }
      }).catch(function () {});
    });
  }

  function renderRoomBoards(info) {
    var box = el('rm-boards-list');
    if (!box) return;
    var isOwner = info ? !!info.isOwner : false;
    var limit = (info && info.limit) || 3;
    el('rm-boards-count').textContent = roomBoardList.length + ' / ' + limit;
    box.innerHTML = '';
    if (!roomBoardList.length) {
      var em = document.createElement('div');
      em.className = 'join-empty';
      em.textContent = '还没有画板';
      box.appendChild(em);
    }
    roomBoardList.forEach(function (b) {
      var row = document.createElement('div');
      row.className = 'join-item';
      var main = document.createElement('div');
      main.className = 'join-main';
      var nm = document.createElement('div');
      nm.className = 'join-name-txt';
      nm.textContent = b.name;
      main.appendChild(nm);
      row.appendChild(main);

      var go = document.createElement('button');
      go.className = 'ghost-btn join-go';
      go.type = 'button';
      go.textContent = '打开';
      go.addEventListener('click', function () {
        el('room-modal').classList.remove('open');
        openBoardView(b.id);
      });
      row.appendChild(go);

      if (isOwner) {
        var rm = document.createElement('button');
        rm.className = 'ghost-btn join-go';
        rm.type = 'button';
        rm.textContent = '移出';
        rm.addEventListener('click', function () {
          var room = state.editingRoom;
          if (!room) return;
          wbBridge().then(function (tk) {
            wbPost('/api/detachBoard', { token: tk, roomId: room.id, boardId: b.id })
              .then(function (res) {
                if (res && res.ok === false) { toast(roomErrText(res.error)); return; }
                loadRoomBoards(room.id);
                loadBoardSection();
              });
          });
        });
        row.appendChild(rm);
      }
      box.appendChild(row);
    });

    el('rm-board-new').style.display = isOwner ? '' : 'none';
    el('rm-board-link').style.display = isOwner ? '' : 'none';
    el('rm-boards-tip').textContent = isOwner
      ? '每个聊天室最多 3 块画板。挂上的画板会出现在这个群的顶部。'
      : '只有群主可以给这个群挂画板。';
  }

  function createRoomBoard() {
    var room = state.editingRoom;
    if (!room) return;
    if (roomBoardList.length >= 3) { toast(roomErrText('limit')); return; }
    var name = window.prompt('新画板名称', room.name || '画板');
    if (name === null) return;
    wbBridge().then(function (tk) {
      wbPost('/api/createRoomBoard', { token: tk, roomId: room.id, name: name }).then(function (res) {
        if (!res || res.ok === false) { toast(roomErrText(res && res.error)); return; }
        loadRoomBoards(room.id);
        loadBoardSection();
      });
    });
  }

  function openPickModal() {
    var room = state.editingRoom;
    if (!room) return;
    if (roomBoardList.length >= 3) { toast(roomErrText('limit')); return; }
    el('pick-error').textContent = '';
    var box = el('pick-list');
    box.innerHTML = '';
    var free = wbBoards.filter(function (b) { return b.kind !== 'public' && !b.chatRoomId; });
    if (!free.length) {
      var em = document.createElement('div');
      em.className = 'join-empty';
      em.textContent = '没有空闲的私人画板，先新建一块。';
      box.appendChild(em);
    }
    free.forEach(function (b) {
      var row = document.createElement('div');
      row.className = 'join-item';
      var main = document.createElement('div');
      main.className = 'join-main';
      var nm = document.createElement('div');
      nm.className = 'join-name-txt';
      nm.textContent = b.name;
      var mt = document.createElement('div');
      mt.className = 'join-meta-txt';
      mt.textContent = b.owner || '';
      main.appendChild(nm);
      main.appendChild(mt);
      row.appendChild(main);
      var go = document.createElement('button');
      go.className = 'ghost-btn join-go';
      go.type = 'button';
      go.textContent = '连接';
      go.addEventListener('click', function () {
        wbBridge().then(function (tk) {
          wbPost('/api/attachBoard', { token: tk, roomId: room.id, boardId: b.id }).then(function (res) {
            if (!res || res.ok === false) {
              el('pick-error').textContent = roomErrText(res && res.error);
              return;
            }
            el('pick-modal').classList.remove('open');
            loadRoomBoards(room.id);
            loadBoardSection();
          });
        });
      });
      row.appendChild(go);
      box.appendChild(row);
    });
    el('pick-modal').classList.add('open');
  }

  function submitRoomForm() {
    var name = (el('rm-name').value || '').trim();
    var password = el('rm-pass').value || '';
    if (!name) { el('rm-error').textContent = '请输入群组名称'; return; }

    if (state.roomFormMode === 'create') {
      var isPublic = state.isAdmin && el('rm-public').checked;
      if (!isPublic && password.length < 4) {
        el('rm-error').textContent = '私人群组必须设置至少 4 位密码';
        return;
      }
      roomApi({
        action: 'create',
        name: name,
        visibility: isPublic ? 'public' : 'private',
        password: isPublic ? '' : password
      }).then(function (res) {
        if (!res.ok) { el('rm-error').textContent = res.error || '创建失败'; return; }
        el('room-modal').classList.remove('open');
        closeDrawer();
        if (res.room && res.room.id) markUnlocked(res.room.id);
        refreshRooms().then(function () {
          if (res.room && res.room.id) activateRoom(res.room.id);
        });
        toast('群组已创建');
      });
      return;
    }

    var edit = state.editingRoom;
    if (!edit) return;
    var update = { action: 'update', id: edit.id, name: name, closed: !!el('rm-closed').checked };
    if (el('rm-clear').checked) update.clearPassword = true;
    else if (password) update.password = password;

    roomApi(update).then(function (res) {
      if (!res.ok) { el('rm-error').textContent = res.error || '保存失败'; return; }
      el('room-modal').classList.remove('open');
      if (update.clearPassword || update.password) markUnlocked(edit.id);
      refreshRooms().then(function () {
        updateHeader();
        if (el('admin-modal').classList.contains('open')) renderAdminList();
      });
      toast('已保存');
    });
  }

  function deleteEditingRoom() {
    var room = state.editingRoom;
    if (!room) return;
    if (!confirm('删除群组「' + room.name + '」？聊天记录会一并清除。')) return;
    roomApi({ action: 'delete', id: room.id }).then(function (res) {
      if (!res.ok) { el('rm-error').textContent = res.error || '删除失败'; return; }
      el('room-modal').classList.remove('open');
      closeDrawer();
      var removedActive = state.activeId === room.id;
      if (removedActive) {
        state.activeId = '';
        closeConn(room.id);
      }
      var adminOpen = el('admin-modal').classList.contains('open');
      refreshRooms().then(function () {
        if (adminOpen) renderAdminList();
        if (removedActive && state.rooms.length) activateRoom(state.rooms[0].id);
      });
      toast('群组已删除');
    });
  }

  // ---------------- 加入群组 ----------------
  function openJoinModal() {
    state.pendingJoinId = '';
    el('join-error').textContent = '';
    el('join-modal').classList.add('open');
    renderJoinLists();
  }

  function renderJoinLists() {
    roomApi({ action: 'discover' })
      .then(function (res) {
        if (!res || !res.ok) {
          el('join-error').textContent = (res && res.error) || '加载失败，请重试';
          return;
        }
        fillJoinList('join-list-public', res.public, 'public');
        fillJoinList('join-list-private', res.private, 'private');
        fillJoinList('join-list-closed', res.closed, 'closed');
      })
      .catch(function () {
        el('join-error').textContent = '加载失败，请检查网络';
      });
  }

  function fillJoinList(listId, list, kind) {
    var box = el(listId);
    box.innerHTML = '';
    if (!list || !list.length) {
      var empty = document.createElement('div');
      empty.className = 'join-empty';
      empty.textContent = '暂无';
      box.appendChild(empty);
      return;
    }
    list.forEach(function (item) {
      var row = document.createElement('div');
      row.className = 'join-item';
      row.appendChild(roomAvatar({ icon: item.icon }, 'av-34'));

      var main = document.createElement('div');
      main.className = 'join-main';
      var nm = document.createElement('div');
      nm.className = 'join-name-txt';
      nm.textContent = item.name;
      var meta = document.createElement('div');
      meta.className = 'join-meta-txt';
      var bits = [];
      if (item.ownerName) bits.push('群主 ' + item.ownerName);
      if (item.count) bits.push(item.count + ' 人');
      if (item.locked) bits.push('需要密码');
      if (item.joined) bits.push('已在群里');
      meta.textContent = bits.join(' · ');
      main.appendChild(nm);
      main.appendChild(meta);
      row.appendChild(main);

      var btn = document.createElement('button');
      btn.className = 'ghost-btn join-go';
      if (kind === 'closed') {
        btn.textContent = '已关闭';
        btn.classList.add('off');
      } else if (item.joined) {
        btn.textContent = '进入';
        btn.addEventListener('click', function () { enterJoinedRoom(item.id); });
      } else {
        btn.textContent = '加入';
        btn.addEventListener('click', function () {
          if (item.locked) askJoinPassword(item);
          else doJoin(item.id, '');
        });
      }
      row.appendChild(btn);
      box.appendChild(row);
    });
  }

  function enterJoinedRoom(id) {
    el('join-modal').classList.remove('open');
    refreshRooms().then(function () { activateRoom(id); });
  }

  function askJoinPassword(item) {
    state.pendingJoinId = item.id;
    el('pw-title').textContent = '输入群组密码';
    el('pw-desc').textContent = '「' + item.name + '」需要密码才能加入。';
    el('pw-input').value = '';
    el('pw-error').textContent = '';
    el('pw-modal').classList.add('open');
    setTimeout(function () { el('pw-input').focus(); }, 60);
  }

  function doJoin(id, password) {
    el('join-error').textContent = '';
    roomApi({ action: 'join', id: id, password: password }).then(function (res) {
      if (!res.ok) {
        el('join-error').textContent = res.error || '加入失败';
        return;
      }
      el('join-modal').classList.remove('open');
      markUnlocked(id);
      refreshRooms().then(function () { activateRoom(id); });
      toast('已加入「' + ((res.room && res.room.name) || '群组') + '」');
    });
  }

  // ---------------- 好友 ----------------
  var presenceTimer = null;
  var presenceBound = false;

  function friendApi(body) {
    body = body || {};
    body.token = state.token;
    return api('/chat/api/friends', body);
  }

  // 进入应用后定时上报「我还在」，别人才能看到我在线
  function startPresence() {
    stopPresence();
    var beat = function () {
      if (!state.token || document.hidden) return;
      friendApi({ action: 'list' }).then(function (res) {
        if (!res || !res.ok) return;
        state.friends = res;
        if (el('friends-modal').classList.contains('open')) renderFriends();
      });
    };
    beat();
    presenceTimer = setInterval(beat, 120000);
    if (!presenceBound) {
      presenceBound = true;
      document.addEventListener('visibilitychange', function () {
        if (!document.hidden) beat();
      });
    }
  }

  function stopPresence() {
    if (presenceTimer) clearInterval(presenceTimer);
    presenceTimer = null;
  }

  function openFriends() {
    el('friends-modal').classList.add('open');
    el('friend-search-input').value = state.friendQuery || '';
    renderFriends();
    loadFriends();
  }

  function loadFriends() {
    state.friendsLoading = true;
    renderFriends();
    friendApi({ action: 'list' }).then(function (res) {
      state.friendsLoading = false;
      if (!res || !res.ok) {
        state.friends = null;
        renderFriends(res && res.error ? res.error : '好友列表加载失败');
        return;
      }
      state.friends = res;
      renderFriends();
    });
  }

  function friendBucket() {
    if (!state.friends) return [];
    if (state.friendTab === 'following') return state.friends.following || [];
    if (state.friendTab === 'all') return state.friends.all || [];
    return state.friends.online || [];
  }

  function renderFriends(errorText) {
    var wrap = el('friend-list');
    if (!wrap) return;
    wrap.innerHTML = '';

    // 标签上带数量，切 tab 前也能看出各栏有多少人
    var tabs = document.querySelectorAll('.friend-tab');
    var counts = (state.friends && state.friends.counts) || {};
    for (var t = 0; t < tabs.length; t++) {
      var key = tabs[t].getAttribute('data-tab');
      var base = key === 'following' ? '已关注' : (key === 'all' ? '全部好友' : '在线');
      tabs[t].classList.toggle('active', key === state.friendTab);
      tabs[t].innerHTML = base + (counts[key] !== undefined ? ' <b>' + counts[key] + '</b>' : '');
    }

    if (state.friendsLoading && !state.friends) {
      wrap.innerHTML = '<div class="friend-empty">正在加载...</div>';
      return;
    }
    if (errorText) {
      wrap.innerHTML = '<div class="friend-empty">' + escapeHtml(errorText) + '</div>';
      return;
    }

    var keyword = (state.friendQuery || '').trim().toLowerCase();
    var list = friendBucket().filter(function (item) {
      if (!keyword) return true;
      var name = String(item.nickname || '').toLowerCase();
      var username = String(item.username || '').toLowerCase();
      return name.indexOf(keyword) >= 0 || username.indexOf(keyword) >= 0;
    });

    if (!list.length) {
      var hint = keyword
        ? '没有匹配「' + escapeHtml(keyword) + '」的好友'
        : (state.friendTab === 'online'
          ? '现在没有其他人在线'
          : (state.friendTab === 'following' ? '还没有关注任何人，去「全部好友」看看吧' : '还没有其他用户注册'));
      wrap.innerHTML = '<div class="friend-empty">' + hint + '</div>';
      return;
    }

    list.forEach(function (item) {
      var row = document.createElement('div');
      row.className = 'friend-row';

      row.appendChild(buildAvatar(item.avatar, item.nickname || item.username, 'av-36'));

      var main = document.createElement('div');
      main.className = 'friend-main';
      var nameLine = document.createElement('div');
      nameLine.className = 'friend-name';
      var dot = document.createElement('span');
      dot.className = 'friend-dot' + (item.online ? '' : ' off');
      nameLine.appendChild(dot);
      var nameText = document.createElement('span');
      nameText.className = 'fn-text';
      nameText.textContent = item.nickname || item.username;
      nameLine.appendChild(nameText);
      if (item.isAdmin) {
        var tag = document.createElement('span');
        tag.className = 'friend-tag';
        tag.textContent = '管理员';
        nameLine.appendChild(tag);
      }
      main.appendChild(nameLine);

      var sub = document.createElement('div');
      sub.className = 'friend-sub';
      sub.textContent = '@' + item.username + ' · ' + (item.online ? '在线' : '离线');
      main.appendChild(sub);
      row.appendChild(main);

      var btn = document.createElement('button');
      btn.className = 'follow-btn' + (item.following ? ' on' : '');
      btn.innerHTML = iconSvg('star') + '<span>' + (item.following ? '已关注' : '关注') + '</span>';
      btn.addEventListener('click', function () {
        toggleFollow(item, btn);
      });
      row.appendChild(btn);

      // 私聊：关注后可以发，对方回复前只能发一条
      var dmBtn = document.createElement('button');
      dmBtn.className = 'follow-btn dm-btn';
      dmBtn.innerHTML = iconSvg('chat') + '<span>私聊</span>';
      dmBtn.addEventListener('click', function () {
        openDm(item.username, item.nickname || item.username);
      });
      row.appendChild(dmBtn);

      wrap.appendChild(row);
    });
  }

  function removeFriendFromState(username) {
    if (!state.friends) return;
    ['all', 'online', 'following'].forEach(function (key) {
      if (Array.isArray(state.friends[key])) {
        state.friends[key] = state.friends[key].filter(function (u) {
          return u.username !== username;
        });
      }
    });
    if (state.friends.counts) {
      state.friends.counts.all = (state.friends.all || []).length;
      state.friends.counts.online = (state.friends.online || []).length;
      state.friends.counts.following = (state.friends.following || []).length;
    }
  }

  // 注销自己的账号（管理员不行，服务端也会拦）
  function submitDeleteSelf() {
    var pass = el('del-pass').value || '';
    var box = el('del-error');
    box.textContent = '';
    if (!pass) {
      box.textContent = '请输入密码确认';
      return;
    }
    var btn = el('del-ok');
    btn.disabled = true;
    authApi({ action: 'delete-self', token: state.token, password: pass }).then(function (res) {
      btn.disabled = false;
      if (!res || !res.ok) {
        box.textContent = (res && res.error) || '注销失败';
        return;
      }
      el('del-modal').classList.remove('open');
      toast('账号已注销');
      setTimeout(function () { window.location.reload(); }, 900);
    });
  }

  function toggleFollow(item, btn) {
    var next = !item.following;
    if (btn) btn.disabled = true;
    friendApi({ action: next ? 'follow' : 'unfollow', username: item.username }).then(function (res) {
      if (btn) btn.disabled = false;
      if (!res || !res.ok) {
        toast((res && res.error) || '操作失败');
        return;
      }
      item.following = next;
      if (state.friends && Array.isArray(state.friends.all)) {
        state.friends.all.forEach(function (u) {
          if (u.username === item.username) u.following = next;
        });
        state.friends.following = state.friends.all.filter(function (u) {
          return u.following;
        });
        state.friends.counts = state.friends.counts || {};
        state.friends.counts.following = state.friends.following.length;
      }
      renderFriends();
      loadDmRooms(); // 关注后左栏立刻出现这个人的私聊
      toast(next ? '已关注 ' + (item.nickname || item.username) : '已取消关注');
    });
  }

  // ---------------- 管理员：群组管理 ----------------
  function openAdminModal() {
    if (!state.isAdmin) return;
    el('admin-list').innerHTML = '<div class="admin-row-meta">正在加载...</div>';
    el('admin-modal').classList.add('open');
    renderAdminList();
  }

  function renderAdminList() {
    roomApi({ action: 'list', all: '1' }).then(function (res) {
      var wrap = el('admin-list');
      wrap.innerHTML = '';
      if (!res.ok || !Array.isArray(res.rooms)) {
        wrap.innerHTML = '<div class="admin-row-meta">加载失败，请重新登录后再试</div>';
        return;
      }
      res.rooms.forEach(function (room) {
        var row = document.createElement('div');
        row.className = 'admin-row';
        row.appendChild(roomAvatar(room, 'av-40'));

        var main = document.createElement('div');
        main.className = 'admin-row-main';
        var nameEl = document.createElement('div');
        nameEl.className = 'admin-row-name';
        nameEl.textContent = room.name;
        var meta = document.createElement('div');
        meta.className = 'admin-row-meta';
        var bits = [];
        bits.push(room.builtin ? '系统群组' : (room.visibility === 'public' ? '公共群组' : '私人群组'));
        bits.push(room.locked ? '已设密码' : '无密码');
        if (room.ownerName) bits.push('群主 ' + room.ownerName);
        meta.textContent = bits.join(' · ');
        main.appendChild(nameEl);
        main.appendChild(meta);
        row.appendChild(main);

        var actions = document.createElement('div');
        actions.className = 'admin-row-actions';

        var editBtn = document.createElement('button');
        editBtn.className = 'icon-btn';
        editBtn.title = '编辑';
        editBtn.innerHTML = iconSvg('edit');
        editBtn.addEventListener('click', function () {
          openRoomModal('edit', room);
        });
        actions.appendChild(editBtn);

        var delBtn = document.createElement('button');
        delBtn.className = 'icon-btn';
        delBtn.title = '删除';
        delBtn.innerHTML = iconSvg('trash');
        delBtn.addEventListener('click', function () {
          state.editingRoom = room;
          deleteEditingRoom();
        });
        actions.appendChild(delBtn);

        row.appendChild(actions);
        wrap.appendChild(row);
      });
      if (!res.rooms.length) {
        wrap.innerHTML = '<div class="admin-row-meta">还没有任何群组</div>';
      }
    });
  }

  // ---------------- 侧栏 / 视口 ----------------
  function isMobile() { return window.matchMedia('(max-width: 820px)').matches; }

  function updatePlaceholder() {
    var input = el('message-input');
    if (!input) return;
    var short = window.matchMedia('(orientation: landscape) and (max-height: 559px)').matches;
    input.placeholder = isMobile() || short ? '发消息' : '发消息，Enter 发送，Shift + Enter 换行';
  }

  function toggleSidebar() {
    var app = el('app');
    if (isMobile()) {
      var open = !app.classList.contains('mobile-open');
      app.classList.remove('mobile-open');
      if (open) {
        app.classList.add('boards-collapsed');
        app.classList.add('mobile-open');
      }
    } else {
      app.classList.toggle('collapsed');
      try { localStorage.setItem(LS.collapsed, app.classList.contains('collapsed') ? '1' : '0'); } catch (e) {}
    }
  }

  function saveBoardsCollapsed() {
    try { localStorage.setItem(LS.boardsCollapsed, el('app').classList.contains('boards-collapsed') ? '1' : '0'); } catch (e) {}
  }

  function hideBoards() {
    el('app').classList.add('boards-collapsed');
    saveBoardsCollapsed();
  }

  function toggleBoards() {
    var app = el('app');
    var collapsed = app.classList.toggle('boards-collapsed');
    saveBoardsCollapsed();
    if (isMobile() && !collapsed) app.classList.remove('mobile-open');
  }

  function closeMobileSidebar() {
    var app = el('app');
    app.classList.remove('mobile-open');
    if (isMobile()) app.classList.add('boards-collapsed');
  }

  // ---------------- 事件绑定 ----------------
  var appBound = false;

  function bindAppEvents() {
    if (appBound) return;
    appBound = true;

    // 画板视图：点关闭按钮或随便点一个频道，都退回聊天
    var wbClose = el('wb-close');
    if (wbClose) wbClose.addEventListener('click', closeBoardView);
    var convList = el('conv-list');
    if (convList) convList.addEventListener('click', closeBoardView, true);

    el('btn-toggle-sidebar').addEventListener('click', toggleSidebar);
    el('btn-hide-sidebar').addEventListener('click', toggleSidebar);
    el('btn-hide-boards').addEventListener('click', hideBoards);
    if (el('btn-toggle-boards')) el('btn-toggle-boards').addEventListener('click', toggleBoards);
    el('sidebar-mask').addEventListener('click', closeMobileSidebar);
    el('me-card').addEventListener('click', openDrawer);
    el('drawer-close').addEventListener('click', closeDrawer);
    el('drawer-mask').addEventListener('click', closeDrawer);
    el('save-settings').addEventListener('click', saveSettings);
    el('btn-logout').addEventListener('click', logout);
    el('btn-delete-self').addEventListener('click', function () {
      if (state.isAdmin) {
        toast('管理员不能删除自己的账号');
        return;
      }
      el('del-pass').value = '';
      el('del-error').textContent = '';
      el('del-modal').classList.add('open');
      setTimeout(function () { el('del-pass').focus(); }, 80);
    });
    el('del-cancel').addEventListener('click', function () {
      el('del-modal').classList.remove('open');
    });
    el('del-ok').addEventListener('click', submitDeleteSelf);
    el('del-pass').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') submitDeleteSelf();
    });
    el('btn-change-pass').addEventListener('click', changePassword);
    el('btn-friends').addEventListener('click', openFriends);
    el('friends-close').addEventListener('click', function () {
      el('friends-modal').classList.remove('open');
    });
    el('friends-modal').addEventListener('click', function (e) {
      if (e.target === el('friends-modal')) el('friends-modal').classList.remove('open');
    });
    el('friend-search-input').addEventListener('input', function () {
      state.friendQuery = el('friend-search-input').value || '';
      renderFriends();
    });
    var friendTabs = document.querySelectorAll('.friend-tab');
    for (var ft = 0; ft < friendTabs.length; ft++) {
      (function (tab) {
        tab.addEventListener('click', function () {
          state.friendTab = tab.getAttribute('data-tab');
          renderFriends();
        });
      })(friendTabs[ft]);
    }

    el('btn-admin').addEventListener('click', openAdminModal);
    el('admin-close').addEventListener('click', function () {
      el('admin-modal').classList.remove('open');
    });
    el('admin-create').addEventListener('click', function () {
      openRoomModal('create', null);
    });

    var tabs = document.querySelectorAll('.drawer-tab');
    for (var t = 0; t < tabs.length; t++) {
      (function (tab) {
        tab.addEventListener('click', function () { switchPane(tab.getAttribute('data-pane')); });
      })(tabs[t]);
    }

    el('btn-room-manage').addEventListener('click', function () {
      var room = roomById(state.activeId);
      if (!room || !canManageRoom(room)) return;
      openRoomModal('edit', room);
    });

    el('rm-board-new').addEventListener('click', createRoomBoard);
    el('rm-board-link').addEventListener('click', openPickModal);
    el('pick-cancel').addEventListener('click', function () {
      el('pick-modal').classList.remove('open');
    });

    el('rm-cancel').addEventListener('click', function () {
      el('room-modal').classList.remove('open');
    });
    el('rm-ok').addEventListener('click', submitRoomForm);
    el('rm-delete').addEventListener('click', deleteEditingRoom);
    el('rm-public').addEventListener('change', function () {
      var pub = el('rm-public').checked;
      el('rm-code-wrap').style.display = pub ? 'none' : 'block';
      el('rm-pass-label').style.display = pub ? 'none' : 'block';
      el('rm-pass').style.display = pub ? 'none' : 'block';
    });

    el('btn-join-room').addEventListener('click', function () { openJoinModal(); });
    el('join-cancel').addEventListener('click', function () {
      el('join-modal').classList.remove('open');
    });

    el('pw-cancel').addEventListener('click', function () {
      el('pw-modal').classList.remove('open');
      state.pendingRoomId = '';
    });
    el('pw-ok').addEventListener('click', submitRoomPassword);
    el('pw-input').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') submitRoomPassword();
    });

    el('send-button').addEventListener('click', sendMessage);

    var input = el('message-input');
    input.addEventListener('input', function () {
      autoResize();
      sendTyping();
    });
    input.addEventListener('keydown', function (event) {
      if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
        event.preventDefault();
        sendMessage();
      }
    });

    el('search-input').addEventListener('input', renderConvs);

    var emojiToggle = el('emoji-toggle');
    el('attach-btn').addEventListener('click', function () { el('attach-input').click(); });
    el('attach-input').addEventListener('change', function (event) {
      addPendingFiles(event.target.files);
      event.target.value = '';
    });
    emojiToggle.addEventListener('click', function (e) {
      e.stopPropagation();
      el('emoji-picker').classList.toggle('visible');
    });
    document.addEventListener('click', function (e) {
      var picker = el('emoji-picker');
      if (picker.classList.contains('visible') && !picker.contains(e.target) && e.target !== emojiToggle) {
        picker.classList.remove('visible');
      }
    });

    EMOJIS.forEach(function (emoji) {
      var span = document.createElement('span');
      span.textContent = emoji;
      span.addEventListener('click', function () {
        input.value += emoji;
        input.focus();
        autoResize();
      });
      el('emoji-picker').appendChild(span);
    });

    el('set-upload-btn').addEventListener('click', function () { el('set-avatar-file').click(); });
    el('set-avatar-file').addEventListener('change', function (event) {
      var file = event.target.files && event.target.files[0];
      if (!file) return;
      fileToAvatar(file).then(function (dataUrl) {
        state.setAvatar = dataUrl;
        renderSetAvatar();
        renderSetIconRow();
      }).catch(function (err) {
        toast(err.message || '头像处理失败');
      });
      event.target.value = '';
    });

    el('btn-new-room').addEventListener('click', function () {
      openRoomModal('create', null);
    });

    if (localStorage.getItem(LS.collapsed) === '1' && !isMobile()) {
      el('app').classList.add('collapsed');
    }
    if (isMobile() || localStorage.getItem(LS.boardsCollapsed) === '1') {
      el('app').classList.add('boards-collapsed');
    }

    window.addEventListener('resize', function () {
      if (!isMobile()) closeMobileSidebar();
      if (isMobile()) el('app').classList.add('boards-collapsed');
      else {
        var bc = localStorage.getItem(LS.boardsCollapsed) === '1';
        el('app').classList.toggle('boards-collapsed', bc);
      }
      updatePlaceholder();
      autoResize();
    });
    window.addEventListener('orientationchange', function () {
      setTimeout(function () {
        updatePlaceholder();
        autoResize();
        scrollToBottom(true);
      }, 260);
    });
  }

  // ---------------- 启动 ----------------
  function showSetup() {
    el('setup-block').style.display = 'block';
    el('auth-block').style.display = 'none';
    setTimeout(function () { el('setup-pass').focus(); }, 80);
  }

  var booted = false;
  function init() {
    if (booted) return;
    booted = true;

    // 切换按钮先绑上：后面任何一步出错，这两个按钮都还能用
    document.querySelectorAll('[data-theme-btn]').forEach(function (b) {
      b.addEventListener('click', toggleTheme);
    });
    document.querySelectorAll('[data-lang-btn]').forEach(function (b) {
      b.addEventListener('click', toggleLang);
    });

    // 在版本号后面带上系统版本：以后出问题，截图就能看出是哪一代 iPadOS
    try {
      var mUA = (navigator.userAgent || '').match(/OS (\\d+)[_.](\\d+)/);
      var ab = el('auth-build');
      if (mUA && ab) ab.textContent += ' · iOS ' + mUA[1] + '.' + mUA[2];
    } catch (e) {}

    // 主题与语言：先读本地偏好，再渲染界面，避免闪一下
    try {
      var savedTheme = localStorage.getItem('zcd_theme');
      if (savedTheme === 'dark' || savedTheme === 'light') state.theme = savedTheme;
      var savedLang = localStorage.getItem('zcd_lang');
      if (savedLang === 'zh' || savedLang === 'en') state.lang = savedLang;
    } catch (e) {}
    try { applyTheme(state.theme, false); } catch (e) { console.error('theme', e); }
    try { paintIcons(); } catch (e) { console.error('icons', e); }

    // 邀请码是否必填由 CF 密钥 ONOFF 决定
    fetch('/chat/api/auth', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'config' })
    }).then(function (r) { return r.json(); }).then(function (res) {
      if (res && res.ok) {
        state.inviteRequired = !!res.inviteRequired;
        var wrap = document.querySelector('#auth-invite');
        if (wrap && !state.inviteRequired) {
          var field = wrap.closest('div');
          if (field) field.style.display = 'none';
        }
      }
    }).catch(function () {});

    try { applyLang(state.lang, false); } catch (e) { console.error('lang', e); }

    // 首次部署：还没有管理员账号时，把「设置管理员密码」的表单顶上来，
    // 否则谁都登录不进去（正常部署 hasAdmin 为 true，这段不会生效）
    if (!state.token) {
      fetch('/chat/api/auth', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action: 'status' })
      }).then(function (r) { return r.json(); }).then(function (res) {
        if (res && res.ok && res.initialized === false) showSetup();
      }).catch(function () {});
    }

    el('auth-toggle').addEventListener('click', function () {
      setAuthMode(state.authMode === 'login' ? 'register' : 'login');
    });
    el('auth-submit').addEventListener('click', submitAuth);
    el('auth-pass').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') submitAuth();
    });
    el('auth-nick').addEventListener('input', renderRegAvatar);
    el('setup-submit').addEventListener('click', submitSetup);
    el('btn-bulk').addEventListener('click', openBulk);
    el('bulk-cancel').addEventListener('click', function () {
      el('bulk-modal').classList.remove('open');
    });
    el('bulk-run').addEventListener('click', runBulk);
    el('bulk-modal').addEventListener('click', function (e) {
      if (e.target === el('bulk-modal')) el('bulk-modal').classList.remove('open');
    });
    el('setup-pass2').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') submitSetup();
    });

    el('reg-upload-btn').addEventListener('click', function () { el('reg-avatar-file').click(); });
    el('reg-avatar-file').addEventListener('change', function (event) {
      var file = event.target.files && event.target.files[0];
      if (!file) return;
      fileToAvatar(file).then(function (dataUrl) {
        state.regAvatar = dataUrl;
        renderRegAvatar();
        renderRegIconRow();
      }).catch(function (err) {
        showAuthError(err.message || '头像处理失败');
      });
      event.target.value = '';
    });

    setAuthMode('login');
    fillLastUser();

    iconAvatarUrl('cat').then(function (url) {
      if (!state.regAvatar) {
        state.regAvatar = url || '';
        renderRegAvatar();
      }
      renderRegIconRow();
    });

    // 从白板跳过来时带了一次性票据，直接换成聊天会话，不用再注册一遍
    var ssoTicket = '';
    try { ssoTicket = new URLSearchParams(location.search).get('sso') || ''; } catch (e) {}
    if (ssoTicket) {
      try { history.replaceState(null, '', location.pathname); } catch (e) {}
      fetch('/api/sso', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: ssoTicket })
      }).then(function (r) { return r.json(); }).then(function (res) {
        if (res && res.ok) adoptSession(res);
      }).catch(function () {});
    }

    // 账号统一走注册（邀请码）和登录，不用再单独「初始化管理员」
    el('auth-user').focus();
  }

  // iPad 上从后台切回来、或者手势返回时页面可能从 bfcache 恢复，
  // 这时 JS 状态还在但事件已经不可靠，直接重载最稳
  // 出错时留个痕迹，控制台敲 __zcdErr 就能看到
  window.addEventListener('error', function (e) {
    window.__zcdErr = window.__zcdErr || [];
    window.__zcdErr.push((e.message || '') + ' @' + (e.lineno || 0) + ':' + (e.colno || 0));
  });

  window.addEventListener('pageshow', function (e) {
    if (e.persisted) window.location.reload();
  });

  // 脚本在 body 末尾，DOM 已经解析完，直接点灯；
  // 不能只靠 DOMContentLoaded —— defer 的 CDN 脚本卡住时它迟迟不触发，登录页会空白
  // 初始化包一层：异常直接显示在页面上，不再出现「点了没反应又不知道哪错」
  function boot() {
    try {
      init();
      window.__ZCD_BOOTED = true;
    } catch (err) {
      if (window.__zcdFatal) {
        window.__zcdFatal('初始化出错: ' + ((err && err.message) || String(err)) +
          '\\n' + ((err && err.stack) || '').split('\\n').slice(0, 3).join('\\n'), '#c0392b');
      }
      throw err;
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
    setTimeout(boot, 0);
  } else {
    boot();
  }
})();

</script>
</body>
</html>
`;

export {
  ChatRoom,
  src_default as default
};
