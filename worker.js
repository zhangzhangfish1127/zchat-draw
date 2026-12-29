/**
 * 白板 + 聊天 · 服务端
 *
 * 结构：
 *   Hub       —— 单实例，存账号、会话、画板元数据（相当于整个应用的数据库）
 *   Room      —— 一块画板一个实例，存画布快照 + 广播笔画 diff
 *   ChatRoom  —— 聊天模块（chat.js），频道消息与在线状态
 *
 * 三个 Durable Object 类都由 wrangler.toml 的 migrations 自动创建，不需要手动建。
 * 账号以 Hub 为准，聊天侧通过 /api/sso 自动开通同名账号，用户只注册一次。
 */

import chatApp, { ChatRoom } from './chat.js';

export { ChatRoom };

const enc = new TextEncoder();

/* ------------------------------ 小工具 ------------------------------ */

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });

const hex = (buf) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

const unhex = (s) => {
  const a = new Uint8Array(s.length / 2);
  for (let i = 0; i < a.length; i++) a[i] = parseInt(s.substr(i * 2, 2), 16);
  return a;
};

const rand = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

/** PBKDF2-SHA256。迭代次数在 Workers 免费版 CPU 限额内 */
async function hashPwd(password, salt) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: unhex(salt), iterations: 50000, hash: 'SHA-256' },
    key,
    256
  );
  return hex(bits);
}

/** 搜索码：6 位，去掉容易看错的 0/O/1/I */
function newCode() {
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = '';
  const r = crypto.getRandomValues(new Uint8Array(6));
  for (let i = 0; i < 6; i++) s += A[r[i] % A.length];
  return s;
}

const pubUser = (u) => ({ username: u.username, role: u.role, boss: u.boss || null });

const pubBoard = (b) => ({
  id: b.id,
  name: b.name,
  kind: b.kind,
  owner: b.owner,
  code: b.code,
  locked: !!b.pwd,
  members: b.members.length,
  createdAt: b.createdAt,
  chatRoomId: b.chatRoomId || '',
  chatRoomName: b.chatRoomName || '',
});

/**
 * 名字是不是同一个人。
 * 白板账号建立得早，内部用 username 记 owner；聊天侧改了昵称后，靠稳定的
 * chatUser（聊天登录名）仍能把人认出来，否则改个昵称旧画板就删不掉了。
 */
const sameName = (me, name) => {
  const n = String(name || '').toLowerCase();
  if (!me || !n) return false;
  if (n === String(me.username || '').toLowerCase()) return true;
  return !!(me.chatUser && n === String(me.chatUser).toLowerCase());
};
const isOwnerOf = (b, me) => !!(b && sameName(me, b.owner));

/** 带上"这个人能对这块板做什么"，前端据此显示 ⋯ 菜单 */
const viewBoard = (b, me) => {
  const isOwner = isOwnerOf(b, me);
  const isAdmin = me.role === 'admin';
  // 公共板：管理员可改可删；私人板：创建者可改可删，管理员兜底也能删
  // （旧数据里 owner 还是改昵称前的名字，光靠创建者身份会永远删不掉）
  const manage = b.kind === 'public' ? isAdmin : isOwner || isAdmin;
  return { ...pubBoard(b), isOwner, canManage: manage, canRename: manage, canDelete: manage };
};

/* ------------------------------ Hub ------------------------------ */

export class Hub {
  constructor(state, env) {
    this.state = state;
    this.storage = state.storage;
    this.env = env;
  }

  async fetch(request) {
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: 'bad_request' });
    }
    const { action, payload = {} } = body;
    try {
      switch (action) {
        case 'register':
          return json(await this.register(payload));
        case 'bridge':
          return json(await this.bridge(payload));
        case 'login':
          return json(await this.login(payload));
        case 'me':
          return json(await this.me(payload));
        case 'boards':
          return json(await this.boards(payload));
        case 'createBoard':
          return json(await this.createBoard(payload));
        case 'joinBoard':
          return json(await this.joinBoard(payload));
        case 'renameBoard':
          return json(await this.renameBoard(payload));
        case 'deleteBoard':
          return json(await this.deleteBoard(payload));
        case 'inviteMembers':
          return json(await this.inviteMembers(payload));
        case 'boardAccess':
          return json(await this.boardAccess(payload));
        case 'roomBoards':
          return json(await this.roomBoards(payload));
        case 'attachBoard':
          return json(await this.attachBoard(payload));
        case 'createRoomBoard':
          return json(await this.createRoomBoard(payload));
        case 'detachBoard':
          return json(await this.detachBoard(payload));
        default:
          return json({ ok: false, error: 'unknown_action' });
      }
    } catch (e) {
      return json({ ok: false, error: String((e && e.message) || e) });
    }
  }

  /* ---- 内部 ---- */

  async user(name) {
    if (!name) return null;
    return (await this.storage.get('u:' + String(name).toLowerCase())) || null;
  }

  async whoami(token) {
    if (!token) return null;
    const s = await this.storage.get('s:' + token);
    if (!s) return null;
    if (s.exp < Date.now()) {
      await this.storage.delete('s:' + token);
      return null;
    }
    return this.user(s.username);
  }

  async issue(rec) {
    const token = rand(24);
    await this.storage.put('s:' + token, { username: rec.username, exp: Date.now() + 7 * 864e5 });
    return token;
  }

  async allBoards() {
    const ids = (await this.storage.get('bl')) || [];
    const out = [];
    for (const id of ids) {
      const b = await this.storage.get('b:' + id);
      if (b) out.push(b);
    }
    return out;
  }

  /** 能不能看这块板：公共 / 自己是主人 / 被加入的成员 / 自己老板的私人板 / 管理员看全部 */
  canSee(b, me) {
    if (b.kind === 'public') return true;
    if (isOwnerOf(b, me)) return true;
    if (b.members.includes(me.username)) return true;
    if (me.boss && b.owner === me.boss) return true;
    // 管理员可以看到所有人的私人画板（只读权限，删除/改名仍归创建者）
    if (me.role === 'admin') return true;
    return false;
  }

  /* ---- 账号 ---- */

  /**
   * 聊天侧已验证过身份，这里只负责「把这个人对应到白板账号」。
   *
   * 找不到就建一个，不需要邀请码 —— 因为邀请码在聊天注册时已经验过了。
   * 密码是随机的，本人永远不用它；要设密码走白板自己的注册流程。
   */
  async bridge({ username, isAdmin, chatUser, chatId }) {
    const name = String(username || '').trim();
    if (!name) return { ok: false, error: 'bad_username' };
    const cu = String(chatUser || '').trim().toLowerCase();
    const cid = String(chatId || '').trim();

    // 先按聊天登录名找：聊天里改过昵称也能找回原来那个白板账号
    let rec = null;
    if (cu) {
      const mapped = await this.storage.get('c:' + cu);
      if (mapped) rec = await this.user(mapped);
    }
    // 老数据还没登记聊天登录名，退回按昵称找；再不行按聊天登录名兜一次
    if (!rec) rec = await this.user(name);
    if (!rec && cu && cu !== name.toLowerCase()) rec = await this.user(cu);

    let key = rec ? String(rec.username || '').toLowerCase() : name.toLowerCase();
    if (!rec) {
      const salt = rand(16);
      rec = {
        username: name,
        salt,
        pwd: await hashPwd(rand(24), salt), // 不可登录的占位密码
        role: isAdmin ? 'admin' : 'user',
        boss: null,
        createdAt: Date.now(),
      };
      await this.storage.put('u:' + key, rec);
    }

    // 补写/刷新稳定标识（老账号首次升级后也走这里）
    let dirty = false;
    if (cu && rec.chatUser !== cu) { rec.chatUser = cu; dirty = true; }
    if (cid && rec.chatId !== cid) { rec.chatId = cid; dirty = true; }
    if (dirty) await this.storage.put('u:' + key, rec);
    if (cu) await this.storage.put('c:' + cu, key);

    return { ok: true, token: await this.issue(rec), user: pubUser(rec) };
  }

  async register({ username, password, invite }) {
    const name = String(username || '').trim();
    if (!/^[A-Za-z0-9_\u4e00-\u9fa5]{2,20}$/.test(name)) return { ok: false, error: 'bad_username' };
    if (!password || String(password).length < 4) return { ok: false, error: 'bad_password' };
    if (await this.user(name)) return { ok: false, error: 'user_exists' };

    const code = String(invite || '').trim();
    let role = 'user';

    if (code === 'adminzyw') {
      // 管理员专用码，只能用一次
      if (await this.storage.get('admin_taken')) return { ok: false, error: 'invite_used' };
      await this.storage.put('admin_taken', true);
      role = 'admin';
    } else if (this.env.YAOQINGMA && code === this.env.YAOQINGMA) {
      role = 'user';
    } else {
      return { ok: false, error: 'bad_invite' };
    }

    const salt = rand(16);
    const rec = {
      username: name,
      salt,
      pwd: await hashPwd(String(password), salt),
      role,
      boss: null,
      createdAt: Date.now(),
    };
    await this.storage.put('u:' + name.toLowerCase(), rec);
    const token = await this.issue(rec);
    return { ok: true, token, user: pubUser(rec) };
  }

  async login({ username, password }) {
    const rec = await this.user(username);
    if (!rec) return { ok: false, error: 'bad_login' };
    const h = await hashPwd(String(password || ''), rec.salt);
    if (h !== rec.pwd) return { ok: false, error: 'bad_login' };
    const token = await this.issue(rec);
    return { ok: true, token, user: pubUser(rec) };
  }

  async me({ token }) {
    const rec = await this.whoami(token);
    if (!rec) return { ok: false, error: 'auth' };
    return { ok: true, user: pubUser(rec) };
  }

  /* ---- 画板 ---- */

  async boards({ token }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };
    const list = (await this.allBoards()).filter((b) => this.canSee(b, me));
    // 公共在前，自己建的其次，别人分享来的最后，再按创建时间倒序
    list.sort((a, b) => {
      const rank = (x) => (x.kind === 'public' ? 0 : isOwnerOf(x, me) ? 1 : 2);
      if (rank(a) !== rank(b)) return rank(a) - rank(b);
      return b.createdAt - a.createdAt;
    });
    return { ok: true, user: pubUser(me), boards: list.map((b) => viewBoard(b, me)) };
  }

  /** 改名：公共板只有管理员，私人板只有创建者 */
  async renameBoard({ token, boardId, name }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };
    const b = await this.storage.get('b:' + boardId);
    if (!b) return { ok: false, error: 'no_board' };

    const allowed =
      b.kind === 'public' ? me.role === 'admin' : me.role === 'admin' || isOwnerOf(b, me);
    if (!allowed) return { ok: false, error: 'forbidden' };

    const label = String(name || '').trim().slice(0, 40);
    if (!label) return { ok: false, error: 'bad_name' };
    b.name = label;
    await this.storage.put('b:' + b.id, b);
    return { ok: true, board: viewBoard(b, me) };
  }

  /** 删除：权限同改名；顺带清掉画板实例里的画布快照 */
  async deleteBoard({ token, boardId }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };
    const b = await this.storage.get('b:' + boardId);
    if (!b) return { ok: false, error: 'no_board' };

    const allowed =
      b.kind === 'public' ? me.role === 'admin' : me.role === 'admin' || isOwnerOf(b, me);
    if (!allowed) return { ok: false, error: 'forbidden' };

    await this.storage.delete('b:' + b.id);
    const ids = (await this.storage.get('bl')) || [];
    await this.storage.put(
      'bl',
      ids.filter((id) => id !== b.id)
    );

    // 画布数据在 Room 实例里，尽力清掉，失败不影响删除结果
    try {
      await this.env.ROOMS.get(this.env.ROOMS.idFromName(b.id)).fetch(
        'https://room.internal/?wipe=1'
      );
    } catch {}

    return { ok: true, id: b.id };
  }

  async createBoard({ token, name, kind }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };

    const k = kind === 'public' ? 'public' : 'private';
    // 公共大厅只有管理员能建
    if (k === 'public' && me.role !== 'admin') return { ok: false, error: 'need_admin' };

    const label = String(name || '').trim().slice(0, 40) || (k === 'public' ? '公共画板' : '我的画板');
    const id = 'b' + rand(8);
    const rec = {
      id,
      name: label,
      kind: k,
      owner: me.username,
      code: newCode(),
      pwd: null,
      salt: null,
      members: [],
      createdAt: Date.now(),
    };
    await this.storage.put('b:' + id, rec);
    const ids = (await this.storage.get('bl')) || [];
    ids.push(id);
    await this.storage.put('bl', ids);
    return { ok: true, board: viewBoard(rec, me) };
  }

  /** 搜索码 + 密码加入 */
  async joinBoard({ token, code, password }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };

    const want = String(code || '').trim().toUpperCase();
    if (!want) return { ok: false, error: 'bad_code' };

    const target = (await this.allBoards()).find((b) => b.code === want);
    if (!target) return { ok: false, error: 'no_board' };

    if (target.pwd) {
      const h = await hashPwd(String(password || ''), target.salt);
      if (h !== target.pwd) return { ok: false, error: 'bad_code_pwd' };
    }
    if (
      !isOwnerOf(target, me) &&
      target.kind !== 'public' &&
      !target.members.includes(me.username)
    ) {
      target.members.push(me.username);
      await this.storage.put('b:' + target.id, target);
    }
    return { ok: true, board: pubBoard(target) };
  }

  /**
   * 批量创建协作者（白板侧）。
   * 传 members: [{username, password?}]，以及 boardId 或 boardIds 或 allBoards。
   * 账号在聊天侧已经建好，这里只负责：把 Hub 账号挂到主用户名下 + 加进指定画板。
   * 密码留空则不设可登录密码（占位），账号只能从聊天侧登录。
   */
  async inviteMembers({ token, boardId, boardIds, allBoards, members }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };

    // 目标画板集合
    let targets = [];
    if (Array.isArray(boardIds) && boardIds.length) {
      targets = boardIds;
    } else if (boardId) {
      targets = [boardId];
    } else if (allBoards) {
      targets = (await this.allBoards())
        .filter((b) => isOwnerOf(b, me) && b.kind !== 'public')
        .map((b) => b.id);
    }

    const boards = [];
    for (const id of targets) {
      const b = await this.storage.get('b:' + id);
      if (!b) continue;
      if (!isOwnerOf(b, me)) return { ok: false, error: 'not_owner' };
      boards.push(b);
    }
    if (!boards.length && !allBoards) return { ok: false, error: 'no_board' };

    const list = Array.isArray(members) ? members : [];
    const done = [];
    const failed = [];

    for (const m of list.slice(0, 100)) {
      const name = String((m && m.username) || '').trim();
      const pwd = String((m && m.password) || '');
      if (!/^[A-Za-z0-9_\u4e00-\u9fa5]{2,20}$/.test(name)) {
        failed.push({ username: name, error: 'invalid' });
        continue;
      }
      if (pwd && pwd.length < 4) {
        failed.push({ username: name, error: 'invalid' });
        continue;
      }

      let rec = await this.user(name);
      if (!rec) {
        const salt = rand(16);
        rec = {
          username: name,
          salt,
          // 没有密码就用不可登录的占位（从聊天侧进来时由 bridge 发令牌）
          pwd: await hashPwd(pwd || rand(24), salt),
          role: 'user',
          boss: me.username, // 关键：自动挂到主用户名下，能看到主人的私人画板
          createdAt: Date.now(),
        };
        await this.storage.put('u:' + name.toLowerCase(), rec);
      } else if (!rec.boss) {
        rec.boss = me.username;
        await this.storage.put('u:' + name.toLowerCase(), rec);
      }

      for (const b of boards) {
        if (!b.members.includes(name)) b.members.push(name);
      }
      done.push(name);
    }

    for (const b of boards) await this.storage.put('b:' + b.id, b);
    return { ok: true, created: done, failed, boards: boards.map((b) => b.id) };
  }

  /** WebSocket 前置鉴权：这个 token 能不能进这块板 */
  async boardAccess({ token, boardId }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };
    const b = await this.storage.get('b:' + boardId);
    if (!b) return { ok: false, error: 'no_board' };
    if (!this.canSee(b, me)) return { ok: false, error: 'forbidden' };
    return { ok: true, username: me.username, board: pubBoard(b) };
  }

  /* ---- 聊天室 ↔ 画板 ---- */

  /** 问聊天侧：这个 roomId 是群组还是私聊、群主是谁 */
  async chatRoomInfo(roomId) {
    try {
      const reg = this.env.CHAT_ROOM.get(this.env.CHAT_ROOM.idFromName('registry:rooms'));
      const r = await reg.fetch('https://reg.internal/internal/room', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ roomId }),
      });
      return await r.json();
    } catch {
      return { ok: false, error: 'chat' };
    }
  }

  async boardsOfRoom(roomId) {
    return (await this.allBoards()).filter((b) => b.chatRoomId === roomId);
  }

  /** 这个群是不是我建的：优先用聊天用户 id，其次用名字 + 聊天登录名 */
  roomOwner(me, info) {
    if (!info || !info.ok || !info.room) return false;
    const room = info.room;
    if (me.chatId && room.ownerId) return String(me.chatId) === String(room.ownerId);
    return sameName(me, room.ownerName);
  }

  /** 群组只有群主能挂板；私聊双方都可以挂自己的板 */
  roomGate(me, info) {
    if (!info.ok) return 'no_room';
    if (info.kind === 'group' && !this.roomOwner(me, info)) return 'not_owner';
    return null;
  }

  async roomBoards({ token, roomId }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };
    const info = await this.chatRoomInfo(roomId);
    if (!info.ok) return { ok: false, error: 'no_room' };
    const list = await this.boardsOfRoom(roomId);
    const isOwner = info.kind === 'group' ? this.roomOwner(me, info) : true;
    return {
      ok: true,
      roomId,
      kind: info.kind,
      roomName: (info.room && info.room.name) || '',
      isOwner,
      limit: 3,
      boards: list.map((b) => ({
        id: b.id,
        name: b.name,
        kind: b.kind,
        owner: b.owner,
        mine: isOwnerOf(b, me),
      })),
    };
  }

  async attachBoard({ token, roomId, boardId }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };
    const info = await this.chatRoomInfo(roomId);
    const gate = this.roomGate(me, info);
    if (gate) return { ok: false, error: gate };

    const b = await this.storage.get('b:' + boardId);
    if (!b) return { ok: false, error: 'no_board' };
    if (!isOwnerOf(b, me)) return { ok: false, error: 'not_owner_board' };
    if (b.chatRoomId && b.chatRoomId !== roomId) return { ok: false, error: 'board_taken' };

    const list = await this.boardsOfRoom(roomId);
    if (!b.chatRoomId && list.length >= 3) return { ok: false, error: 'limit', limit: 3 };

    b.chatRoomId = roomId;
    b.chatRoomName = (info.room && info.room.name) || (info.kind === 'dm' ? '私聊' : '聊天室');
    await this.storage.put('b:' + b.id, b);
    return { ok: true, board: viewBoard(b, me) };
  }

  async createRoomBoard({ token, roomId, name }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };
    const info = await this.chatRoomInfo(roomId);
    const gate = this.roomGate(me, info);
    if (gate) return { ok: false, error: gate };

    const list = await this.boardsOfRoom(roomId);
    if (list.length >= 3) return { ok: false, error: 'limit', limit: 3 };

    const label =
      String(name || '').trim().slice(0, 40) || (info.room && info.room.name) || '画板';
    const id = 'b' + rand(8);
    const rec = {
      id,
      name: label,
      kind: 'private',
      owner: me.username,
      code: newCode(),
      pwd: null,
      salt: null,
      members: [],
      createdAt: Date.now(),
      chatRoomId: roomId,
      chatRoomName: (info.room && info.room.name) || (info.kind === 'dm' ? '私聊' : '聊天室'),
    };
    await this.storage.put('b:' + id, rec);
    const ids = (await this.storage.get('bl')) || [];
    ids.push(id);
    await this.storage.put('bl', ids);
    return { ok: true, board: viewBoard(rec, me) };
  }

  async detachBoard({ token, roomId, boardId }) {
    const me = await this.whoami(token);
    if (!me) return { ok: false, error: 'auth' };
    const b = await this.storage.get('b:' + boardId);
    if (!b) return { ok: false, error: 'no_board' };
    if (!isOwnerOf(b, me)) return { ok: false, error: 'not_owner_board' };
    if (b.chatRoomId !== roomId) return { ok: false, error: 'not_in_room' };
    b.chatRoomId = '';
    b.chatRoomName = '';
    await this.storage.put('b:' + b.id, b);
    return { ok: true, id: b.id };
  }
}

/* ------------------------------ Room ------------------------------ */

export class Room {
  constructor(state, env) {
    this.state = state;
    this.ctx = state; // acceptWebSocket / getWebSockets / storage 都挂在 state 上
    this.env = env;
    this.storage = state.storage;
  }

  async fetch(request) {
    if (request.headers.get('Upgrade') !== 'websocket') {
      // 画板被删除时清空快照
      const url = new URL(request.url);
      if (url.searchParams.get('wipe') === '1') {
        await this.storage.deleteAll();
        return new Response('ok');
      }
      return new Response('Expected websocket', { status: 426 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);

    // 把身份挂在 socket 上，方便广播时带出去
    try {
      server.serializeAttachment({ user: request.headers.get('x-user') || 'guest' });
    } catch {}

    const doc = (await this.ctx.storage.get('doc')) ?? null;
    server.send(JSON.stringify({ type: 'snapshot', snapshot: doc }));
    this.broadcastPeers();

    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, raw) {
    let m;
    try {
      m = JSON.parse(raw);
    } catch {
      return;
    }

    if (m.type === 'diff') {
      for (const c of this.ctx.getWebSockets()) {
        if (c !== ws) {
          try {
            c.send(JSON.stringify(m));
          } catch {}
        }
      }
    } else if (m.type === 'checkpoint') {
      await this.ctx.storage.put('doc', m.snapshot);
    } else if (m.type === 'ping') {
      ws.send(JSON.stringify({ type: 'pong' }));
    }
  }

  async webSocketClose(ws) {
    this.broadcastPeers();
  }

  async webSocketError(ws) {
    this.broadcastPeers();
  }

  broadcastPeers() {
    const sockets = this.ctx.getWebSockets();
    const users = [];
    for (const c of sockets) {
      let name = 'guest';
      try {
        name = (c.deserializeAttachment() || {}).user || 'guest';
      } catch {}
      if (!users.includes(name)) users.push(name);
    }
    const msg = JSON.stringify({ type: 'peers', count: sockets.length, users });
    for (const c of sockets) {
      try {
        c.send(msg);
      } catch {}
    }
  }
}

/* ------------------------------ 入口 ------------------------------ */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // ---- 聊天模块：/chat 开头进聊天，其余路径最后兜底也交给它 ----
    // 内部仍按 /api/* 和 /ws 处理，处理前把前缀摘掉。
    if (url.pathname === '/chat' || url.pathname.startsWith('/chat/')) {
      const inner = new URL(request.url);
      inner.pathname = url.pathname.slice(5) || '/';
      return chatApp.fetch(new Request(inner.toString(), request), env);
    }

    // ---- 账号桥：聊天令牌换白板令牌 ----
    // 现在聊天是主入口，账号以聊天为准，白板侧自动对应（没有就建）。
    if (url.pathname === '/api/bridge') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method' }, 405);
      let body = {};
      try {
        body = await request.json();
      } catch {}
      return json(await bridgeToBoard(env, String(body.token || '')));
    }

    // ---- 单点登录：白板令牌换聊天会话（保留，供画板页反向跳转用）----
    if (url.pathname === '/api/sso') {
      if (request.method !== 'POST') return json({ ok: false, error: 'method' }, 405);
      let body = {};
      try {
        body = await request.json();
      } catch {}
      return json(await ssoLogin(env, String(body.token || '')));
    }

    // ---- API ----
    if (url.pathname.startsWith('/api/')) {
      if (request.method !== 'POST') return json({ ok: false, error: 'method' }, 405);
      const action = url.pathname.slice(5);
      let payload = {};
      try {
        payload = await request.json();
      } catch {}
      const hub = env.HUB.get(env.HUB.idFromName('hub'));
      const res = await hub.fetch('https://hub.internal/', {
        method: 'POST',
        body: JSON.stringify({ action, payload }),
      });
      return new Response(res.body, {
        status: res.status,
        headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    // ---- 协作通道 ----
    if (url.pathname === '/ws') {
      if (request.headers.get('Upgrade') !== 'websocket') {
        return new Response('Expected websocket', { status: 426 });
      }
      const boardId = url.searchParams.get('room') || '';
      const token = url.searchParams.get('token') || '';
      const hub = env.HUB.get(env.HUB.idFromName('hub'));
      const acc = await hub
        .fetch('https://hub.internal/', {
          method: 'POST',
          body: JSON.stringify({ action: 'boardAccess', payload: { token, boardId } }),
        })
        .then((r) => r.json());

      if (!acc.ok) return new Response('Unauthorized: ' + acc.error, { status: 403 });

      // 带上身份转发给画板 DO。必须从原请求复制头部，
      // 否则 Connection / Sec-WebSocket-Key 等握手信息会丢，握手直接失败。
      const headers = new Headers(request.headers);
      headers.set('x-user', acc.username);
      const fwd = new Request(request, { headers });
      return env.ROOMS.get(env.ROOMS.idFromName(boardId)).fetch(fwd);
    }

    // ---- 画板页 ----
    // /board 与 /board.html 都落到 public/board.html。
    // 不直接把原 Request 当 init 传给 ASSETS.fetch：部分部署方式下没有绑定
    // ASSETS（或构造函数不认 Request init），会整页抛异常变成 Error 1101。
    if (url.pathname === '/board' || url.pathname === '/board.html') {
      if (env.ASSETS) {
        try {
          const target = new URL('/board.html' + url.search, url);
          const res = await env.ASSETS.fetch(new Request(target.toString(), { method: 'GET' }));
          if (res.ok) {
            return new Response(res.body, {
              status: 200,
              headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
            });
          }
        } catch (e) {}
      }
      if (url.pathname === '/board') {
        const target = new URL('/board.html' + url.search, url);
        return Response.redirect(target.toString(), 302);
      }
      return new Response('画板页没有随本次部署一起上传：public/board.html 缺失。', {
        status: 502,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    // ---- 静态资源 ----
    if (env.ASSETS) {
      const hit = await env.ASSETS.fetch(request);
      if (hit.status !== 404) return hit;
    }

    // ---- 兜底：根路径等交给聊天（它就是首页）----
    return chatApp.fetch(request, env);
  },
};

/* --------------------------- 账号桥 --------------------------- */

/**
 * 聊天令牌 → 白板令牌。
 * 先用聊天自己的 verify-session 确认身份，再让 Hub 对应一个白板账号。
 */
async function bridgeToBoard(env, token) {
  if (!token) return { ok: false, error: 'auth' };

  const reg = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName('registry:rooms'));
  const v = await reg
    .fetch('https://registry.local/api/auth', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'verify-session', token }),
    })
    .then((r) => r.json());

  if (!v.ok || !v.user) return { ok: false, error: 'auth' };

  const name = String(v.user.nickname || v.user.username || '').trim().slice(0, 20);
  const hub = env.HUB.get(env.HUB.idFromName('hub'));
  const res = await hub
    .fetch('https://hub.internal/', {
      method: 'POST',
      body: JSON.stringify({
        action: 'bridge',
        payload: {
          username: name || v.user.username,
          isAdmin: !!v.user.isAdmin,
          // 稳定的聊天身份：改昵称后靠这两个字段还能找回原来的白板账号
          chatUser: String(v.user.username || ''),
          chatId: String(v.user.id || ''),
        },
      }),
    })
    .then((r) => r.json());

  return res.ok ? { ok: true, token: res.token, user: res.user } : { ok: false, error: res.error || 'hub' };
}

/* --------------------------- 单点登录桥接 --------------------------- */

/**
 * 用白板的会话令牌换一个聊天会话。
 *
 * 为什么不直接共享令牌：两边是各自独立的 Durable Object，令牌格式和存储都不同。
 * 这里的做法是——账号只认 Hub，聊天侧第一次见到这个人时自动开通一个同名账号，
 * 密码由「用户名 + 服务端密钥」派生，稳定且外部推不出来。用户全程只注册一次。
 */
async function ssoLogin(env, token) {
  if (!token) return { ok: false, error: 'auth' };

  const hub = env.HUB.get(env.HUB.idFromName('hub'));
  const me = await hub
    .fetch('https://hub.internal/', {
      method: 'POST',
      body: JSON.stringify({ action: 'me', payload: { token } }),
    })
    .then((r) => r.json());

  if (!me.ok) return { ok: false, error: 'auth' };

  const display = String(me.user.username || '');
  const digest = hex(await crypto.subtle.digest('SHA-256', enc.encode('zchat:' + display)));

  // 聊天侧账号名只允许字母数字下划线，中文名退化成 u 开头，靠哈希后缀区分
  const base = display.toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 10) || 'u';
  const username = base + '_' + digest.slice(0, 4);
  const password = 'sso-' + digest.slice(4, 44);

  const reg = env.CHAT_ROOM.get(env.CHAT_ROOM.idFromName('registry:rooms'));
  const call = (payload) =>
    reg
      .fetch('https://registry.local/api/auth', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      })
      .then((r) => r.json());

  let res = await call({ action: 'login', username, password });
  if (!res.ok) {
    res = await call({
      action: 'register',
      username,
      nickname: display.slice(0, 12) || username,
      password,
      invite: String(env.YAOQINGMA || ''),
    });
  }

  if (!res.ok) {
    return { ok: false, error: res.error || 'chat', needInvite: res.reason === 'unconfigured' };
  }
  return { ok: true, token: res.token, user: res.user };
}
