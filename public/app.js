import { createQuickdraw } from 'https://cdn.jsdelivr.net/npm/@quickdrawjs/core@0.3.0/src/index.js';
import { DICT, LANGS } from './i18n.js';

/* ============================================================
 * 状态
 * ========================================================== */

const S = {
  lang: (() => {
    const q = new URLSearchParams(location.search).get('lang');
    if (q === 'zh' || q === 'en') return q;
    return localStorage.getItem('wb.lang') || 'zh';
  })(),
  theme: 'light',
  token: localStorage.getItem('wb.token') || '',
  user: null,
  boards: [],
  current: null,   // 当前画板对象（多人）
  board: null,     // quickdraw 实例，全局只建一次
  store: null,
  ws: null,
  seen: false,
  retry: 0,
  cpTimer: null,
  mounted: false,
};

const $ = (id) => document.getElementById(id);
const t = (k) => (DICT[S.lang] && DICT[S.lang][k]) || (DICT.zh && DICT.zh[k]) || k;

/* ============================================================
 * 主题：由聊天界面决定（?theme=dark|light 或 postMessage 同步）
 * ========================================================== */

function applyTheme(next, persist) {
  if (next === 'dark' || next === 'light') S.theme = next;
  document.documentElement.dataset.theme = S.theme;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', S.theme === 'dark' ? '#0b0b0c' : '#fbfaf7');
  if (S.board) {
    try { S.board.editor.setTheme(S.theme === 'dark' ? 'dark' : 'light'); } catch {}
  }
  if (persist) {
    try { localStorage.setItem('wb.theme', S.theme); } catch {}
  }
}

function readThemeFromEnv() {
  const q = new URLSearchParams(location.search).get('theme');
  if (q === 'dark' || q === 'light') return q;
  const saved = localStorage.getItem('wb.theme');
  if (saved === 'dark' || saved === 'light') return saved;
  return 'light';
}

/* ============================================================
 * quickdraw 自带工具栏的中文化
 * 引擎把菜单文案写死在 ui.js 里，这里在 DOM 上做一层替换。
 * ========================================================== */

const QD_ZH = {
  'Select': '选择', 'Select — V': '选择 — V', 'Hand — H': '抓手 — H', 'Draw — D': '画笔 — D',
  'Highlight — I': '荧光笔 — I', 'Eraser — E': '橡皮 — E', 'Shape — G': '形状 — G',
  'Text — T': '文字 — T', 'Sticky note — N': '便签 — N', 'Line — L': '直线 — L',
  'Arrow — A': '箭头 — A', 'Laser — K': '激光笔 — K',
  'Undo': '撤销', 'Undo — ⌘Z': '撤销 — ⌘Z', 'Redo': '重做', 'Redo — ⇧⌘Z': '重做 — ⇧⌘Z',
  'Board menu': '画板菜单', 'More tools': '更多工具', 'Tools': '工具', 'Board': '画板',
  'Duplicate': '复制副本', 'Duplicate — ⌘D': '复制副本 — ⌘D',
  'Delete — ⌫': '删除 — ⌫', 'Delete selection': '删除所选', 'Clear board': '清空画板',
  'Export as PNG': '导出为 PNG', 'Export — transparent': '导出（透明背景）',
  'Export selection': '导出所选', 'Copy as image': '复制为图片',
  'Copy selection as image': '复制所选为图片', 'Insert image': '插入图片',
  'Grid': '网格', 'Theme': '主题', 'Light theme': '浅色主题', 'Dark theme': '深色主题',
  'No grid': '无网格', 'Grid lines': '网格线', 'Ruled paper': '横格纸', 'Grid dots': '点阵',
  'Crosses': '十字', 'Isometric': '等距', 'Lines': '横线', 'Ruled': '横格', 'Dots': '点',
  'None': '无', 'Color & style': '颜色与样式', 'Arrange': '排列',
  'Bring to front': '置于顶层', 'Send to back': '置于底层',
  'Copy': '复制', 'Cut': '剪切', 'Paste': '粘贴', 'Select all': '全选',
  'Edit': '编辑', 'View': '视图', 'Help': '帮助', 'Close': '关闭', 'Cancel / deselect': '取消 / 取消选择',
  'Reset zoom': '重置缩放', 'Zoom in / out': '放大 / 缩小', 'Zoom to fit': '适应画布',
  'Keyboard shortcuts': '快捷键', 'Shape': '形状', 'Text': '文字', 'Sticky note': '便签',
  'Rectangle': '矩形', 'Ellipse': '椭圆', 'Arrow': '箭头', 'Line': '直线', 'Draw': '画笔',
  'Highlight': '荧光笔', 'Eraser': '橡皮', 'Laser': '激光笔',
  'Nudge': '微调', 'Arrows (Shift = 8px)': '方向键（Shift = 8px）',
  'Edit / finish text': '编辑 / 结束输入', 'Enter': '回车', 'Esc': '退出', 'Escape': '退出',
  'Hand (hold Space)': '抓手（按住空格）',
};

const QD_EN = {
  // 英文界面直接还原引擎原文，留出键位以便以后扩展
};

function localizeQdNode(root) {
  if (!root || root.nodeType !== 1) return;
  const dict = S.lang === 'zh' ? QD_ZH : QD_EN;
  if (!Object.keys(dict).length) return;

  // 只在 quickdraw 自己的容器里替换，避免动到我们自己的界面
  const scope = root.closest ? root.closest('.qd-ui, .qd-popover, .qd-dock, .qd-menu') || root : root;

  const walker = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT, null);
  const hits = [];
  while (walker.nextNode()) hits.push(walker.currentNode);
  hits.forEach((node) => {
    const raw = node.nodeValue || '';
    const key = raw.trim();
    if (dict[key]) node.nodeValue = raw.replace(key, dict[key]);
  });

  scope.querySelectorAll('[title], [aria-label]').forEach((el) => {
    ['title', 'aria-label'].forEach((attr) => {
      const key = el.getAttribute(attr);
      if (key && dict[key]) el.setAttribute(attr, dict[key]);
    });
  });
}

function watchQdUi() {
  const obs = new MutationObserver((list) => {
    list.forEach((m) => {
      m.addedNodes.forEach((n) => {
        if (n.nodeType === 1) {
          localizeQdNode(n);
          n.querySelectorAll && n.querySelectorAll('.qd-popover, .qd-menu').forEach(localizeQdNode);
        }
      });
    });
  });
  obs.observe(document.body, { childList: true, subtree: true });
  return obs;
}


/* ============================================================
 * 语言
 * ========================================================== */

function applyLang() {
  document.documentElement.lang = S.lang === 'zh' ? 'zh-CN' : 'en';
  const d = DICT[S.lang] || DICT.zh;

  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const k = el.dataset.i18n;
    if (d[k]) el.textContent = d[k];
  });

  // 语言按钮显示「另一种」语言，点一下切过去
  const other = S.lang === 'zh' ? 'EN' : '中';
  ['lang-home', 'lang-auth'].forEach((id) => {
    const el = $(id);
    if (el) el.textContent = other;
  });

  // 登录 / 注册的切换提示
  if ($('auth-swap')) {
    $('auth-swap').innerHTML =
      authMode === 'login'
        ? `<span>${t('toRegister')}</span>`
        : `<span>${t('toLogin')}</span>`;
  }
  if (S.user) renderBoards();
}

function toggleLang() {
  S.lang = S.lang === 'zh' ? 'en' : 'zh';
  localStorage.setItem('wb.lang', S.lang);
  applyLang();
}

/* ============================================================
 * 视图
 * ========================================================== */

function show(id) {
  document.querySelectorAll('.view').forEach((v) => v.classList.toggle('on', v.id === id));
}

let authMode = 'login';

function setAuthMode(mode) {
  authMode = mode;
  $('tab-login').classList.toggle('on', mode === 'login');
  $('tab-register').classList.toggle('on', mode === 'register');
  $('field-invite').classList.toggle('hide', mode === 'login');
  $('auth-title').textContent = mode === 'login' ? t('login') : t('register');
  $('auth-submit').textContent = mode === 'login' ? t('loginBtn') : t('registerBtn');
  $('auth-msg').textContent = '';
  $('auth-msg').className = 'msg';
  applyLang();
}

function toast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.add('on');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove('on'), 2200);
}

/* ============================================================
 * API
 * ========================================================== */

async function api(action, payload = {}) {
  try {
    const r = await fetch('/api/' + action, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return await r.json();
  } catch {
    return { ok: false, error: 'err_network' };
  }
}

const errText = (code) => {
  const k = 'err_' + code;
  const d = DICT[S.lang] || DICT.zh;
  return d[k] || t('err_generic');
};

/* ============================================================
 * 白板实例（只建一次）
 * ========================================================== */

function ensureBoard() {
  if (S.board) return S.board;

  const host = $('board-host');
  host.innerHTML = '';
  const el = document.createElement('div');
  el.style.cssText = 'position:absolute;inset:0;';
  host.appendChild(el);

  S.board = createQuickdraw({
    container: el,
    theme: S.theme === 'dark' ? 'dark' : 'light',
    grid: 'lines',
    watermark: false,
    themeToggle: false,
    onSave: exportJson,
  });

  const store = S.board.editor.store;
  S.store = store;

  // 所有变更都落本地，用户改动才会外发
  store.listen(
    (diff) => {
      persistSoon();
      if (diff) sendDiff(diff);
    },
    { source: 'user' }
  );
  store.listen(() => persistSoon(), { source: 'remote' });

  S.mounted = true;
  localizeQdNode(host);
  watchQdUi();
  return S.board;
}

function sceneKey() {
  return 'wb.scene.' + (S.current ? S.current.id : 'solo');
}

let saveTimer = null;
function persistSoon() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try {
      localStorage.setItem(sceneKey(), JSON.stringify(S.store.getSnapshot()));
    } catch {}
  }, 400);
  pushCheckpoint();
}

function loadScene() {
  // 换画板时必须显式清空，否则上一块板的内容会残留在画布上
  const raw = localStorage.getItem(sceneKey());
  try {
    if (raw) S.store.loadSnapshot(JSON.parse(raw), 'remote');
    else S.store.clear('remote');
  } catch {
    try { S.store.clear('remote'); } catch {}
  }
}

function exportJson() {
  const blob = new Blob([JSON.stringify(S.store.getSnapshot(), null, 2)], {
    type: 'application/json',
  });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `board-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/* ============================================================
 * 协作
 * ========================================================== */

function sendDiff(diff) {
  if (S.ws && S.ws.readyState === 1) {
    S.ws.send(JSON.stringify({ type: 'diff', diff }));
  }
}

function pushCheckpoint(force) {
  if (!S.ws || S.ws.readyState !== 1) return;
  clearTimeout(S.cpTimer);
  S.cpTimer = setTimeout(() => {
    if (S.ws && S.ws.readyState === 1) {
      S.ws.send(JSON.stringify({ type: 'checkpoint', snapshot: S.store.getSnapshot() }));
    }
  }, force ? 0 : 1500);
}

function hud(state, text) {
  const h = $('hud');
  h.hidden = false;
  $('dot').className = state;
  $('hud-label').textContent = text;
}

function connect() {
  if (!S.current || !S.token) return;
  closeWs();

  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = `${proto}//${location.host}/ws?room=${encodeURIComponent(S.current.id)}&token=${encodeURIComponent(S.token)}`;
  const ws = new WebSocket(url);
  S.ws = ws;

  ws.onopen = () => {
    S.retry = 0;
    hud('on', `${S.current.name} · 1 ${t('online')}`);
    $('hud-invite').hidden = S.current.owner !== (S.user && S.user.username);
  };

  ws.onmessage = (ev) => {
    let m;
    try { m = JSON.parse(ev.data); } catch { return; }

    if (m.type === 'snapshot') {
      if (!S.seen) {
        S.seen = true;
        if (m.snapshot) S.store.loadSnapshot(m.snapshot);
        else pushCheckpoint(true); // 房间是空的，我这份就是底稿
      }
    } else if (m.type === 'diff') {
      S.seen = true;
      S.store.applyDiff(m.diff, 'remote');
    } else if (m.type === 'peers') {
      hud('on', `${S.current.name} · ${m.count} ${t('online')}`);
    }
  };

  ws.onclose = () => {
    if (S.ws !== ws) return;
    hud('off', t('reconnecting'));
    const delay = Math.min(1000 * 2 ** S.retry++, 15000);
    setTimeout(() => {
      if (S.current && S.ws === ws) connect();
    }, delay);
  };

  ws.onerror = () => {};
}

function closeWs() {
  if (S.ws) {
    const w = S.ws;
    S.ws = null;
    try { w.close(); } catch {}
  }
  $('hud-invite').hidden = true;
}

/* ============================================================
 * 画板列表
 * ========================================================== */

async function loadBoards() {
  const r = await api('boards', { token: S.token });
  if (!r.ok) {
    if (r.error === 'auth') { signOut(); return; }
    return;
  }
  S.user = r.user;
  S.boards = r.boards;
  updateMe();
  renderBoards();
}

function updateMe() {
  if (!S.user) return;
  $('ava').textContent = (S.user.username || '?').slice(0, 1).toUpperCase();
  $('me-name').textContent = S.user.username;
  $('me-role').textContent =
    (S.user.role === 'admin' ? t('roleAdmin') : t('roleUser')) +
    (S.user.boss ? ` · ${S.user.boss}` : '');
  $('add-public').classList.toggle('off', S.user.role !== 'admin');
}

function boardItem(b) {
  const li = document.createElement('li');
  const btn = document.createElement('button');
  btn.className = 'item' + (S.current && S.current.id === b.id ? ' on' : '');

  const nm = document.createElement('span');
  nm.className = 'nm';
  nm.textContent = b.name;

  const mt = document.createElement('span');
  mt.className = 'mt';
  const code = document.createElement('span');
  code.className = 'code';
  code.textContent = b.code;
  const cnt = document.createElement('span');
  cnt.textContent = b.members ? `${b.members}` : '';
  mt.appendChild(code);
  if (b.members) mt.appendChild(cnt);

  btn.appendChild(nm);
  btn.appendChild(mt);
  btn.onclick = () => openBoard(b);
  li.appendChild(btn);
  return li;
}

function renderBoards() {
  const pub = S.boards.filter((b) => b.kind === 'public');
  const pri = S.boards.filter((b) => b.kind === 'private');

  const lp = $('list-public');
  const lr = $('list-private');
  lp.innerHTML = '';
  lr.innerHTML = '';

  if (!pub.length) {
    const e = document.createElement('div');
    e.className = 'empty';
    e.textContent = t('emptyPublic');
    lp.appendChild(e);
  } else pub.forEach((b) => lp.appendChild(boardItem(b)));

  if (!pri.length) {
    const e = document.createElement('div');
    e.className = 'empty';
    e.textContent = t('emptyPrivate');
    lr.appendChild(e);
  } else pri.forEach((b) => lr.appendChild(boardItem(b)));
}

/* ============================================================
 * 打开画板
 * ========================================================== */

async function openBoard(b) {
  // 同一块板就不重开
  if (S.current && S.current.id === b.id && S.ws) {
    $('sidebar').classList.remove('open');
    return;
  }

  closeWs();
  S.current = b;
  if (location.hash !== '#b=' + b.id) history.replaceState(null, '', '#b=' + b.id);
  S.seen = false;

  ensureBoard();
  loadScene();
  renderBoards();

  const hb = $('hud-invite');
  hb.onclick = inviteSheet;
  hb.textContent = '＋';

  hud('', t('reconnecting'));
  connect();

  $('sidebar').classList.remove('open');
}

/* ============================================================
 * 弹层
 * ========================================================== */

function closeModal() {
  $('modal').classList.remove('on');
  $('sheet').innerHTML = '';
}

function openModal(build) {
  const sheet = $('sheet');
  sheet.innerHTML = '';
  build(sheet);
  $('modal').classList.add('on');
}

function newBoardSheet(kind) {
  openModal((sheet) => {
    const h = document.createElement('h3');
    h.textContent = t('newBoard');

    const input = document.createElement('input');
    input.style.cssText =
      'width:100%;padding:12px 13px;border-radius:10px;border:1px solid #e8e4dc;outline:none;background:#fff;';
    input.placeholder = t('boardName');

    const row = document.createElement('div');
    row.className = 'row';

    const cancel = document.createElement('button');
    cancel.className = 'btn ghost';
    cancel.textContent = t('cancel');
    cancel.onclick = closeModal;

    const ok = document.createElement('button');
    ok.className = 'btn';
    ok.textContent = t('create');
    ok.onclick = async () => {
      ok.disabled = true;
      const r = await api('createBoard', {
        token: S.token,
        name: input.value.trim(),
        kind,
      });
      ok.disabled = false;
      if (!r.ok) { toast(errText(r.error)); return; }
      closeModal();
      await loadBoards();
      const made = S.boards.find((b) => b.id === r.board.id) || r.board;
      openBoard(made);
    };

    row.appendChild(cancel);
    row.appendChild(ok);
    sheet.appendChild(h);
    sheet.appendChild(input);
    sheet.appendChild(row);
    setTimeout(() => input.focus(), 60);

    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') ok.click();
    });
  });
}

function joinSheet() {
  openModal((sheet) => {
    const h = document.createElement('h3');
    h.textContent = t('joinByCode');
    const p = document.createElement('p');
    p.textContent = t('code');

    const code = document.createElement('input');
    code.style.cssText =
      'width:100%;padding:12px 13px;border-radius:10px;border:1px solid #e8e4dc;outline:none;text-transform:uppercase;letter-spacing:.12em;font-family:ui-monospace,Menlo,monospace;';
    code.placeholder = 'ABC123';
    code.autocapitalize = 'characters';

    const pwd = document.createElement('input');
    pwd.type = 'password';
    pwd.style.cssText =
      'width:100%;margin-top:9px;padding:12px 13px;border-radius:10px;border:1px solid #e8e4dc;outline:none;';
    pwd.placeholder = t('password');

    const row = document.createElement('div');
    row.className = 'row';
    const cancel = document.createElement('button');
    cancel.className = 'btn ghost';
    cancel.textContent = t('cancel');
    cancel.onclick = closeModal;

    const ok = document.createElement('button');
    ok.className = 'btn';
    ok.textContent = t('join');
    ok.onclick = async () => {
      ok.disabled = true;
      const r = await api('joinBoard', { token: S.token, code: code.value.trim(), password: pwd.value });
      ok.disabled = false;
      if (!r.ok) { toast(errText(r.error)); return; }
      closeModal();
      toast(`${t('joinOk')} · ${r.board.name}`);
      await loadBoards();
      const hit = S.boards.find((b) => b.id === r.board.id) || r.board;
      openBoard(hit);
    };

    row.appendChild(cancel);
    row.appendChild(ok);
    sheet.appendChild(h);
    sheet.appendChild(p);
    sheet.appendChild(code);
    sheet.appendChild(pwd);
    sheet.appendChild(row);
    setTimeout(() => code.focus(), 60);
  });
}

function inviteSheet() {
  if (!S.current) return;
  openModal((sheet) => {
    const h = document.createElement('h3');
    h.textContent = t('inviteTitle');
    const p = document.createElement('p');
    p.textContent = t('inviteDesc');

    const ta = document.createElement('textarea');
    ta.placeholder = t('invitePlaceholder');
    ta.value = '';

    const row = document.createElement('div');
    row.className = 'row';
    const cancel = document.createElement('button');
    cancel.className = 'btn ghost';
    cancel.textContent = t('cancel');
    cancel.onclick = closeModal;

    const ok = document.createElement('button');
    ok.className = 'btn';
    ok.textContent = t('inviteRun');
    ok.onclick = async () => {
      const members = ta.value
        .split(/[\n,，;；]+/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => {
          const parts = line.split(/\s+/);
          return { username: parts[0], password: parts[1] || '' };
        })
        .filter((m) => m.username);

      if (!members.length) { toast(t('err_generic')); return; }

      ok.disabled = true;
      const r = await api('inviteMembers', {
        token: S.token,
        boardId: S.current.id,
        members,
      });
      ok.disabled = false;

      if (!r.ok) { toast(errText(r.error)); return; }
      closeModal();
      const n = (r.created || []).length;
      toast(n > 1 ? t('createdMany').replace('{n}', n) : `${t('createdOne')} ${n}`);
      if (r.failed && r.failed.length) {
        toast(`${r.failed[0].username}: ${r.failed[0].error}`);
      }
      loadBoards();
    };

    row.appendChild(cancel);
    row.appendChild(ok);
    sheet.appendChild(h);
    sheet.appendChild(p);
    sheet.appendChild(ta);
    sheet.appendChild(row);
  });
}

/* ============================================================
 * 登录 / 注册
 * ========================================================== */

async function submitAuth(e) {
  e.preventDefault();
  const btn = $('auth-submit');
  const fd = new FormData($('auth-form'));
  const username = String(fd.get('username') || '').trim();
  const password = String(fd.get('password') || '');
  const invite = String(fd.get('invite') || '').trim();

  btn.disabled = true;
  const action = authMode === 'login' ? 'login' : 'register';
  const r = await api(action, { username, password, invite });
  btn.disabled = false;

  if (!r.ok) {
    $('auth-msg').textContent = errText(r.error);
    $('auth-msg').className = 'msg';
    return;
  }

  S.token = r.token;
  localStorage.setItem('wb.token', r.token);
  S.user = r.user;
  $('auth-form').reset();
  await enterApp();
}

function signOut() {
  closeWs();
  S.token = '';
  S.user = null;
  S.boards = [];
  S.current = null;
  localStorage.removeItem('wb.token');
  show('v-home');
}

async function enterApp() {
  show('v-app');
  $('hud').hidden = true;
  await loadBoards();
  // 没有任何画板时给个引导
  if (!S.boards.length) {
    if (S.user && S.user.role === 'admin') {
      newBoardSheet('public');
    } else {
      newBoardSheet('private');
    }
  }
}

/* ============================================================
 * 启动
 * ========================================================== */

function boot() {
  applyLang();
  setAuthMode('login');

  // 语言
  ['lang-home', 'lang-auth'].forEach((id) => {
    const el = $(id);
    if (el) el.onclick = toggleLang;
  });

  // 首页只留「去聊天室」，画板入口不再有单人/多人可选
  $('go-chat').onclick = () => {
    location.href = S.token ? '/chat?sso=' + encodeURIComponent(S.token) : '/chat';
  };

  // 认证页
  $('back-auth').onclick = () => show('v-home');
  $('tab-login').onclick = () => setAuthMode('login');
  $('tab-register').onclick = () => setAuthMode('register');
  $('auth-form').addEventListener('submit', submitAuth);
  $('auth-swap').addEventListener('click', () => setAuthMode(authMode === 'login' ? 'register' : 'login'));

  // 左栏
  $('btn-logout').onclick = signOut;
  $('add-public').onclick = () => {
    if (!S.user || S.user.role !== 'admin') { toast(t('err_need_admin')); return; }
    newBoardSheet('public');
  };
  $('add-private').onclick = () => newBoardSheet('private');
  $('btn-join').onclick = joinSheet;
  $('hud-invite').onclick = inviteSheet;
  $('tabbar').onclick = () => $('sidebar').classList.toggle('open');

  // 弹层背景关闭
  $('modal').addEventListener('click', (e) => {
    if (e.target === $('modal')) closeModal();
  });

  // iPad 手势
  ['gesturestart', 'gesturechange', 'gestureend'].forEach((ev) =>
    document.addEventListener(ev, (e) => e.preventDefault(), { passive: false })
  );
  let lastTap = 0;
  document.addEventListener(
    'touchend',
    (e) => {
      const now = Date.now();
      if (now - lastTap < 320) e.preventDefault();
      lastTap = now;
    },
    { passive: false }
  );
  document.addEventListener(
    'touchmove',
    (e) => {
      if (e.touches.length > 1) e.preventDefault();
    },
    { passive: false }
  );

  // 调试入口
  window.__app = S;

  // 主题：跟随聊天界面；iframe 里还会收到 postMessage 实时同步
  applyTheme(readThemeFromEnv(), false);
  window.addEventListener('message', (ev) => {
    const d = ev.data || {};
    if (d.type === 'zcd-theme' && (d.theme === 'dark' || d.theme === 'light')) {
      applyTheme(d.theme, true);
    }
    if (d.type === 'zcd-lang' && (d.lang === 'zh' || d.lang === 'en') && d.lang !== S.lang) {
      S.lang = d.lang;
      try { localStorage.setItem('wb.lang', S.lang); } catch {}
      applyLang();
    }
  });

  // /board 是被聊天界面用 iframe 套住的画板页，跳过首页直接进画布
  if (location.pathname === '/board') {
    startEmbed();
    return;
  }

  resume().then(() => {
    // 首页已经没有「单人 / 多人」选项：登录过就直接进画板列表
    if (!new URLSearchParams(location.hash.slice(1)).get('b') && S.token) {
      api('me', { token: S.token }).then((r) => {
        if (r.ok) {
          S.user = r.user;
          enterApp();
        }
      });
    }
  });
}

/**
 * 嵌入模式：聊天界面点某个画板时，iframe 会带着 ?b=<画板id> 打开这里。
 * 账号已经由聊天那边换成白板令牌存在 localStorage 里，这里直接用。
 */
async function startEmbed() {
  document.body.classList.add('embed');

  const bid = new URLSearchParams(location.search).get('b');
  if (!S.token) return show('v-auth');

  const r = await api('me', { token: S.token });
  if (!r.ok) return show('v-auth');

  S.user = r.user;
  show('v-app');
  await loadBoards();

  const b =
    S.boards.find((x) => x.id === bid) ||
    S.boards.find((x) => x.kind === 'public') ||
    S.boards[0];

  if (b) openBoard(b);
  else toast(t('noBoard'));
}

/**
 * 刷新 / 重新打开时，按地址栏里的标记回到原来的画板，
 * 不用每次重新点「多人编辑」。也顺带让单个画板的链接可以直接分享。
 */
async function resume() {
  const mark = new URLSearchParams(location.hash.slice(1));
  const bid = mark.get('b');

  if (!bid) return;
  if (!S.token) { history.replaceState(null, '', location.pathname); return; }

  const r = await api('me', { token: S.token });
  if (!r.ok) {
    S.token = '';
    localStorage.removeItem('wb.token');
    history.replaceState(null, '', location.pathname);
    return;
  }
  S.user = r.user;
  show('v-app');
  await loadBoards();
  const b = S.boards.find((x) => x.id === bid);
  if (b) openBoard(b);
  else history.replaceState(null, '', location.pathname);
}

boot();
