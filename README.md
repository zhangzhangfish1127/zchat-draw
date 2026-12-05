# zchat\&draw

一个站点，两件事：**频道聊天** ＋ **无限画布画板**。  
登录一次，左栏里既能在频道里说话，也能点开画板一起画。

跑在 **Cloudflare Workers + Durable Objects** 上，零 npm 依赖、零构建步骤：  
`git push` 之后 Cloudflare 直接部署，前端靠一行 `import` 从 CDN 取白板内核。

- 聊天：频道、私人群组（搜索码 + 密码）、好友、头像、Markdown 渲染、表情回应
- 画板：无限画布、压感笔迹、形状与文字、双指缩放、实时多人同步
- 账号：一套账号打通两边，**不用注册两次**
- 界面：中文，画板可切中/英（`public/i18n.js`）
- 手感：iPad 优先，手指/Apple Pencil 都能画，防误触、支持触控板与鼠标
- 图标：全部内联 SVG，不依赖 emoji 字体（避免缺字体变方块）

---

## 界面

```
┌──────────────┬──────────────────────────┐
│ 账号卡片      │                          │
│ 搜索框        │        聊天区            │
│              │   （点画板后整块变画布）    │
│ 公共频道      │                          │
│  大厅         │                          │
│  技术交流      │                          │
│  随便聊聊      │                          │
│              │                          │
│ 我的群组      │                          │
│  9班内部群     │                          │
│──────────────│                          │
│ 公共画板  ＋  │                          │
│ 私人画板  ＋  │                          │
│──────────────│                          │
│ 新建群组 …    │                          │
└──────────────┴──────────────────────────┘
```

- 打开网址 → 登录页（品牌 `zchat&draw`）
- 登录后 → 直接进聊天，左栏底部多出「公共画板 / 私人画板」两组
- 点任意画板 → 右侧整块变成画布，右上角 `×` 或点频道回到聊天
- 画板是全屏覆盖而非分屏：画画时看不到聊天（取舍见文末）

---

## 架构

一个 Worker 承载两个模块，靠路径分流；三个 Durable Object 分工存数据。

```
                 ┌──────────────────────────────┐
   浏览器  ───▶  │  worker.js  入口 fetch 路由   │
                 └───────┬───────────────┬──────┘
                         │               │
             /api/* /ws  │               │  /chat/* ｜ 兜底 /
                         ▼               ▼
                 ┌──────────────┐  ┌──────────────────┐
                 │ Hub  (单例)   │  │  chat.js         │
                 │ 白板账号/会话 │  │  聊天服务端+界面  │
                 │ 画板元数据    │  └────────┬─────────┘
                 └──────┬───────┘           │
                        │ boardAccess       ▼
                        ▼            ┌──────────────────┐
                 ┌──────────────┐    │ ChatRoom (DO)    │
                 │ Room (DO)    │    │ 单例：账号表      │
                 │ 一板一实例    │    │ 其余：频道消息    │
                 │ 快照 + diff   │    └──────────────────┘
                 └──────────────┘
```

| 路径                | 去向                  | 说明                                      |
| ----------------- | ------------------- | --------------------------------------- |
| `/chat`、`/chat/*` | `chat.js`           | 摘掉 `/chat` 前缀后内转，内部仍按 `/api/*`、`/ws` 处理 |
| `/api/bridge`     | `bridgeToBoard()`   | 聊天令牌 → 白板令牌（账号以聊天为准）                    |
| `/api/sso`        | `ssoLogin()`        | 白板令牌 → 聊天会话（反向桥，保留）                     |
| `/api/*`          | `Hub`               | 一律 POST，动作名写在 URL 里                     |
| `/ws`             | `Room`              | 先校验 boardAccess，再从原请求复制头转发握手            |
| `/board`          | `public/board.html` | 显式映射，避免被静态资源兜底吃掉                        |
| 其他                | `env.ASSETS`        | `public/` 直接对外                          |
| 兜底（含 `/`）         | `chat.js`           | 聊天就是首页                                  |

| 绑定名         | 类          | 实例数                         | 存什么             | 迁移 |
| ----------- | ---------- | --------------------------- | --------------- | -- |
| `ROOMS`     | `Room`     | 每块画板一个                      | 画布快照、笔画 diff 广播 | v1 |
| `HUB`       | `Hub`      | 单例 `hub`                    | 白板账号、会话、画板元数据   | v2 |
| `CHAT_ROOM` | `ChatRoom` | 单例 `registry:rooms` + 每频道一个 | 聊天账号、会话、消息      | v3 |

三个类全部由 `wrangler.toml` 的 `[[migrations]]` 自动创建 —— Dashboard 里不用手工建  
namespace（那里也建不了，Class name 下拉会是空的）。

---

## 文件

```
├── wrangler.toml         41 行   部署配置：name / main / DO 绑定 / migrations
├── worker.js            628 行   入口路由 + 白板服务端（Hub / Room）+ 账号桥
├── chat.js             4889 行   聊天全套：服务端逻辑 + 整个界面 HTML（含登录页）
├── package.json           8 行   只给 Cloudflare 构建用的 scripts
└── public/
    ├── board.html       370 行   画板页（被聊天用 iframe 套住）
    ├── app.js           785 行   画板交互：笔迹、缩放、diff 同步、嵌入模式
    └── i18n.js          160 行   画板中英文案
```

**根目录不要出现**：`public/index.html`（会截走 `/`，聊天首页出不来）、  
带 `workspaces` 字段的 `package.json`（Wrangler 会当成 workspace 根并报错）。

登录页的 HTML、品牌名、左栏结构全在 `chat.js` 里（从 ``var HTML = `<!DOCTYPE html>`` 开始），  
所以改文案只动这一个文件。

---

## 部署（全在网页上完成，不需要本地环境）

### 1. 传文件

按上表把文件放进仓库对应位置。`public/` 可以靠新建文件时把名字直接写成  
`public/board.html` 让 GitHub 自动建目录。

> `chat.js` 约 190 KB，**用 Upload files 上传，不要复制粘贴** —— 手机/iPad 上  
> 粘贴大段文本经常被截断，而且很难发现。

### 2. 接上 Cloudflare

Workers & Pages → **Create application** → **Import a repository** → 选仓库。

| 字段             | 填什么                                                             |
| -------------- | --------------------------------------------------------------- |
| Build command  | 留空                                                              |
| Deploy command | `npx wrangler deploy`（或 `npm run deploy`，配合仓库里的 `package.json`） |
| Root directory | 留空                                                              |

> 仓库里的 `package.json` 只做一件事：让 `npm run deploy` 能跑起来。  
> 里面没有依赖、没有 `workspaces`，Cloudflare 不会执行 `npm install`。

### 3. 加邀请码密钥（必需，否则注册不了）

Worker → **Settings** → **Variables and Secrets** → **Add**：

| 项  | 值                 |
| -- | ----------------- |
| 类型 | **Secret**        |
| 名称 | `YAOQINGMA`       |
| 值  | 自己定，例如 `team2026` |

保存后**再 Deploy 一次**，密钥才会注入运行时。

### 4. 自检四个地址

| 地址               | 期望                   |
| ---------------- | -------------------- |
| `/`              | `zchat&draw` 登录页     |
| `/board`         | 画板页（未登录会提示）          |
| `/chat/api/auth` | `{"ok":true,...}`    |
| `/ws?room=test`  | `Expected websocket` |

### 5. 建管理员，再建第一块画板

注册时邀请码填 `adminzyw` —— **一次性**，用掉即失效（状态存在 storage 里）。  
之后成员的邀请码用 `YAOQINGMA` 的值。

登录后左栏「私人画板」旁的 `＋` 建板；管理员在「公共画板」旁的 `＋` 建的板，  
所有人可见可编辑。

---

## 账号与权限

账号只有一套，以聊天为准；白板侧由 `/api/bridge` 自动对应（没有就建一个，  
密码是随机占位，本人永远用不到），`isAdmin` 一并继承。

| 身份  | 怎么来的                    | 能做什么                 |
| --- | ----------------------- | -------------------- |
| 管理员 | 注册时邀请码填 `adminzyw`（一次性） | 建**公共**画板、群组管理、删他人消息 |
| 成员  | 注册时邀请码填 `YAOQINGMA` 的值  | 建私人画板、进公共频道、加入被邀请的群组 |

画板可见性（`worker.js` 的 `canSee`）：

- 公共板：所有人可见可编辑
- 私人板：创建者本人、被加入的成员、以及**同团队**（同属一个管理员）的成员
- 其他私人板：列表里看不到，凭 id 也打不开

---

## 以后想改什么

| 想改           | 去哪                                         |
| ------------ | ------------------------------------------ |
| 品牌名、登录页文案    | `chat.js` 搜 `zchat&draw`                   |
| 登录页底部构建标记    | `chat.js` 顶部的 `BUILD` 常量                   |
| 默认频道         | `chat.js` 的 `SEED_ROOMS`                   |
| 画板区在左栏的位置与样式 | `chat.js` 搜 `wb-panel`                     |
| 账号怎么打通       | `worker.js` 的 `bridgeToBoard` / `ssoLogin` |
| 画板配色、工具栏     | `public/board.html` 的 `<style>`            |
| 画板邀请与加入      | `public/app.js`                            |
| 谁能看哪块板       | `worker.js` 的 `canSee`                     |
| 会话时长、消息保留条数  | `chat.js` 的 `SESSION_TTL`、`HISTORY_LIMIT`  |

改完 commit，Cloudflare 自动重新构建部署，约 30 秒生效，有版本历史可回滚。

调试钩子（浏览器控制台）：

```js
__wb.boards()               // 当前可见画板
__wb.refresh()              // 重新拉列表
__wb.open('board-id')       // 打开某块板
__app.store.getSnapshot()   // 画布数据（在 /board 的 iframe 里执行）
```

---

## 常见坑

| 现象                                         | 原因与解法                                                                                      |
| ------------------------------------------ | ------------------------------------------------------------------------------------------ |
| 构建日志 `npm error enoent /repo/package.json` | 用的是 `npm run deploy` 但仓库没有 `package.json`；补上极简版，或把 Deploy command 改成 `npx wrangler deploy` |
| 构建报 workspace 根目录错误                        | 仓库里残留了带 `workspaces` 的 `package.json` / `package-lock.json`，删掉                             |
| Dashboard 加 DO 绑定时 Class name 是空的          | namespace 只能由 `wrangler deploy` 读 migrations 创建；靠配置文件，不要手工绑                                |
| 首页打不开，只有 404                               | 根目录有 `public/index.html`，把静态资源优先吃掉了；删掉它                                                    |
| 改了文案线上没变                                   | 换了文件但没重新部署，或浏览器缓存；页面已带 `Cache-Control: no-store`，看登录卡片底部 `build` 标记确认版本                    |
| 图标显示成方块                                    | 不要用 emoji 当图标，本项目全部换成内联 SVG，保持这个约定                                                         |
| iPad 上左栏不收起                                | 抽屉断点是 `max-width: 900px`，窄屏/竖屏才触发                                                          |

---

## 已知限制（有意为之的取舍）

- 画板是**全屏覆盖**，不分屏；打开画板时看不到聊天消息
- 两套视觉未统一：聊天深色、画布浅色（沿用 quickdraw 主题），切换时反差明显
- 没有远端光标：笔画实时同步，但看不到对方手指位置
- 聊天记录每频道保留最近 100 条；会话 7 天过期
- 消息表情回应保留（属于输入内容，不是界面图标）
- 免费额度：Workers 每天 10 万请求、Durable Object 有免费额度，小团队够用

---

## 技术栈

| 层       | 用了什么                                                                                                    |
| ------- | ------------------------------------------------------------------------------------------------------- |
| 运行时     | Cloudflare Workers（ES Module 格式）                                                                        |
| 存储 / 实时 | Durable Objects（SQLite 后端）+ WebSocket                                                                   |
| 白板内核    | [quickdraw](https://github.com/quickdrawjs/quickdraw) `@quickdrawjs/core@0.3.0`，MIT，经 jsDelivr 以 ESM 引入 |
| 富文本     | marked + DOMPurify（jsDelivr，`defer` 加载）                                                                 |
| 图标      | 手写内联 SVG                                                                                                |

选 quickdraw 的原因很具体：它是**零依赖纯 ESM**，浏览器一行 `import` 就能用，  
不需要 npm / Vite / 打包；同时具备压感笔迹、双指缩放、防误触，以及  
`diff()` / `applyDiff()` 这类现成的同步接口 —— 协作只要把 diff 通过  
WebSocket 广播出去，服务端存一份快照即可。

---

## 许可

本项目代码可自由使用与修改。白板内核 quickdraw 为 MIT 许可，  
其版权归原作者所有；商用请保留其许可声明。
