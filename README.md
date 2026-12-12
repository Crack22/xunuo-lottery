<p align="center"><img src="docs/banner.svg" alt="許諾抽奖" width="100%"></p>

<p align="center">
  <img src="https://img.shields.io/badge/Cloudflare-Workers-F38020?style=flat-square&logo=cloudflare&logoColor=white" alt="Cloudflare Workers">
  <img src="https://img.shields.io/badge/KV-Storage-F38020?style=flat-square" alt="KV">
  <img src="https://img.shields.io/badge/License-MIT-c9a86a?style=flat-square" alt="MIT">
  <img src="https://img.shields.io/badge/依赖-零依赖-c9a86a?style=flat-square" alt="零依赖">
</p>

<p align="center"><b>为 Discourse 论坛而生的抽奖站</b> —— 用论坛账号登录，给自己发的帖子开奖，随机抽取回复楼层中奖。<br>
单文件 Cloudflare Worker + KV，零依赖，免费版额度即可运行。</p>

---

## 两个版本（Fork 部署选一个）

- **Cloudflare 版（[cf/](cf/README.md) / [`cloudflare` 分支](https://github.com/Crack22/xunuo-lottery/tree/cloudflare)）**：单文件 Worker + KV，免费版可直接部署，功能齐全，适合单论坛小规模社区。
- **服务器版（[server/](server/README.md) / [`server` 分支](https://github.com/Crack22/xunuo-lottery/tree/server)）**：Node.js + SQLite 零依赖可部署代码，`node server.js` 直接跑，数据库事务保证不重复开奖/发奖。

Fork 时可以直接选对应分支，只拿自己要的那一版；`main` 分支两版都在。

---

## 预览

| 首页 | 面板 |
|---|---|
| ![首页](docs/preview-home.svg) | ![面板](docs/preview-panel.svg) |

| 开奖结果 | 可参与的抽奖 |
|---|---|
| ![开奖结果](docs/preview-result.svg) | ![可参与的抽奖](docs/preview-join.svg) |

| 参与名单 | 数据榜 |
|---|---|
| ![参与名单](docs/preview-participants.svg) | ![数据榜](docs/preview-stats.svg) |

| 楼主主页 | 通知中心 |
|---|---|
| ![楼主主页](docs/preview-host.svg) | ![通知中心](docs/preview-notify.svg) |

| 公平验证 | 模板市场 |
|---|---|
| ![公平验证](docs/preview-verify.svg) | ![模板市场](docs/preview-market.svg) |

---

## 全部功能

### 开奖方式
- **手动开奖**：贴帖子链接，预览有效参与名单，一键开奖生成公开结果页
- **自动开奖**：满人数 / 定时 / 先到为准，三种触发任选；分批轮查，满足条件后自动开奖
- **分档奖励**：一等奖、二等奖……奖品按档发放，可分档从不同奖品池分类发奖
- **补抽替补**：替补名单开奖时定好并公布；作废（原因公开）或过期未领时按顺序顶上
- **权重抽奖**：权重 = 1 + 回复点赞数
- **玩法**：组队抽奖、幸运数字、阶梯奖池、预测玩法、尾数玩法、签到抽奖
- **开奖动画**：滚动揭晓 + 彩带，可回放；大屏模式 `/screen/`

### 参与规则（写死，不可改）
- 每位用户只能参与一次，重复回复不增加概率
- 关键词过滤（多关键词任意命中，检查全部发言）
- 已删除回复不计入；楼主默认不参与（可关）；每个帖子只能开奖一次

### 参与门槛与防小号
- 回复字数、信任等级、只抽前 N 楼、注册天数、排除编辑过的回复
- 排除用户名、黑名单（可公开共享导入）、排除近期中奖者
- 小号聚集提示（同头像/同内容聚集时提醒楼主）

### 奖品与领取
- **自助领奖**：奖品 AES-GCM 加密存储，中奖人登录后自己领取，状态公开
- **奖品池**：分类库存、库存流水、领取情况、库存预警、过期提醒；可存楼主自己的 Cloudflare KV
- 领取期限、过期自动回收、过期未领限制、主动放弃、确认收到、晒奖留言

### 公平可验证
- **种子承诺**：自动开奖设置时公布种子哈希，手动开奖预览时承诺
- **drand 公共随机信标**：混入开奖前全世界都不知道的随机数，楼主无法刷种子
- 独立验证页 `/verify` + 验证回执 JSON 下载，任何人可重算

### 楼主工具
- 面板：待开奖、开奖记录、奖品池、战绩、月度战报、默认设置
- 发帖模板 / 抽奖文案生成、一键复制发帖整包、进度徽章图、公布海报
- 配置模板、模板市场、配置分享链接、一键复刻上次设置、草稿自动保存
- 楼主信誉分、用户等级、楼主公告、订阅者数

### 参与者体验
- 可参与列表（日历分组、热度/时间排序、预计满人时间、中奖概率）
- 参与名单页（头像墙、搜索、楼层定位、人数曲线、留言墙）
- 订阅楼主（站内直接订阅）、收藏抽奖、站内通知中心、未读角标
- 我的抽奖 / 我中奖的 / 我参与的、参与自查

### 通知与加速
- **TG 通知**：填 Bot Token + Chat ID，自动开奖/领奖/顺延/库存不足推送
- **Webhook**：事件 JSON 推送到任意 https 地址
- **自带 Cloudflare 加速**：楼主填自己的 CF Key，自动开奖每分钟检查，不占本站额度

### 数据与运营
- 数据榜：欧皇榜、开奖大户、参与达人、信誉榜、成就徽章
- 每日参与趋势、热门奖品、活跃时段、楼主平均中奖率、概率模拟器
- 公开抽奖名单筛选、CSV 导出、API 文档 `/api-docs`、PWA、浅色主题

---

## 架构

```
浏览器 ── Cloudflare Worker（worker.js，单文件）── KV（LOTTERY_KV）
              │                                        ├─ draw:<id>        开奖记录
              ├─ Connect 授权站（OAuth2/OIDC 登录） ├─ topic:<id>       帖子→开奖索引
              └─ Discourse 论坛（公开 JSON）  ├─ auto:<id>        待自动开奖
                                                       ├─ auto:index       待开奖索引
              Cron 每分钟 ── runAutoDraws 分批轮查      ├─ settings:<用户>  默认设置/黑名单/模板
                                                       ├─ userstats:<用户> 未领奖记录
                                                       └─ pool:<用户>      奖品池（加密）
```

- 登录：Connect OAuth2 授权码流程（保密客户端，换 token 必须带 `client_secret`），会话为 HMAC 签名 Cookie。
- 帖子数据：Discourse 公开 JSON（`/t/<id>.json` + 分页 `/t/<id>/posts.json`），无需论坛 API Key。
- 奖品、种子、奖品池均以 `SESSION_SECRET` 派生密钥 AES-GCM 加密后存 KV，明文不落库。
- KV 额度友好：定时任务只读 `auto:index` 一个键，没待开奖不 list；进度没变不写回；
  待开奖多时分批轮查（≤10 个每分钟全查，约 1200 个同时待开奖也能保证每帖 2 小时内查一次），
  避免烧穿免费版 list 1000 次/天、write 1000 次/天的额度。

## 部署（Cloudflare 版）

服务器版部署见 [server/README.md](server/README.md)。

### 前置
1. 一个 Cloudflare 账号（免费版即可）。
2. 在论坛的 Connect 授权站注册应用，拿到 `client_id` / `client_secret`，
   回调地址填 `https://<你的域名>/oauth/callback`，scope 填 `openid profile`。
3. 改 `cf/worker.js` 顶部常量：`CLIENT_ID`、`ISSUER`、`FORUM`、`SITE`、`REDIRECT_URI`。

### 方式一：deploy.py（Cloudflare API）
```bash
export CLOUDFLARE_API_TOKEN=<你的 API Token>   # 权限：Workers Scripts Edit + Workers KV Storage Edit
export CLOUDFLARE_ACCOUNT_ID=<你的账号 ID>
export LOTTERY_HOSTNAME=lottery.example.com     # 可选，自定义域名（需已在该账号下托管 zone）
export LOTTERY_ZONE=example.com                # 可选，配合上面
cd cf
python3 deploy.py
```
脚本会：创建/复用 KV 命名空间并绑定 `LOTTERY_KV`、上传 Worker、设置每分钟 cron、绑定自定义域名。
首次部署后还需在 Cloudflare 后台给 Worker 添加两个 Secret：
- `SESSION_SECRET`：随机长字符串（会话签名 + 加密密钥，生成后不要改，改了旧奖品解不开）
- `CLIENT_SECRET`：Connect 应用的 client_secret

### 方式二：wrangler
```bash
cd cf
cp wrangler.toml.example wrangler.toml   # 改 KV namespace id 和域名
wrangler kv namespace create LOTTERY_KV
wrangler secret put SESSION_SECRET
wrangler secret put CLIENT_SECRET
wrangler deploy
```

### 注意事项
- `SESSION_SECRET` 一旦投入使用不要更换：已加密的奖品、种子、奖品池都靠它解密。
- 免费版 Cron 触发器全账号共 5 个名额，本项目占 1 个（每分钟）。
- 进度图 `/badge/<id>.svg` 有 60 秒缓存，贴到论坛后进度最多延迟一分钟。

## API 一览

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/preview` | 预览参与名单（登录） |
| POST | `/api/draw` | 手动开奖（仅楼主） |
| POST | `/api/auto-draw` | 设置自动开奖（仅楼主） |
| POST | `/api/auto-draw/update` | 修改待自动开奖 |
| POST | `/api/auto-draw/cancel` | 取消自动开奖（奖品池预留自动退回） |
| GET | `/api/my-auto` | 我的待自动开奖 |
| GET | `/api/my-draws` | 我的开奖记录 |
| POST | `/api/save-prizes` | 保存奖品（仅开奖人） |
| POST | `/api/claim` | 中奖人自助领取 |
| POST | `/api/void-winner` | 楼主作废中奖人（须填原因，公开）并顺延替补 |
| POST | `/api/promote-backup` | 楼主手动顺延替补（过期未领） |
| GET | `/api/join-status/<帖子ID>` | 参与名单实时状态 |
| POST | `/api/message` | 已领取中奖人晒奖留言 |
| GET/POST | `/api/settings` | 默认设置 / 黑名单 / 配置模板 |
| GET/POST | `/api/pool` | 奖品池（查数量 / 添加 / 清空） |
| POST | `/api/my-status` | 查我的参与/中奖状态 |
| GET | `/api/draws` | 公开开奖列表 |
| GET | `/api/topic-draw?topic=` | 按帖子查中奖名单 |

## License

MIT
