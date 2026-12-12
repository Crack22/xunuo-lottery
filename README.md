# 許諾抽奖（xunuo-lottery）

Discourse 论坛帖子抽奖站：用论坛账号登录，给自己发的帖子开奖，随机抽取回复楼层中奖。
单文件 Cloudflare Worker + KV，零依赖，免费版额度可跑。


## 预览

| 首页 | 面板 |
|---|---|
| ![首页](docs/preview-home.svg) | ![面板](docs/preview-panel.svg) |

| 开奖结果 | 可参与的抽奖 |
|---|---|
| ![开奖结果](docs/preview-result.svg) | ![可参与的抽奖](docs/preview-join.svg) |

## 功能

### 开奖方式
- **手动开奖**：贴帖子链接，预览有效参与名单，点开奖生成公开结果页。
- **自动开奖**：三种触发任选——满人数、定时、满人数或到时间（先到为准）。
  系统定时检查（分批轮查，待开奖越多检查间隔越长），满足条件后一般几分钟内、最多 2 小时自动开奖。
  满人数只取最先满的人数进池；定时到点全部有效参与者进池；没人参与自动作废。
- **分档奖励**：一等奖 1 人、二等奖 3 人……中奖人数按各档合计，奖品按档逐份填写，结果页与公布名单按档分组。
- **权重抽奖**（可选）：权重 = 1 + 回复点赞数，赞多的中奖概率高。
- **补抽替补**：楼主自选替补人数（分档时每档一份替补队列），开奖时按洗牌顺序定好替补名单并公布。
  中奖人被楼主作废（必须填原因，公开显示）或过期未领取时替补顶上，奖品转移、领取期限重新计时；
  顺延方式楼主自选：过期自动顺延，或楼主手动确认。

### 参与规则（写死，不可改）
- 每位用户只能参与一次，重复回复不增加概率。
- 设了关键词时检查该用户在本帖的全部发言，任意一条包含任意一个关键词（多个关键词空格分隔）即有效，楼层取第一条命中的。
- 已删除的回复不计入；楼主默认不参与（可关）；每个帖子只能开奖一次，结果不可更改。

### 参与门槛与排除（楼主自选）
- 回复字数下限、信任等级下限（TL1/TL2/TL3）、只抽前 N 楼、注册天数下限（防小号，查论坛用户资料并缓存）、排除编辑过的回复。
- 排除用户名、黑名单（在自己所有抽奖里自动排除）、排除我最近 N 次抽奖的中奖者。

### 奖品与领取
- 奖品可提前填，也可开奖后在结果页填；AES-GCM 加密存 KV，中奖人登录后自助领取，领取状态公开可见。
- **奖品池**：在面板预存一批奖品（CDK 等，一行一份，加密存储），开奖勾选后自动按顺序发放；
  自动开奖设置时预留，取消自动开奖自动退回池里。
- **领取期限**：不限 / 1 / 3 / 7 / 15 / 30 天，过期作废（已领取的可再看）。
- **过期未领奖限制**：发布者设置累计 N 次（1/2/3/5）过期未领就禁止领取本次奖品，系统跨抽奖记录每个人的未领情况（没设期限的奖品发放 7 天后算过期）。

### 公平可验证
- 自动开奖设置时生成随机种子，**种子哈希提前公布**（可参与页、待开奖列表、进度图旁），开奖后公开种子本身。
- 开奖时再混入 **drand 公共随机信标**（League of Entropy）最新一轮随机数：信标值开奖前全世界都不知道，
  楼主没法刷种子；轮次和随机数公布在结果页，任何人可去 drand 官网核对。取不到信标时自动退回纯种子。
- 独立验证页 `/verify`：粘贴种子（和信标随机数）与参与名单即可重算；结果页可下载验证回执 JSON。
- 结果页「一键验证」当场重算：种子经 SHA-256 展开为随机流，对参与名单做 Fisher-Yates 洗牌（权重模式为加权抽样），核对中奖楼层与种子哈希。
- 手动开奖同样记录种子可重算（无事前承诺）。
- 公开抽奖名单页免登录可查任意帖子的真实中奖名单；参与名单公开页可确认自己是否在池里。

### 页面
- `/` 开奖首页（电脑双栏：左表单右标签页；手机单栏）
- `/panel` 综合面板：统计、待自动开奖、开奖记录、我中奖的、参与自查、奖品池、默认设置与黑名单
- `/join` 可参与的抽奖（进度、中奖概率、关键词要求）；`/join/<帖子ID>` 参与名单
- `/list` 公开抽奖名单（可按帖子链接查询）
- `/r/<id>` 开奖结果页（公布名单复制、公布海报生成、名单 CSV 导出、公平验证）
- `/badge/<帖子ID>.svg` 抽奖进度图，贴到帖子里实时显示参与进度、奖品说明和开奖倒计时
- `/stats` 数据榜：全站统计、欧皇榜、开奖大户榜、参与达人榜
- `/verify` 独立验证页
- 开奖动画（名单滚动逐个揭晓 + 彩带，结果页可回放）、奖品说明公开显示、一键生成发帖模板、
  一键复制 @中奖人、参与名单头像墙 + 30 秒自动刷新、倒计时实时跳秒
- Webhook 通知：楼主填地址后，自动开奖完成 / 奖品被领取 / 替补顺延时 POST JSON 通知；也可直接填 TG Bot Token + Chat ID，消息直达 Telegram（Token 加密存储，面板有测试按钮）
- 面板个人战绩卡（参与/中奖/中奖率 + 分享图）；浅色/深色主题切换；手机底部导航；表单高级设置折叠（电脑版自动移到右栏）
- 结果/主页链接 OG 预览卡；一键复制开奖回帖模板；楼主主页 `/u/<用户名>`（开奖记录/领取率/作废次数）
- 未领奖品提醒条；中奖晒奖留言；奖品池库存预警（面板 + Webhook）；可参与页按开奖时间排序
- 公开名单筛选（标题/楼主/奖品/中奖人）；概率模拟器；全站数据 CSV 导出；PWA（添加到主屏幕）
- 配置模板：整套开奖设置存为模板一键套用；默认设置下次打开自动填好
- 公正性说明模板：复制贴到抽奖帖公示规则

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

## 部署

### 前置
1. 一个 Cloudflare 账号（免费版即可）。
2. 在论坛的 Connect 授权站注册应用，拿到 `client_id` / `client_secret`，
   回调地址填 `https://<你的域名>/oauth/callback`，scope 填 `openid profile`。
3. 改 `worker.js` 顶部常量：`CLIENT_ID`、`ISSUER`、`FORUM`、`SITE`、`REDIRECT_URI`。

### 方式一：deploy.py（Cloudflare API）
```bash
export CLOUDFLARE_API_TOKEN=<你的 API Token>   # 权限：Workers Scripts Edit + Workers KV Storage Edit
export CLOUDFLARE_ACCOUNT_ID=<你的账号 ID>
export LOTTERY_HOSTNAME=lottery.example.com     # 可选，自定义域名（需已在该账号下托管 zone）
export LOTTERY_ZONE=example.com                # 可选，配合上面
python3 deploy.py
```
脚本会：创建/复用 KV 命名空间并绑定 `LOTTERY_KV`、上传 Worker、设置每分钟 cron、绑定自定义域名。
首次部署后还需在 Cloudflare 后台给 Worker 添加两个 Secret：
- `SESSION_SECRET`：随机长字符串（会话签名 + 加密密钥，生成后不要改，改了旧奖品解不开）
- `CLIENT_SECRET`：Connect 应用的 client_secret

### 方式二：wrangler
```bash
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
