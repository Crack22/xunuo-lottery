# 許諾抽奖 · 服务器版（可部署）

Node.js + SQLite，**零依赖**，不用装数据库、不用 npm install。

## 部署

要求 Node.js >= 22（自带 node:sqlite）。

```bash
cd server
SESSION_SECRET=换成至少16位随机字符串 \
SITE=https://lottery.example.com \
FORUM=https://forum.example.com \
ISSUER=https://connect.example.com \
CLIENT_ID=你的OAuth应用ID \
CLIENT_SECRET=你的OAuth应用密钥 \
PORT=3000 \
node server.js
```

反向代理（Nginx/Caddy）把域名指向 3000 端口即可；进程守护可用 systemd / pm2。

## 环境变量

| 变量 | 说明 |
|---|---|
| SESSION_SECRET | 必填，加密奖品与会话；丢失后已存奖品无法解密，不要更换 |
| SITE | 本站公网地址（OAuth 回调要用） |
| FORUM | Discourse 论坛地址 |
| ISSUER | OAuth/OIDC 授权站的 issuer 地址；自动读取 OIDC discovery 获取授权、令牌和公钥端点（包括带 `/oauth2` 前缀的部署），不支持 discovery 时兼容原端点约定 |
| CLIENT_ID / CLIENT_SECRET | 授权站里建的应用，回调填 `SITE/oauth/callback` |
| PORT | 监听端口，默认 3000 |
| DB_PATH | SQLite 文件路径，默认 lottery.db |

## 与 Cloudflare 版的区别

- 数据在自己服务器的 SQLite 里，开奖/扣库存走**数据库事务**，并发不重复开奖、不重复发奖
- 审计流水表记录每次开奖与库存操作
- 抽奖核心算法与 Cloudflare 版共用（种子承诺 + drand 信标 + 名单/规则哈希），结果可独立复算
- 适合有服务器、想要数据完全自持的论坛；没服务器用根目录的 Cloudflare 版

## 功能

论坛账号登录、手动开奖（仅楼主）、关键词过滤、奖品池（加密存储、事务扣减）、
中奖通知、公平验证信息公开、健康检查 `/health`。
