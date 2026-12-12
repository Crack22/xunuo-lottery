# 許諾抽奖 · Cloudflare 版

单文件 Worker + KV，免费版可部署，不用服务器。

## Fork 后部署

1. Fork 本仓库（或只下载本目录）
2. Cloudflare 建 KV 命名空间，记下 namespace id
3. 改 `worker.js` 顶部配置：论坛地址、授权站地址、CLIENT_ID、站点域名
4. 部署（二选一）：
   - `python3 deploy.py`（按脚本内说明填账号信息）
   - 或把 `wrangler.toml.example` 改名为 `wrangler.toml` 填好后 `wrangler deploy`
5. Worker 设置里加 Secrets：`SESSION_SECRET`（随机长字符串）、`CLIENT_SECRET`
6. 绑定自定义域名，Cron 设为每分钟 `* * * * *`

功能与公平性说明见仓库根目录 README。
