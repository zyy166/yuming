# 域名到期监控（Cloudflare Workers）

单文件 Worker，使用 KV 存储域名，支持 Telegram 到期提醒与汇总报告。

## 部署

1. 安装依赖：`npm install`
2. 创建 KV 命名空间并写入 `wrangler.toml`：

   ```powershell
   npx wrangler kv namespace create DOMAIN_MONITOR
   ```

   将返回的 `id` 填入 `wrangler.toml` 的 `[[kv_namespaces]]`。
3. 必须设置登录密码（未设置时登录会被禁用）：

   ```powershell
   npx wrangler secret put TOKEN
   ```

4. 可选环境变量：`SITE_NAME`、`TIMEZONE`（默认 `Asia/Shanghai`）、`LOGO_URL`、`BACKGROUND_URL`、`MOBILE_BACKGROUND_URL`、`TG_TOKEN`、`TG_ID`。
5. 部署：`npm run deploy`

定时任务配置为每小时执行一次，用于到期检查、静默时段结束后的补发以及汇总报告判断。

## 本地校验

```powershell
npm run check
npm test
```
