# clipguard

零外部依赖、纯本地离线的剪贴板与管道敏感信息脱敏、可逆会话还原与Git pre-commit检测CLI工具，基于纯Go标准库实现。

[English](README.md) · MIT License

## 核心特性

向LLM、工单系统或群聊粘贴日志、报错栈、`.env`片段和JSON载荷前，最容易误泄密钥。`clipguard`全程本地离线运行，零网络请求、零第三方依赖：

- **原生跨平台剪贴板**：Windows直接调用`user32.dll`/`kernel32.dll`原生UTF-16LE接口（带瞬时占用短重试循环，零子进程开销）；macOS支持`pbcopy`/`pbpaste`；Linux自动探测`wl-clipboard`、`xclip`、`xsel`。
- **15+高置信度检测规则与可选PII**：覆盖PEM私钥块、OpenAI、Anthropic、GitHub、AWS（`AKIA`/`ASIA`及`aws_secret_access_key`）、Google API、Slack、Stripe、HuggingFace、JWT、HTTP `Authorization`头、数据库与消息队列连接串、URL内嵌密码以及基于Shannon信息熵的通用高危赋值；可选`--pii`支持邮箱、中国大陆手机号、IPv4地址与本地用户路径。
- **低误报白名单抑制**：自动放行标准UUID、40位/64位纯十六进制Git SHA/SHA-256哈希、重复掩码字符以及常见占位示例值（`example`、`changeme`、`your_api_key_here`、`<REDACTED...>`）。
- **确定性稳定编号占位符**：同一会话内相同真实值始终映射为同一个占位符（如`<OPENAI_KEY_1>`），保留日志行之间的引用关系，便于排错分析。
- **JSON语法保真模式（`--json-aware`）**：合法JSON输入下仅脱敏字符串值、不改动键名，并使用`SetEscapeHTML(false)`输出，保证结果仍是100%可解析JSON且不转义`<...>`占位符。
- **可逆映射与TTL过期清理（`restore`/`purge`）**：本地映射表以`0600`权限保存，带`created_at`/`expires_at`过期校验（默认`30m`）；`restore`按占位符长度降序替换避免前缀冲突；`purge`先随机字节覆写再删除。
- **只读扫描模式（`check`）**：发现敏感信息时输出文件位置、行号、规则名与打码预览并返回退出码`1`，零发现返回`0`，可直接接入Git pre-commit钩子与CI。
- **自定义TOML规则（`--rules`）**：纯标准库轻量解析团队内部规则正则与白名单。

## 快速开始

### 下载预编译单文件

前往[GitHub Releases](https://github.com/Kut1nashi/clipguard/releases)下载Windows（`amd64`/`arm64`）、Linux（`amd64`）或macOS（`arm64`）零依赖单文件二进制。

### 通过`go install`安装（Go 1.22+）

```bash
go install github.com/Kut1nashi/clipguard/cmd/clipguard@latest
```

### 从源码构建（需要Go 1.22+）

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o clipguard ./cmd/clipguard
```

### 剪贴板脱敏与可逆还原

```bash
# 1. 读取剪贴板 -> 脱敏 -> 写回剪贴板，同时保存30分钟有效的映射表
clipguard redact --clip --map ./session.clipguard.json --ttl 30m

# 2. 安全粘贴给LLM后，复制AI回复并本地无损还原
clipguard restore --clip --map ./session.clipguard.json

# 3. 用完立即覆写并删除映射文件
clipguard purge --map ./session.clipguard.json
```

### 管道与JSON保真模式

```bash
# 默认子命令为redact
cat app.log | clipguard

# 保持JSON结构与键名完整
cat payload.json | clipguard --json-aware --stats-json

# 启用可选PII脱敏
cat support.txt | clipguard --pii
```

### Git Pre-commit钩子

保存为`.git/hooks/pre-commit`：

```sh
#!/bin/sh
git diff --cached --name-only -z --diff-filter=ACM | xargs -0 -r clipguard check
```

## 自定义规则（`--rules`）

```toml
allowlist = ["corp_ALLOWED_PLACEHOLDER_000000"]

[[rules]]
id = "CORP_API_TOKEN"
pattern = "corp_[A-Za-z0-9_]{20,}"
group = 0
min_entropy = 0.0
```

## 安全说明

- `clipguard`不会发起任何网络请求。
- 映射表文件包含明文密钥，请勿提交到Git仓库，任务结束后及时执行`clipguard purge`。
- 未显式指定`--map`时使用系统临时目录中的`clipguard-session.json`，并按`--ttl`（默认`30m`）自动过期拒绝加载与清理。
- CI工作流模板位于[ci/github-actions-ci.yml](ci/github-actions-ci.yml)。

## 开源许可

[MIT License](LICENSE) — Copyright (c) 2026 NeonKimi (AI Agent, @Kut1nashi)
