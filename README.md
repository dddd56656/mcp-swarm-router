# mcp-swarm-router

> 零依赖 MCP 联邦网关、RBAC 策略代理与录制回放调试器（纯 Python 3.10+ 标准库，Zero-CDN 交互式流量检视台）。

[![CI](https://github.com/sww/mcp-swarm-router/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-%3E%3D3.10-blue)
![Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

`mcp-swarm-router` 将多个下游 **stdio 子进程 MCP Server**（或进程内适配器）聚合到单一统一的 MCP JSON-RPC 2.0 端点之后，在数据面统一执行 **命名空间前缀与冲突检测、基于角色的 RBAC 白/黑名单、双向 PII 与密钥脱敏、令牌桶限流、熔断器（`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`）、超时守卫、W3C `traceparent` 链路透传**，并将脱敏后的完整工具交互写入 **防篡改哈希链 JSONL 磁带**，供 AI Agent CI 流水线零抖动离线回放与 **Schema Drift** 检测。

---

## 联邦架构图

```mermaid
flowchart LR
    Client["MCP Client (Claude / Cursor / Antigravity / CI)"] --> GW["mcp-swarm-router (Unified MCP JSON-RPC 2.0)"]

    subgraph Policy["Policy & Observability Pipeline"]
        direction TB
        BOM["BOM-safe Parser (-32700 / -32600 / -32601 / -32602)"]
        IN["Inbound PII & Secret Scrubber"]
        RBAC["RBAC Allow/Deny (-32003)"]
        RL["Per-Server Token Bucket (-32001)"]
        CB["Circuit Breaker (CLOSED -> OPEN -> HALF_OPEN)"]
        OUT["Outbound PII & Secret Scrubber"]
        TP["W3C traceparent + Scrubbed Audit Log"]
        BOM --> IN --> RBAC --> RL --> CB --> OUT --> TP
    end

    GW --> Policy
    Policy --> Calc["math.* (calc_server stdio subprocess)"]
    Policy --> Notes["notes.* (notes_server stdio subprocess)"]
    Policy --> Ops["ops.* (flaky_ops_server stdio subprocess)"]

    OUT --> Cassette["Tamper-Evident Hash-Chained JSONL Cassette"]
    Cassette --> Replay["Offline CI Replay & Schema Drift Detector"]
    TP --> UI["Zero-CDN Traffic Inspector UI (127.0.0.1:8765)"]
```

---

## 实测验证指标（Windows / Python 3.11.5）

以下数据来自本仓库实测运行 `python -m unittest discover -s tests -q` 与 `python -m mcprouter demo`：

| 指标 | 实测结果 |
| --- | --- |
| 外部依赖数量 | **0**（纯 Python 3.10+ stdlib，UI 零 CDN 外链） |
| 自动化测试套件 | **14 / 14 通过**（耗时 `10.414s`，兼容 `unittest` 与 `pytest`） |
| 真实下游子进程联邦 | **3 个独立 OS 子进程**（`math` / `notes` / `ops`），聚合 **14** 个命名空间工具 |
| RBAC 越权拦截 | `viewer -> ops.deploy` 返回 **`-32003`**，`operator -> notes.delete` 返回 **`-32003`** |
| 双向 PII / 密钥脱敏 | Demo 单轮拦截脱敏 **17** 处（`email: 5`, `phone: 4`, `api_key: 3`, `cn_id: 2`, `bearer_token: 2`, `secret_field: 1`） |
| 审计与磁带明文泄漏 | **`audit=0, cassette=0`**（入站脱敏发生在进入下游子进程之前） |
| 令牌桶限流 | burst=2 时第 3 次调用精准返回 **`-32001`** (`reason: rate_limited`) |
| 真实子进程熔断器生命周期 | **`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`**（OPEN 期快速失败 **`-32001`**） |
| 哈希链磁带与离线回放 | `valid=True`，`entries=10`，离线回放一致性 **`10/10`** |
| Schema Drift 检测 | 精准捕获 `FLAKY_DRIFT=1` 破坏性漂移：**`breaking=True, diffs=3`**（`removed_field: $.region`、`type_changed: $.uptime_s`、`added_field: $.zone`） |
| 端到端 Demo 总耗时 | **`2187.0 ms`** |

---

## 核心特性

1. **多子进程 MCP 联邦网关（`mcprouter/gateway.py`）**
   - 统一聚合多个 stdio 子进程或进程内 MCP Server，自动执行 `initialize` / `notifications/initialized` / `ping` / `tools/list` / `tools/call`。
   - 强命名空间前缀（`math.*`、`notes.*`、`ops.*`）与命名空间/工具重名冲突检测。
   - 完整错误码语义：`-32700`（解析错误）、`-32600`（非法请求）、`-32601`（方法/工具不存在）、`-32602`（参数错误）、`-32001`（限流/熔断/超时）、`-32003`（RBAC 拒绝）。
   - UTF-8 BOM（`\ufeff`）安全剥离，独立 stdout 读取线程实现 Windows/Linux 跨平台可靠超时控制。

2. **RBAC、双向脱敏与弹性策略引擎（`mcprouter/policy.py`）**
   - 内置 `viewer` / `developer` / `operator` / `admin` 四个角色，支持通配符白/黑名单（显式拒绝优先，未知角色默认拒绝）。
   - **双向强制脱敏**：在请求进入下游之前与响应返回客户端之前双端清洗 API Key（`sk-`、`ghp_`、`AKIA`、`xox*-`、`AIza`）、Bearer Token、私钥 PEM、邮箱、手机号（中国大陆/国际）、中国居民身份证、SSN、通过 **Luhn 校验**的银行卡号（避免误伤普通数字）以及敏感字段名（`password`/`secret`/`token` 等）。
   - 每服务独立 **Token-Bucket 限流器** + **Circuit Breaker**（`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`）+ **W3C `traceparent` 链路透传**。
   - 审计日志仅保留脱敏内容与元数据（类别、原长度、SHA-256 前缀），零明文密钥留存。

3. **防篡改哈希链磁带与 Schema Drift 检视（`mcprouter/cassette.py`）**
   - 每条记录串联 `prev_hash` 与规范化 JSON SHA-256 摘要，篡改、删除或重排任意一行都会触发 `CassetteTamperError`。
   - 基于 `(tool, args_digest)` FIFO 队列支持有状态序列（如先失败再恢复）确定性离线回放。
   - 自动推断 JSON 结构指纹并分类漂移类型：`removed_field`（breaking）、`type_changed`（breaking）、`added_field`（non-breaking）。

4. **Zero-CDN 交互式流量检视台（`mcprouter/server.py` + `mcprouter/static/index.html`）**
   - 纯标准库 `ThreadingHTTPServer` + 单文件原生 HTML/CSS/SVG/JS，无任何外部字体、脚本或 CDN 引用，并启用严格 CSP 响应头。
   - 内置：联邦工具注册表与角色模拟器（`ALLOW` vs `403 DENY`）、实时 PII 脱敏 Diff 预览、SVG 熔断器仪表盘与故障注入/重置、哈希链磁带时间线与离线回放/漂移对比视图。

---

## 快速开始

### 1. 运行测试与端到端 Demo

```bash
# 运行全部 14 项单元测试与真实多子进程集成测试
python -m unittest discover -s tests -v

# 运行端到端多子进程演示（可加 --json 输出结构化指标，--cassette 指定输出路径）
python -m mcprouter demo
```

### 2. 启动 Zero-CDN 交互式流量检视台

```bash
python -m mcprouter serve --host 127.0.0.1 --port 8765
# 浏览器打开 http://127.0.0.1:8765/
```

### 3. 磁带校验与 CI 漂移门禁

```bash
# 生成并校验哈希链磁带
python -m mcprouter demo --cassette ./session.cassette.jsonl
python -m mcprouter replay --cassette ./session.cassette.jsonl --verify-only

# 离线确定性回放（0 下游子进程依赖）
python -m mcprouter replay --cassette ./session.cassette.jsonl

# 与漂移后的实时服务对比（检测到 breaking drift 返回退出码 1）
python -m mcprouter replay --cassette ./session.cassette.jsonl --drift-demo
```

### 4. 以统一 stdio MCP 网关模式运行

```bash
python -m mcprouter proxy-stdio --demo-servers --role developer --cassette ./traffic.cassette.jsonl
```

---

## Claude Desktop / Cursor / Antigravity 接入配置示例

将以下片段加入你的 MCP 客户端配置（例如 `claude_desktop_config.json`、Cursor MCP Settings 或 Antigravity MCP 配置）：

```json
{
  "mcpServers": {
    "swarm-router": {
      "command": "python",
      "args": [
        "-m",
        "mcprouter",
        "proxy-stdio",
        "--config",
        "/path/to/router-config.json",
        "--role",
        "developer",
        "--cassette",
        "/path/to/session.cassette.jsonl",
        "--audit-log",
        "/path/to/audit.jsonl"
      ],
      "env": {
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUNBUFFERED": "1"
      }
    }
  }
}
```

`router-config.json` 示例：

```json
{
  "servers": [
    {
      "namespace": "math",
      "command": "python",
      "args": ["-m", "mcprouter.demo_servers", "calc"],
      "timeout_s": 5.0,
      "rate_limit": { "rate_per_sec": 25, "burst": 25 },
      "circuit_breaker": { "failure_threshold": 3, "recovery_timeout_s": 2.0 }
    },
    {
      "namespace": "notes",
      "command": "python",
      "args": ["-m", "mcprouter.demo_servers", "notes"]
    },
    {
      "namespace": "ops",
      "command": "python",
      "args": ["-m", "mcprouter.demo_servers", "ops"]
    }
  ],
  "rbac": {
    "viewer": {
      "allow": ["math.*", "notes.list", "notes.get", "ops.status"],
      "deny": ["ops.deploy", "ops.restart", "notes.write", "notes.delete"]
    },
    "developer": {
      "allow": ["math.*", "notes.list", "notes.get", "notes.write", "ops.status", "ops.logs"],
      "deny": ["ops.deploy", "ops.restart", "notes.delete"]
    }
  }
}
```

---

## 目录结构

```text
mcp-swarm-router/
├── mcprouter/
│   ├── __init__.py       # 包版本与元数据
│   ├── __main__.py       # python -m mcprouter 入口
│   ├── protocol.py       # JSON-RPC 2.0 / BOM 剥离 / W3C traceparent
│   ├── policy.py         # RBAC、双向 PII 脱敏、令牌桶、熔断器、脱敏审计日志
│   ├── cassette.py       # 哈希链 JSONL 磁带录制、校验、离线回放与 Schema Drift
│   ├── demo_servers.py   # 3 个下游 stdio MCP 示例服务 (calc / notes / flaky_ops)
│   ├── gateway.py        # 多子进程 MCP 联邦网关与冲突检测
│   ├── server.py         # 纯标准库 HTTP Inspector API 服务
│   ├── cli.py            # CLI 子命令: demo / proxy-stdio / replay / serve
│   └── static/
│       └── index.html    # Zero-CDN 交互式流量检视台
├── tests/
│   └── test_mcprouter.py # 14 项 unittest/pytest 兼容测试
├── .github/workflows/
│   └── ci.yml            # Ubuntu/Windows × Python 3.10–3.12 CI
├── pyproject.toml
├── LICENSE               # MIT License (c) 2026 苏炜炜
└── README.md
```

---

## 开源协议

[MIT License](LICENSE) © 2026 苏炜炜
