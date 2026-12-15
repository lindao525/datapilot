# DataPilot

基于 LangGraph 与 MCP 的企业级数据分析 Agent 平台，面向自然语言查询、多步经营分析、图表生成、经营报告导出与全过程执行审计。

## 核心能力

- **语义层与查询安全网关**：版本化指标/维度/数据集目录，结合 SQLGlot AST 解析、只读角色、`statement_timeout` 与行数/字节预算控制 SQL 执行风险。
- **MCP 工具解耦与治理**：数据库能力通过受控 stdio MCP 服务暴露，平台客户端统一校验工具契约、身份范围、超时与调用审计。
- **LangGraph 编排与可恢复任务**：支持单次自然语言查询、多步动态任务规划、PostgreSQL 检查点持久化与中断恢复、Redis Streams 异步调度及独立 Worker 执行。
- **图表与报告溯源**：生成精确十进制数值与 SVG 图表、受控 HTML/CSV/证据报告包，下载时逐项校验权限、清单与 SHA-256 摘要。
- **身份认证、组织隔离与可观测性**：基于数据库身份与组织成员权限模型、PostgreSQL RLS 安全视图、结构化审计日志、Execution Spans 与成本预算账本。

## 环境与安装

开发与运行环境基于 Python 3.13 与 `uv`，从项目根目录执行：

```powershell
uv sync --locked
if (-not (Test-Path -LiteralPath '.env')) {
    Copy-Item -LiteralPath '.env.example' -Destination '.env'
}
uv run --locked datapilot
```

- 仅首次创建 `.env` 时复制示例配置，不覆盖本地已有配置。
- 服务默认监听 `127.0.0.1:8000`，工作台地址为 <http://127.0.0.1:8000/workbench>。
- Windows 宿主机调试与 Docker Compose 部署入口共用 `8000` 端口，不能同时启动。

## 数据库、数据集与运行组件初始化

### 1. 生成可复现经营数据集

```powershell
uv run --locked datapilot-dataset generate --seed 20261023 --orders 1000
uv run --locked datapilot-dataset verify --dataset retail-v1-s20261023-n1000
```

默认输出位于 `data/datasets/retail-v1-s20261023-n1000/`（包含 10 个 JSONL 表、类型契约、参考答案与 SHA-256 清单）。

### 2. 初始化 PostgreSQL 与语义访问配置

```powershell
uv run --locked python scripts/setup_database.py prepare
docker compose -p datapilot up -d --wait postgres
uv run --locked python scripts/setup_database.py roles
uv run --locked datapilot-db upgrade
uv run --locked datapilot-db import --dataset retail-v1-s20261023-n1000
uv run --locked datapilot-db analyze
uv run --locked python scripts/setup_semantic_access.py
```

默认数据库端口为 `127.0.0.1:55433`，应用角色（`datapilot_app`）与分析只读角色（`datapilot_reader`）分离；密码及私有访问文件均保存在被 Git 忽略的 `.env` 与 `data/secrets/` 下。

### 3. 初始化恢复密钥、队列、运行时缓存与身份认证

```powershell
uv run --locked python scripts/prepare_recovery.py
uv run --locked python scripts/prepare_queue.py
uv run --locked python scripts/prepare_runtime22.py
docker compose -p datapilot up -d --wait postgres redis redis-runtime
uv run --locked datapilot-db upgrade
uv run --locked datapilot-identity bootstrap
```

### 4. 启动 API 与 Worker（宿主机调试 / Compose 部署）

宿主机调试：

```powershell
uv run --locked datapilot
# 另一个终端启动 Worker：
uv run --locked datapilot-worker
```

Docker Compose 完整部署：

```powershell
uv run --locked python scripts/prepare_deployment23.py
docker compose -p datapilot --profile app build api
docker compose -p datapilot --profile app up -d --wait
```

## 主要接口概览

| 接口 | 行为 |
| --- | --- |
| `GET /health/live` | 进程存活检查，返回 200 |
| `GET /health/ready` | 检查数据目录与 PostgreSQL 就绪状态 |
| `GET /health/deployment` | Compose 模式部署/隔离及开关状态（不返回凭据） |
| `GET /docs` / `GET /openapi.json` | OpenAPI 交互文档与接口规范 |
| `POST /api/v1/auth/login` | 登录创建会话（另有 `/auth/me`、`/auth/organization`、`/auth/logout`） |
| `GET /api/v1/semantic/catalog` | 授权裁剪后的指标、维度与数据集目录 |
| `POST /api/v1/semantic/plans` | 校验口径、期间、维度与范围并生成执行计划 |
| `GET /api/v1/tools` / `POST /api/v1/tool-calls` | 已批准 MCP 工具列表与平台受控调用 |
| `POST /api/v1/queries` | 自然语言单次查询（`intent` / `sql` 模式） |
| `POST /api/v1/analyses` | 多步动态规划分析及受控重规划 |
| `POST /api/v1/analysis-jobs` | 持久化 LangGraph 分析任务与检查点恢复（`/resume`） |
| `POST /api/v1/tasks` | 异步分析任务派发、恢复、取消、澄清及 SSE 事件流（`/events`） |
| `GET /api/v1/tasks/{query_id}/charts` | 严格校验的 `ChartBundle` 与精确数值数据 |
| `POST /api/v1/tasks/{query_id}/reports` | 生成与下载受控 HTML/CSV/证据报告包 |
| `GET /api/v1/tasks/{query_id}/audit` | 当前授权范围内的执行审计投影 |
| `GET /api/v1/observability/metrics` | 作用域窗口指标查询（`window_hours=1..168`） |
| `GET /workbench` | 同源静态分析工作台界面 |

## 核心配置说明

环境变量优先于 `.env`；`.env` 与 `data/` 不提交到 Git。

| 配置项 | 默认值或要求 |
| --- | --- |
| `DATAPILOT_DATA_DIR` | 必填，本地数据与日志根目录 |
| `DATAPILOT_ENVIRONMENT` | `development`（可选 `test`、`production`） |
| `DATAPILOT_DEPLOYMENT_MODE` | 默认 `host`；Compose 部署使用 `compose` |
| `DATAPILOT_AUTH_MODE` | 示例为 `local_tokens`，正式环境使用 `database` |
| `DATAPILOT_HOST` / `DATAPILOT_PORT` | `127.0.0.1` / `8000` |
| `DATAPILOT_DATABASE_ENABLED` | 默认 `false`，数据库初始化后设为 `true` |
| `DATAPILOT_MODEL_ENABLED` | 默认 `false`，模型配置后显式开启 |
| `DATAPILOT_QUEUE_ENABLED` | 默认 `false`，队列准备完成后开启 |
| `DATAPILOT_GOVERNANCE_ENABLED` | 默认 `false`，准入与并发治理开关 |
| `DATAPILOT_QUERY_CACHE_ENABLED` | 默认 `false`，规范指标层受控缓存开关 |

## 代码检查与离线测试

```powershell
uv lock --check
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked datapilot-eval validate-suite
uv run --locked pytest -q
node --test src/datapilot/web/*.test.mjs
```
