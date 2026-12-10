# WARC Ingest — 可在线切换的归档接收系统

两组网页采集程序持续把抓取写成 WARC 并提交到归档。本系统在 **warcio** 之上
提供一套可在线更换归档服务的接收层：采集端与复核员只面对一个稳定入口
（网关），归档后端可以从旧服务在线切到使用独立存储的新服务，采集端配置
与已登记的复核批次范围都不受影响。

## 组件

| 组件 | 模块 | 角色 |
| --- | --- | --- |
| 网关（原入口） | `warc_ingest.gateway` | 提交确认、幂等登记、按身份重放、复核批次、在线切换 |
| 归档存储服务 | `warc_ingest.store` | 旧服务（flat 布局）与新服务（split 布局、独立存储）共用同一实现 |
| 采集客户端 | `warc_ingest.client` | 持续提交抓取的 WARC 请求/响应对；支持重放校验与重送 |
| 记录工具 | `warc_ingest.records` | 基于 warcio 的记录构建、校验、批次成品装配 |
| 场景驱动 | `warc_ingest.scenario` | 端到端验收场景（本地进程与 Docker 两种环境共用） |

### 为什么确认状态放在网关

网关把每笔确认写入自己的日志存储（journal），再把确认镜像到当前活动的
归档服务，并有后台对账线程补齐差额。因此：

- 切换只是改变镜像去向 + 把存量迁移到新服务，提交流量不需要停；
- 旧服务及其存储停用后，所有已确认抓取仍能按身份从入口重放；
- 幂等登记（身份 → 确认结果）不随后端更换而丢失。

## 抓取身份与提交语义

- 抓取以 **（采集站名， 站内编号）** 标识；不同站可以使用相同编号。
- 每次提交包含同一次 HTTP 抓取的 WARC `request` 与 `response` 记录
  （JSON + base64）。网关校验：两条记录各自可解析、摘要验证通过
  （可按原样重放）、HTTP 报文完整、身份头与提交一致、两条记录通过
  `WARC-Concurrent-To` 配对。校验通过才确认。
- **相同身份 + 相同内容** 重送 → 返回原确认结果（逐字节相同）。
- **相同身份 + 不同内容** → `409 Conflict`。
- 确认后可通过 `GET /captures/<站>/<编号>/request|response` 按原样重放，
  包含各自的 HTTP 头和正文。

记录中的 `X-Capture-Station` / `X-Capture-Id` 扩展头承载采集身份，
标准读取器会忽略不认识的扩展头，成品仍是标准 WARC。

## 在线切换

```
POST /admin/switch {"target": "new"}
```

1. 新提交的镜像去向立即切到新服务（确认始终先落网关日志，合法请求不因
   后端抖动失败）；
2. 网关把全部存量抓取迁移到新服务的独立存储；
3. 网关等待至少一笔切换开始后到达的提交被确认，才返回——切换返回时
   必然已有新提交在新架构下完成确认。

`GET /admin/state` 可随时查看当前后端、切换进度与各后端镜像状态。

## 复核批次

- `POST /batches {"stations": ["station-a", "station-b"], "name": "..."}`
  登记批次（一个或两个站）。登记成功时，批次固定为登记开始至应答之间
  某一时点已确认的抓取，只含所选站点；登记响应不含成品。
- `GET /batches/<批次号>/warc` 之后任意时刻领取成品：一份可用标准读取器
  （如 `warcio` / `ArchiveIterator`）独立打开的 WARC，即使旧服务及其
  存储已停用。每笔入选抓取在成品中恰有一对完整请求/响应，归属可由
  扩展头与原采集身份核对；登记后才确认的抓取不进入该成品。
- 同一批次重复领取，内容逐字节一致；两次登记可选相同站点，各自保留
  各自看到的范围。

## 运行

### 本地（开发/测试）

```bash
python -m warc_ingest.store   --port 18081 --storage /tmp/old --role old --layout flat &
python -m warc_ingest.store   --port 18082 --storage /tmp/new --role new --layout split &
python -m warc_ingest.gateway --port 18080 --storage /tmp/gw \
    --backend-old http://127.0.0.1:18081 --backend-new http://127.0.0.1:18082 &
python -m warc_ingest.client run --station station-a \
    --gateway http://127.0.0.1:18080 --workdir /tmp/work-a &
```

### 容器（完整部署）

旧归档、新归档、网关与两组采集端各自运行在独立容器中：

```bash
docker compose -f docker/docker-compose.yml up -d --build
# 在线切换：
curl -X POST localhost:18080/admin/switch \
     -H 'Content-Type: application/json' -d '{"target": "new"}'
# 停用旧服务及其存储：
docker compose -f docker/docker-compose.yml stop old-archive
docker compose -f docker/docker-compose.yml rm -f -v old-archive
docker volume rm warc-ingest-e2e_old-data
```

## 测试

```bash
# 单元 + 进程内集成 + 本地端到端场景（旧/新/网关/两采集端各为独立进程）
python3 -m pytest warc_ingest/tests -o addopts='' -v

# 容器版端到端场景（需要 Docker；同一 scenario 驱动）
python3 -m pytest warc_ingest/tests/test_e2e_docker.py -o addopts='' -v
```

端到端场景完整走一遍验收链路：两站持续提交 → 登记第一批（不领取，两站
各有一笔相同站内编号的已确认抓取）→ 在线切换且切换中登记第二批 → 停用
旧服务与旧存储 → 两站重放并重送全部已确认抓取 → 领取两个批次并核对范围、
归属与内容（第一批不含后续记录，第二批含切换中确认的新抓取，重复领取
一致，`warcio check` 通过）。

## 已知简化

- 网关登记簿每次变更整体落盘（`registry.json`），适合本场景规模；生产
  环境可换 SQLite 等嵌入式库，语义不变。
- 镜像转发失败由后台对账补齐；确认只依赖网关日志，不阻塞在后端上。
