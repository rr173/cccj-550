# warcfix — WARC gzip 冷归档修复资料工具

针对"按 1 MiB 区段读取的介质"上的 WARC 1.1 gzip 冷归档：

1. **`make`** — 从一份**完好**的归档生成一份小型修复资料（样本规模下约 4 MiB，上限 10 MiB 之内）；
2. **`repair`** — 原档任意两个区段被改写、或末尾截断波及最后一至两个区段时，自动识别受损区段、报告其原始偏移，交付与原档**逐字节相同**的新文件（外部索引的原文件偏移继续有效）；
3. **`fetch`** — 即使损坏超出整档可修复范围，仍可按 `WARC-Record-ID` 取回字节完好的记录，交付与原档对应字节完全相同、可独立读取的 gzip 成员。

## 用法

```bash
# 生成修复资料（原档必须边界完整、校验有效，否则报告原因并拒绝）
python3 warcfix.py make  原档.warc.gz 修复资料.wfx

# 整档恢复：自行认出受损区段、报告原始偏移、输出逐字节一致的新文件
python3 warcfix.py repair 受损档.warc.gz 修复资料.wfx 恢复输出.warc.gz

# 按记录 ID 取回单条记录的 gzip 成员（可独立 gzip 解压）
python3 warcfix.py fetch  受损档.warc.gz 修复资料.wfx "<urn:uuid:...>" 记录.gz

# 查看修复资料概要（含记录索引）
python3 warcfix.py info   修复资料.wfx
```

作为库使用（同一进程内失败后可继续下一次合法操作）：

```python
import warcfix
warcfix.generate_repair_data("orig.warc.gz", "repair.wfx")
warcfix.recover_archive("damaged.warc.gz", "repair.wfx", "restored.warc.gz")
warcfix.extract_record("damaged.warc.gz", "repair.wfx", "<urn:uuid:...>", "rec.gz")
```

所有预期内错误抛出 `warcfix.WarcfixError` 的子类：
`ArchiveFormatError`（原档不合规，拒绝生成）、`RepairDataError`（修复资料
截断/校验不符）、`RecoveryError`（损坏超出可修复范围 / 记录无法完整取回）。
命令行遇这些错误时向 stderr 打印诊断并以退出码 2 结束。

## 原理

* **识别**：原档从起点划分连续 1 MiB 区段（末段可不足 1 MiB），每段存
  SHA-256。改写后的字节即使仍能正常解压，也逃不过逐段哈希比对；截断造成
  的末段缺失同样被识别。
* **重建**：每 128 个区段（128 MiB）为一个校验组，组内计算两个 1 MiB 的
  Reed-Solomon 式奇偶校验块 P、Q（GF(2^8)，约化多项式 0x11D）：
  P 为逐字节异或和，Q 为各区段乘以 g^i 后的异或和。组内任意 1~2 个区段
  被擦除都可精确解出。"任意两个区段"至多落在两个组内、每组至多 2 个坏段，
  故题目给定的损坏模型恒可修复。重建结果逐段 SHA-256 复核后才写出。
* **记录索引**：每条记录的 gzip 成员 (偏移, 长度, SHA-256) 存入修复资料。
  取件时先直接读原档字节并哈希校验——即使目标记录与坏记录同处一个区段，
  只要目标成员自身字节完好即可交付；成员受损但在可修复范围内时先重建再
  交付；无法恢复时报错并指明记录与受影响区段，绝不交付损坏内容。
* **修复资料自检**：文件尾部带整体 SHA-256，头部含长度与结构自描述；
  资料被截断、被篡改或结构矛盾时，两个入口都会给出诊断并拒绝工作。

## 修复资料格式

```
MAGIC "WARCFX01" (8) | 头长度 (8, 大端) | JSON 头 | 各组 P||Q (各 1 MiB) | 整体 SHA-256 (32)
```

JSON 头含：原档长度、区段数、每区段 SHA-256、校验组描述（偏移/长度）、
记录索引（ID、成员偏移、成员长度、成员 SHA-256）。

样本规模（16–64 条记录、压缩后 128–129 MiB）下，修复资料 = 2 个校验组
× 2 MiB + 约 20 KiB 头部 ≈ **4.0 MiB**（≤ 10 MiB 约束）。

## 约束与保证

* 生成只接受：每个 gzip 成员恰好一条 WARC 1.1 记录、成员 CRC/ISIZE 校验尾
  完整、记录 ID 唯一、`Content-Length` 不越过成员终点、成员间无垃圾字节。
  任一不满足即报告并拒绝。
* 可修复范围：每个 128 区段校验组内至多 2 个受损区段（题目损坏模型恒满足）。
* 所有输出（修复资料、恢复档、记录成员）均为同目录临时文件 + 原子替换：
  失败的操作保留目标路径上的已有文件。
* 实现为纯标准库（Python ≥ 3.8），无第三方依赖；生成/恢复过程把原档读入
  内存（128 MiB 样本约占用几百 MiB）。

## 测试

```bash
python3 -I /workspace/warcfix_tests/run_tests.py          # 快速规模（约 25 项场景）
python3 -I /workspace/warcfix_tests/run_tests.py --full   # 追加 128 MiB 全量集成
```
