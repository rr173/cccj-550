#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
warcfix — WARC 1.1 gzip 冷归档的修复资料生成、整档恢复与单记录取回。

用途
----
馆里把 WARC gzip 归档放在按 1 MiB 区段读写的介质上。本工具从一份**完好**的
归档生成一份小型"修复资料"（默认约为原档的 1.6% + 几十 KiB），之后：

* ``repair``：原档任意两个区段被改写、或末尾截断波及最后一至两个区段时，
  自动识别受损区段、报告其原始偏移，并交付与原档逐字节一致的新文件；
* ``fetch``：即使损坏超出整档可修复范围，仍可按 ``WARC-Record-ID`` 取回
  字节完好的记录，交付与原档对应字节完全相同、可独立读取的 gzip 成员。

原理
----
* 原档按 1 MiB 划分为连续区段（末区段可不足 1 MiB），每个区段计算 SHA-256，
  用于**识别**受损区段（改写后的字节即使仍能解压，也逃不过哈希比对）。
* 每 128 个区段为一组，组内用 GF(2^8) 上的 Reed-Solomon 式 P+Q 奇偶校验
  （P = 逐字节异或和；Q = 各区段乘以 g^i 后的异或和，g 为本原元 0x02，
  约化多项式 0x11D）。组内任意 1~2 个区段被擦除都可精确重建。
  "任意两个区段"必然落在至多两个组内，每组至多 2 个坏区段，故整体可修复。
* 修复资料中另存每条 WARC 记录对应 gzip 成员的 (偏移, 长度, SHA-256) 索引，
  供按记录 ID 取回并校验。
* 修复资料末尾带整体 SHA-256；资料本身被截断或校验不符时，两个入口都会
  给出诊断并拒绝工作。

限制
----
* 生成修复资料只接受边界完整、校验有效的归档：每个 gzip 成员恰好一条
  WARC 1.1 记录、成员 CRC/ISIZE 校验尾完整、记录 ID 唯一、Content-Length
  不越过成员终点。否则报告原因并拒绝。
* 每个校验组（128 区段 = 128 MiB）内至多可重建 2 个受损区段；题目给定的
  损坏模型（任意两区段改写 / 末尾截断波及一至两个区段）恒在此范围内。
* 所有写操作均为原子替换：失败的操作不会破坏目标路径上已有的文件。

命令行
------
    python3 warcfix.py make   原档.warc.gz 修复资料.wfx
    python3 warcfix.py repair 受损档.warc.gz 修复资料.wfx 输出.warc.gz
    python3 warcfix.py fetch  受损档.warc.gz 修复资料.wfx "<urn:uuid:...>" 输出.gz
    python3 warcfix.py info   修复资料.wfx

作为库使用时直接 import 同名函数（generate_repair_data / recover_archive /
extract_record / inspect_repair_data），异常均派生自 WarcfixError。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import tempfile
import time
import zlib
from dataclasses import dataclass, field

__all__ = [
    "WarcfixError", "ArchiveFormatError", "RepairDataError", "RecoveryError",
    "DamagedSector", "RepairReport", "FetchReport",
    "generate_repair_data", "recover_archive", "extract_record",
    "load_repair_data", "inspect_repair_data",
    "SECTOR_SIZE", "GROUP_SECTORS",
]

# ---------------------------------------------------------------- 常量

SECTOR_SIZE = 1 << 20          # 介质区段：1 MiB
GROUP_SECTORS = 128            # 每个校验组包含的区段数（必须 <= 255）
MAGIC = b"WARCFX01"            # 修复资料魔数
FORMAT_VERSION = 1
TRAILER_LEN = 32               # 修复资料尾部整体 SHA-256
HEADER_LEN_FMT = ">Q"          # 头部长度：8 字节大端
GF_POLY = 0x11D                # x^8 + x^4 + x^3 + x^2 + 1，本原元 0x02
_GZIP_MAGIC = b"\x1f\x8b"
_RECORD_SEP = b"\r\n\r\n"      # WARC 记录终结符
_FEED_CHUNK = 4 << 20          # 解压成员时的喂入粒度

# ---------------------------------------------------------------- 异常


class WarcfixError(Exception):
    """本工具所有预期内错误的基类。"""


class ArchiveFormatError(WarcfixError):
    """原档不满足"边界完整、校验有效"，拒绝生成修复资料。"""


class RepairDataError(WarcfixError):
    """修复资料本身无效、被截断或校验不符。"""


class RecoveryError(WarcfixError):
    """损坏超出可修复范围，或目标记录无法完整取回。"""


# ---------------------------------------------------------------- GF(2^8)


def _build_gf_tables():
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= GF_POLY
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _build_gf_tables()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_inv(a: int) -> int:
    # a != 0；a 的逆 = g^(255 - log a)
    return _GF_EXP[(255 - _GF_LOG[a]) % 255]


_MUL_TABLES = {0: bytes(256), 1: bytes(range(256))}


def _mul_table(c: int) -> bytes:
    t = _MUL_TABLES.get(c)
    if t is None:
        t = bytes(_gf_mul(b, c) for b in range(256))
        _MUL_TABLES[c] = t
    return t


def _gf_mul_bytes(data: bytes, c: int) -> bytes:
    """整块数据逐字节乘以 GF 常数 c（C 速度的字节翻译表）。"""
    if c == 1:
        return bytes(data)
    return data.translate(_mul_table(c))


def _xor(a: bytes, b: bytes) -> bytes:
    """两个等长缓冲的逐字节异或（大整数技巧，C 速度）。"""
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(
        len(a), "little")


# ---------------------------------------------------------------- 小工具


def _sha256_hex(data) -> str:
    return hashlib.sha256(data).hexdigest()


def _sector_true_len(file_size: int, index: int) -> int:
    """第 index 个区段在原档中的真实长度（末区段可不足 1 MiB）。"""
    start = index * SECTOR_SIZE
    return min(SECTOR_SIZE, file_size - start)


def _pad_sector(chunk: bytes) -> bytes:
    """把（可能不足 1 MiB 的）区段补零到 1 MiB，供奇偶校验运算。"""
    if len(chunk) == SECTOR_SIZE:
        return chunk
    return chunk + b"\x00" * (SECTOR_SIZE - len(chunk))


def _atomic_write(path: str, chunks) -> None:
    """先写同目录临时文件再 os.replace：任何失败都保留目标路径已有文件。"""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".warcfix-tmp-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as f:
            for c in chunks:
                f.write(c)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        try:  # 尽力而为的目录落盘
            dfd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _check_distinct_paths(*paths: str) -> None:
    abs_paths = [os.path.abspath(p) for p in paths]
    if len(set(abs_paths)) != len(abs_paths):
        raise WarcfixError("输入与输出路径必须互不相同：%s" % "、".join(paths))


# ---------------------------------------------------------------- 报告结构


@dataclass
class DamagedSector:
    index: int          # 区段序号（从 0 起）
    offset: int         # 区段在原档中的偏移
    kind: str           # "rewritten"（字节被改写）或 "missing"（文件被截断）


@dataclass
class RepairReport:
    output_path: str
    damaged_sectors: list = field(default_factory=list)  # list[DamagedSector]
    extra_tail_bytes: int = 0     # 受损档比原档多出的尾部长度（已按原档长度恢复）
    verified: bool = False        # 输出已逐区段 SHA-256 复核


@dataclass
class FetchReport:
    output_path: str
    record_id: str
    source: str                   # "original"（直接取自原档字节）| "reconstructed"
    byte_range: tuple = (0, 0)    # 成员在原档中的 [offset, offset+length)
    reconstructed_sectors: list = field(default_factory=list)


# ---------------------------------------------------------------- 原档解析


@dataclass
class _Member:
    offset: int          # gzip 成员在文件中的起始偏移
    length: int          # 成员压缩字节长度
    payload: bytes       # 解压后的全部字节（应恰好是一条 WARC 记录）


def _iter_gzip_members(data: bytes):
    """逐成员解析串联 gzip 流，产出 _Member。

    任何边界/校验问题（缺校验尾、CRC 不符、成员间垃圾字节）都抛
    ArchiveFormatError 并注明偏移。
    """
    n = len(data)
    pos = 0
    view = memoryview(data)
    index = 0
    while pos < n:
        if data[pos:pos + 2] != _GZIP_MAGIC:
            raise ArchiveFormatError(
                "偏移 %d 处不是 gzip 成员起点（魔数缺失），归档边界不完整" % pos)
        dobj = zlib.decompressobj(31)  # 31 = gzip 包装，自动校验 CRC32/ISIZE
        feed = pos
        parts = []
        member_index = index
        while True:
            if feed >= n:
                raise ArchiveFormatError(
                    "第 %d 个 gzip 成员（起始偏移 %d）数据不完整："
                    "缺少校验尾或成员被截断" % (member_index, pos))
            end = min(feed + _FEED_CHUNK, n)
            try:
                out = dobj.decompress(view[feed:end])
            except zlib.error as exc:
                raise ArchiveFormatError(
                    "第 %d 个 gzip 成员（起始偏移 %d）校验/解压失败：%s"
                    % (member_index, pos, exc))
            parts.append(out)
            if dobj.eof:
                feed += (end - feed) - len(dobj.unused_data)
                break
            feed = end
        yield _Member(offset=pos, length=feed - pos, payload=b"".join(parts))
        pos = feed
        index += 1
    if index == 0:
        raise ArchiveFormatError("文件为空或不含任何 gzip 成员")


_HEADER_NAME_OK = set(b"!#$%&'*+-.^_`|~") | set(range(0x30, 0x3A)) | set(
    range(0x41, 0x5B)) | set(range(0x61, 0x7B))


def _validate_warc_record(payload: bytes, member_index: int, member_offset: int):
    """校验成员解压结果恰好是一条边界完整的 WARC 1.1 记录。

    返回 (record_id, content_length)。不满足时抛 ArchiveFormatError。
    """
    where = "第 %d 个成员（文件偏移 %d）" % (member_index, member_offset)
    if not payload.startswith(b"WARC/1.1\r\n"):
        raise ArchiveFormatError(where + "：记录未以 WARC/1.1 版本行开头")
    hdr_end = payload.find(_RECORD_SEP, len(b"WARC/1.1\r\n"))
    if hdr_end < 0:
        raise ArchiveFormatError(where + "：WARC 头部缺少结束空行")
    headers = {}
    for line in payload[len(b"WARC/1.1\r\n"):hdr_end].split(b"\r\n"):
        name, sep, value = line.partition(b":")
        if not sep or not name or any(b not in _HEADER_NAME_OK for b in name):
            raise ArchiveFormatError(where + "：头部行格式非法：%r" % line[:80])
        headers[name.decode("ascii")] = value.strip()
    if "WARC-Record-ID" not in headers:
        raise ArchiveFormatError(where + "：缺少 WARC-Record-ID 头")
    if "Content-Length" not in headers:
        raise ArchiveFormatError(where + "：缺少 Content-Length 头")
    cl_raw = headers["Content-Length"]
    if not cl_raw.isdigit():
        raise ArchiveFormatError(where + "：Content-Length 不是非负十进制数：%r"
                                 % cl_raw)
    content_length = int(cl_raw)
    content_start = hdr_end + len(_RECORD_SEP)
    content_end = content_start + content_length
    if content_end > len(payload) - len(_RECORD_SEP):
        raise ArchiveFormatError(
            where + "：WARC 声明的 Content-Length=%d 越过成员终点"
            "（成员内可用内容仅 %d 字节）"
            % (content_length, max(0, len(payload) - len(_RECORD_SEP)
                                   - content_start)))
    if payload[content_end:] != _RECORD_SEP:
        raise ArchiveFormatError(
            where + "：内容块之后不是标准的记录终结符 CRLF CRLF，"
            "成员内存在多余或缺失字节")
    try:
        record_id = headers["WARC-Record-ID"].decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise ArchiveFormatError(where + "：WARC-Record-ID 不是合法 UTF-8")
    return record_id, content_length


# ---------------------------------------------------------------- 修复资料


@dataclass
class _GroupParity:
    sector_start: int
    sector_count: int
    p: bytes
    q: bytes


@dataclass
class RecordEntry:
    record_id: str
    offset: int          # gzip 成员在原档中的偏移
    length: int          # 成员压缩字节长度
    sha256: str          # 成员压缩字节的 SHA-256


@dataclass
class RepairData:
    file_size: int
    sector_count: int
    sector_hashes: list          # list[str]，每区段 SHA-256（十六进制）
    groups: list                 # list[_GroupParity]
    records: list                # list[RecordEntry]
    record_index: dict           # record_id -> RecordEntry
    source_name: str = ""

    def sector_hash(self, index: int) -> str:
        return self.sector_hashes[index]


def _group_of(sector_index: int) -> int:
    return sector_index // GROUP_SECTORS


def _compute_group_parity(sectors) -> tuple:
    """对一组已补零到 1 MiB 的区段计算 (P, Q)。"""
    p = b"\x00" * SECTOR_SIZE
    q = b"\x00" * SECTOR_SIZE
    for local_i, sec in enumerate(sectors):
        p = _xor(p, sec)
        q = _xor(q, _gf_mul_bytes(sec, _GF_EXP[local_i]))
    return p, q


def _solve_group(parity_p: bytes, parity_q: bytes, good_sectors: dict,
                 bad_locals: list) -> dict:
    """用 P/Q 与组内完好区段重建 1~2 个坏区段。

    good_sectors: {local_index: 已补零区段字节}
    bad_locals:   升序的坏区段组内序号（1 或 2 个）
    返回 {local_index: 重建出的 1 MiB 区段字节}
    """
    p_rem = parity_p
    q_rem = parity_q
    for local_i, sec in good_sectors.items():
        p_rem = _xor(p_rem, sec)
        q_rem = _xor(q_rem, _gf_mul_bytes(sec, _GF_EXP[local_i]))
    if len(bad_locals) == 1:
        return {bad_locals[0]: p_rem}
    li, lj = bad_locals
    ci, cj = _GF_EXP[li], _GF_EXP[lj]
    # Di = (Q' + cj*P') / (ci + cj)；Dj = P' + Di
    di = _gf_mul_bytes(_xor(q_rem, _gf_mul_bytes(p_rem, cj)), _gf_inv(ci ^ cj))
    dj = _xor(p_rem, di)
    return {li: di, lj: dj}


def generate_repair_data(archive_path: str, repair_path: str,
                         source_name: str = None) -> dict:
    """从完好的 WARC gzip 归档生成修复资料并原子写入 repair_path。

    归档有任何边界/校验问题都抛 ArchiveFormatError 并拒绝生成。
    返回概要 dict。
    """
    _check_distinct_paths(archive_path, repair_path)
    with open(archive_path, "rb") as f:
        data = f.read()
    file_size = len(data)
    if file_size == 0:
        raise ArchiveFormatError("归档为空文件，不含任何 gzip 成员")

    sector_count = (file_size + SECTOR_SIZE - 1) // SECTOR_SIZE
    sector_hashes = [
        _sha256_hex(data[i * SECTOR_SIZE:
                         i * SECTOR_SIZE + _sector_true_len(file_size, i)])
        for i in range(sector_count)
    ]

    # 分组奇偶校验（末区段补零参与运算）
    groups = []
    for gs in range(0, sector_count, GROUP_SECTORS):
        gc = min(GROUP_SECTORS, sector_count - gs)
        padded = [
            _pad_sector(data[(gs + l) * SECTOR_SIZE:
                             (gs + l) * SECTOR_SIZE
                             + _sector_true_len(file_size, gs + l)])
            for l in range(gc)
        ]
        p, q = _compute_group_parity(padded)
        groups.append(_GroupParity(gs, gc, p, q))

    # 逐成员解析并做 WARC 边界校验（任何成员校验尾缺失/内容越界都会拒绝）
    records = []
    seen_ids = set()
    for mi, member in enumerate(_iter_gzip_members(data)):
        record_id, _cl = _validate_warc_record(member.payload, mi, member.offset)
        if record_id in seen_ids:
            raise ArchiveFormatError(
                "WARC-Record-ID 重复：%s（第 %d 个成员，偏移 %d）"
                % (record_id, mi, member.offset))
        seen_ids.add(record_id)
        records.append(RecordEntry(
            record_id=record_id,
            offset=member.offset,
            length=member.length,
            sha256=_sha256_hex(data[member.offset:member.offset + member.length]),
        ))

    # 组装修复资料：MAGIC | 头长度 | JSON 头 | 各组 P/Q | 整体 SHA-256
    # 校验块偏移取决于 JSON 头长度，而头长度又取决于偏移的十进制位数，
    # 迭代至不动点（位数稳定后 1~2 轮即收敛）。
    header = {
        "tool": "warcfix",
        "format_version": FORMAT_VERSION,
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source_name": source_name or os.path.basename(archive_path),
        "sector_size": SECTOR_SIZE,
        "group_sectors": GROUP_SECTORS,
        "file_size": file_size,
        "sector_count": sector_count,
        "sector_sha256": sector_hashes,
        "groups": [],
        "records": [
            {"id": r.record_id, "offset": r.offset, "length": r.length,
             "sha256": r.sha256} for r in records
        ],
    }
    header_json = b""
    for _ in range(16):
        blob_offset = len(MAGIC) + struct.calcsize(HEADER_LEN_FMT) \
            + len(header_json)
        groups_meta = []
        off = blob_offset
        for g in groups:
            groups_meta.append({
                "sector_start": g.sector_start,
                "sector_count": g.sector_count,
                "parity_offset": off,
                "parity_length": 2 * SECTOR_SIZE,
            })
            off += 2 * SECTOR_SIZE
        new_json = json.dumps(dict(header, groups=groups_meta),
                              ensure_ascii=False,
                              separators=(",", ":")).encode("utf-8")
        if new_json == header_json:
            break
        header_json = new_json
    else:
        raise WarcfixError("内部错误：修复资料头部偏移未能收敛")

    body = [MAGIC, struct.pack(HEADER_LEN_FMT, len(header_json)), header_json]
    for g in groups:
        body.append(g.p)
        body.append(g.q)
    digest = hashlib.sha256()
    for part in body:
        digest.update(part)
    body.append(digest.digest())

    _atomic_write(repair_path, body)
    return {
        "repair_path": repair_path,
        "repair_size": sum(len(b) for b in body),
        "file_size": file_size,
        "sector_count": sector_count,
        "group_count": len(groups),
        "record_count": len(records),
    }


def load_repair_data(repair_path: str) -> RepairData:
    """读取并校验修复资料；截断/校验不符/结构非法时抛 RepairDataError。"""
    try:
        with open(repair_path, "rb") as f:
            raw = f.read()
    except OSError as exc:
        raise RepairDataError("无法读取修复资料 %s：%s" % (repair_path, exc))

    min_len = len(MAGIC) + struct.calcsize(HEADER_LEN_FMT) + TRAILER_LEN
    if len(raw) < min_len:
        raise RepairDataError(
            "修复资料已截断或根本不是 warcfix 文件：仅 %d 字节（至少需 %d）"
            % (len(raw), min_len))
    if raw[:len(MAGIC)] != MAGIC:
        raise RepairDataError("修复资料魔数不符，不是 warcfix 生成的文件")
    (header_len,) = struct.unpack(
        HEADER_LEN_FMT, raw[len(MAGIC):len(MAGIC)
                            + struct.calcsize(HEADER_LEN_FMT)])
    header_end = len(MAGIC) + struct.calcsize(HEADER_LEN_FMT) + header_len
    if header_len == 0 or header_end + TRAILER_LEN > len(raw):
        raise RepairDataError(
            "修复资料已截断：头部声明 %d 字节，文件实际 %d 字节"
            % (header_len, len(raw)))
    try:
        header = json.loads(raw[len(MAGIC) + struct.calcsize(HEADER_LEN_FMT):
                                header_end].decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise RepairDataError("修复资料头部无法解析（JSON 损坏）：%s" % exc)

    def _need(key):
        if key not in header:
            raise RepairDataError("修复资料头部缺少字段：%s" % key)
        return header[key]

    try:
        file_size = int(_need("file_size"))
        sector_count = int(_need("sector_count"))
        sector_size = int(_need("sector_size"))
        group_sectors = int(_need("group_sectors"))
        sector_hashes = list(_need("sector_sha256"))
        groups_meta = list(_need("groups"))
        records_meta = list(_need("records"))
    except (TypeError, ValueError) as exc:
        raise RepairDataError("修复资料头部字段类型非法：%s" % exc)
    if sector_size != SECTOR_SIZE:
        raise RepairDataError("修复资料的区段大小为 %d，与本工具（1 MiB）不符"
                              % sector_size)
    if file_size <= 0 or sector_count != (file_size + SECTOR_SIZE - 1) // SECTOR_SIZE:
        raise RepairDataError("修复资料头部自相矛盾：file_size/sector_count 不匹配")
    if len(sector_hashes) != sector_count:
        raise RepairDataError("修复资料头部自相矛盾：区段哈希数量与区段数不符")
    if group_sectors <= 0 or group_sectors > 255:
        raise RepairDataError("修复资料头部自相矛盾：组大小非法")

    # 结构校验：各组连续覆盖全部区段，校验块落在文件范围内
    expected_total = header_end  # 校验块紧接头部，整体 SHA-256 在文件末尾
    cursor = 0
    groups = []
    for gm in groups_meta:
        try:
            gs = int(gm["sector_start"])
            gc = int(gm["sector_count"])
            po = int(gm["parity_offset"])
            pl = int(gm["parity_length"])
        except (KeyError, TypeError, ValueError) as exc:
            raise RepairDataError("修复资料头部组描述非法：%s" % exc)
        if gs != cursor or gc <= 0 or gc > group_sectors:
            raise RepairDataError("修复资料头部自相矛盾：校验组未连续覆盖区段")
        if pl != 2 * SECTOR_SIZE or po != expected_total:
            raise RepairDataError("修复资料头部自相矛盾：校验块偏移/长度异常")
        cursor = gs + gc
        expected_total += pl
        groups.append((gs, gc, po))
    if cursor != sector_count:
        raise RepairDataError("修复资料头部自相矛盾：校验组未覆盖全部区段")
    expected_total += TRAILER_LEN

    if len(raw) < expected_total:
        raise RepairDataError(
            "修复资料已截断：按头部应有 %d 字节，实际 %d 字节"
            % (expected_total, len(raw)))
    if len(raw) > expected_total:
        raise RepairDataError(
            "修复资料尾部多出 %d 字节，文件已被改动，拒绝使用"
            % (len(raw) - expected_total))
    digest = hashlib.sha256(raw[:len(raw) - TRAILER_LEN]).digest()
    if digest != raw[len(raw) - TRAILER_LEN:]:
        raise RepairDataError(
            "修复资料校验不符：整体 SHA-256 不匹配，文件内容已损坏")

    group_objs = []
    for gs, gc, po in groups:
        p = raw[po:po + SECTOR_SIZE]
        q = raw[po + SECTOR_SIZE:po + 2 * SECTOR_SIZE]
        group_objs.append(_GroupParity(gs, gc, p, q))
    records = []
    record_index = {}
    for rm in records_meta:
        try:
            entry = RecordEntry(record_id=str(rm["id"]),
                                offset=int(rm["offset"]),
                                length=int(rm["length"]),
                                sha256=str(rm["sha256"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise RepairDataError("修复资料记录索引非法：%s" % exc)
        if entry.offset < 0 or entry.length <= 0 \
                or entry.offset + entry.length > file_size:
            raise RepairDataError(
                "修复资料记录索引越界：%s" % entry.record_id)
        if entry.record_id in record_index:
            raise RepairDataError(
                "修复资料记录索引中 ID 重复：%s" % entry.record_id)
        records.append(entry)
        record_index[entry.record_id] = entry
    return RepairData(
        file_size=file_size,
        sector_count=sector_count,
        sector_hashes=sector_hashes,
        groups=group_objs,
        records=records,
        record_index=record_index,
        source_name=str(header.get("source_name", "")),
    )


def inspect_repair_data(repair_path: str) -> dict:
    """读取修复资料并返回概要（校验失败同样抛 RepairDataError）。"""
    rep = load_repair_data(repair_path)
    return {
        "repair_path": repair_path,
        "repair_size": os.path.getsize(repair_path),
        "source_name": rep.source_name,
        "file_size": rep.file_size,
        "sector_count": rep.sector_count,
        "group_count": len(rep.groups),
        "record_count": len(rep.records),
        "records": [{"id": r.record_id, "offset": r.offset, "length": r.length}
                    for r in rep.records],
    }


# ---------------------------------------------------------------- 受损档扫描


def _scan_damaged(raw: bytes, rep: RepairData):
    """比对受损档与修复资料中的区段哈希。

    返回 (sectors, damaged, extra_tail_bytes)：
    sectors 为 list[bytes|None]（完好的真实长度区段字节；坏的为 None），
    damaged 为 list[DamagedSector]。
    """
    extra_tail = 0
    if len(raw) > rep.file_size:
        extra_tail = len(raw) - rep.file_size
    sectors = []
    damaged = []
    for i in range(rep.sector_count):
        true_len = _sector_true_len(rep.file_size, i)
        start = i * SECTOR_SIZE
        chunk = raw[start:start + true_len] if start < len(raw) else b""
        if len(chunk) == true_len and _sha256_hex(chunk) == rep.sector_hashes[i]:
            sectors.append(chunk)
        else:
            sectors.append(None)
            kind = "missing" if start + true_len > len(raw) else "rewritten"
            damaged.append(DamagedSector(index=i, offset=start, kind=kind))
    return sectors, damaged, extra_tail


def _rebuild_sectors(sectors, damaged, rep: RepairData):
    """用分组 P/Q 重建坏区段；超出每组 2 个的可修复范围时抛 RecoveryError。

    成功时原地填充 sectors 中的 None，并保证每个重建区段通过 SHA-256 复核。
    """
    if not damaged:
        return
    by_group = {}
    for d in damaged:
        by_group.setdefault(_group_of(d.index), []).append(d)
    for gi, group_damaged in sorted(by_group.items()):
        if len(group_damaged) > 2:
            raise RecoveryError(
                "第 %d 校验组内有 %d 个受损区段（%s），超过可修复范围（每组 2 个）"
                % (gi, len(group_damaged),
                   "、".join("区段 %d@偏移 %d" % (d.index, d.offset)
                             for d in group_damaged)))
    for gi, group_damaged in sorted(by_group.items()):
        group = rep.groups[gi]
        good = {}
        for l in range(group.sector_count):
            idx = group.sector_start + l
            if sectors[idx] is not None:
                good[l] = _pad_sector(sectors[idx])
        bad_locals = sorted(d.index - group.sector_start
                            for d in group_damaged)
        rebuilt = _solve_group(group.p, group.q, good, bad_locals)
        for d in group_damaged:
            local = d.index - group.sector_start
            true_len = _sector_true_len(rep.file_size, d.index)
            restored = rebuilt[local][:true_len]
            if _sha256_hex(restored) != rep.sector_hashes[d.index]:
                raise RecoveryError(
                    "区段 %d（偏移 %d）重建后校验不符，损坏可能超出可修复范围"
                    % (d.index, d.offset))
            sectors[d.index] = restored


def _format_damaged(damaged) -> str:
    if not damaged:
        return "无"
    return "、".join(
        "区段 %d（原始偏移 %d / 0x%X，%s）"
        % (d.index, d.offset, d.offset,
           "字节被改写" if d.kind == "rewritten" else "文件截断缺失")
        for d in damaged)


# ---------------------------------------------------------------- 整档恢复


def recover_archive(damaged_path: str, repair_path: str, output_path: str,
                    log=print) -> RepairReport:
    """用修复资料把受损档恢复为与原档逐字节一致的新文件。

    自动识别受损区段并报告其原始偏移；超出可修复范围时抛 RecoveryError，
    目标路径上的已有文件保持不变。
    """
    _check_distinct_paths(damaged_path, repair_path, output_path)
    rep = load_repair_data(repair_path)  # 资料截断/校验不符在此诊断
    try:
        with open(damaged_path, "rb") as f:
            raw = f.read()
    except OSError as exc:
        raise RecoveryError("无法读取受损档 %s：%s" % (damaged_path, exc))

    sectors, damaged, extra_tail = _scan_damaged(raw, rep)
    if extra_tail:
        log("注意：受损档比原档多出 %d 字节尾部数据，将按原档长度 %d 恢复。"
            % (extra_tail, rep.file_size))
    if not damaged:
        log("未发现受损区段：受损档与原档逐字节一致，直接复制。")
    else:
        log("识别到 %d 个受损区段：%s"
            % (len(damaged), _format_damaged(damaged)))
        _rebuild_sectors(sectors, damaged, rep)
        log("已通过分组奇偶校验重建全部受损区段，并逐区段 SHA-256 复核一致。")

    _atomic_write(output_path, sectors)
    report = RepairReport(output_path=output_path, damaged_sectors=damaged,
                          extra_tail_bytes=extra_tail, verified=True)
    log("已交付 %s（%d 字节，与原档逐字节相同）。"
        % (output_path, rep.file_size))
    return report


# ---------------------------------------------------------------- 单记录取回


def extract_record(damaged_path: str, repair_path: str, record_id: str,
                   output_path: str, log=print) -> FetchReport:
    """按 WARC-Record-ID 取回一条记录的原 gzip 成员字节。

    成员字节完好时直接交付（即使它与坏记录同处一个区段）；受损但在可修复
    范围内时先重建再交付；无法完整取回时抛 RecoveryError 并指明记录与
    受影响范围，绝不交付已损坏的内容。
    """
    _check_distinct_paths(damaged_path, repair_path, output_path)
    rep = load_repair_data(repair_path)  # 资料截断/校验不符在此诊断
    entry = rep.record_index.get(record_id)
    if entry is None:
        raise RecoveryError(
            "修复资料中没有 WARC-Record-ID 为 %s 的记录（索引共 %d 条）"
            % (record_id, len(rep.records)))
    try:
        with open(damaged_path, "rb") as f:
            raw = f.read()
    except OSError as exc:
        raise RecoveryError("无法读取受损档 %s：%s" % (damaged_path, exc))

    byte_range = (entry.offset, entry.offset + entry.length)
    member = raw[byte_range[0]:byte_range[1]]
    if len(member) == entry.length and _sha256_hex(member) == entry.sha256:
        _atomic_write(output_path, [member])
        log("记录 %s 的成员字节完好，已直接取出（原档偏移 %d，%d 字节）。"
            % (record_id, entry.offset, entry.length))
        return FetchReport(output_path=output_path, record_id=record_id,
                           source="original", byte_range=byte_range)

    # 成员字节缺失或被改写：尝试按区段重建
    log("记录 %s 的成员字节不完整（原档范围 [%d, %d)），尝试用修复资料重建…"
        % (record_id, byte_range[0], byte_range[1]))
    sectors, damaged, _extra = _scan_damaged(raw, rep)
    first_sector = entry.offset // SECTOR_SIZE
    last_sector = (entry.offset + entry.length - 1) // SECTOR_SIZE
    involved = [d for d in damaged if first_sector <= d.index <= last_sector]
    try:
        _rebuild_sectors(sectors, damaged, rep)
    except RecoveryError as exc:
        raise RecoveryError(
            "记录 %s 无法完整取回：其字节跨越区段 %d–%d，其中受损区段为 %s；%s"
            % (record_id, first_sector, last_sector,
               "、".join("区段 %d@偏移 %d" % (d.index, d.offset)
                         for d in involved) or "无",
               exc))
    rebuilt = sorted(d.index for d in involved)
    pieces = []
    cursor = byte_range[0]
    while cursor < byte_range[1]:
        si = cursor // SECTOR_SIZE
        sec = sectors[si]
        assert sec is not None
        begin = cursor - si * SECTOR_SIZE
        take = min(len(sec) - begin, byte_range[1] - cursor)
        pieces.append(sec[begin:begin + take])
        cursor += take
    member = b"".join(pieces)
    if len(member) != entry.length or _sha256_hex(member) != entry.sha256:
        raise RecoveryError(
            "记录 %s 重建后校验不符（范围 [%d, %d)），拒绝交付损坏内容"
            % (record_id, byte_range[0], byte_range[1]))
    _atomic_write(output_path, [member])
    log("记录 %s 已经由修复资料重建并校验一致（重建区段：%s），已交付 %s。"
        % (record_id,
           "、".join("区段 %d" % i for i in rebuilt) or "无", output_path))
    return FetchReport(output_path=output_path, record_id=record_id,
                       source="reconstructed", byte_range=byte_range,
                       reconstructed_sectors=rebuilt)


# ---------------------------------------------------------------- 命令行


def _cmd_make(args) -> int:
    summary = generate_repair_data(args.archive, args.repair)
    print("修复资料已生成：%(repair_path)s（%(repair_size)d 字节）"
          "\n  原档 %(file_size)d 字节，%(sector_count)d 个区段，"
          "%(group_count)d 个校验组，%(record_count)d 条记录。" % summary)
    return 0


def _cmd_repair(args) -> int:
    recover_archive(args.damaged, args.repair, args.output)
    return 0


def _cmd_fetch(args) -> int:
    extract_record(args.damaged, args.repair, args.record_id, args.output)
    return 0


def _cmd_info(args) -> int:
    info = inspect_repair_data(args.repair)
    print("修复资料 %(repair_path)s（%(repair_size)d 字节，校验有效）"
          "\n  来源：%(source_name)s"
          "\n  原档 %(file_size)d 字节，%(sector_count)d 个区段，"
          "%(group_count)d 个校验组，%(record_count)d 条记录。" % info)
    for r in info["records"]:
        print("    %-44s 偏移 %12d  长度 %12d"
              % (r["id"], r["offset"], r["length"]))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="warcfix",
        description="WARC gzip 冷归档修复资料生成、整档恢复与单记录取回")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("make", help="从完好归档生成修复资料")
    p.add_argument("archive", help="完好的 WARC gzip 归档")
    p.add_argument("repair", help="修复资料输出路径")
    p.set_defaults(func=_cmd_make)

    p = sub.add_parser("repair", help="恢复整档（自动识别并修复受损区段）")
    p.add_argument("damaged", help="受损的归档")
    p.add_argument("repair", help="修复资料")
    p.add_argument("output", help="恢复输出路径")
    p.set_defaults(func=_cmd_repair)

    p = sub.add_parser("fetch", help="按 WARC-Record-ID 取回单条记录的 gzip 成员")
    p.add_argument("damaged", help="受损的归档")
    p.add_argument("repair", help="修复资料")
    p.add_argument("record_id", help="WARC-Record-ID，如 <urn:uuid:...>")
    p.add_argument("output", help="记录成员输出路径")
    p.set_defaults(func=_cmd_fetch)

    p = sub.add_parser("info", help="查看修复资料概要")
    p.add_argument("repair", help="修复资料")
    p.set_defaults(func=_cmd_info)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except WarcfixError as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
