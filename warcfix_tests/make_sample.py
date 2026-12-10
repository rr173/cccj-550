#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成测试用 WARC 1.1 gzip 样本：每个 gzip 成员恰好一条记录，记录 ID 唯一，
主体为难以压缩的随机字节（模拟响应正文），压缩后总量可指定。"""

import os
import random
import sys
import zlib

SECTOR = 1 << 20


def _uuid_like(i: int) -> str:
    return "urn:uuid:00000000-0000-4000-8000-%012d" % i


def build_sample(path: str, num_records: int = 32,
                 target_size: int = 128 * SECTOR + 513 * 1024,
                 seed: int = 20261210) -> list:
    """生成样本并返回 [(record_id, offset, length), ...]。"""
    rng = random.Random(seed)
    overhead = 320  # 每成员 gzip 头尾 + WARC 头的大致开销
    body_len = (target_size - num_records * overhead) // num_records
    ids = []
    offset = 0
    with open(path, "wb") as f:
        for i in range(num_records):
            rid = "<%s>" % _uuid_like(i)
            body = rng.randbytes(body_len)
            header = (
                "WARC/1.1\r\n"
                "WARC-Type: response\r\n"
                "WARC-Record-ID: %s\r\n"
                "WARC-Date: 2026-01-01T00:00:00Z\r\n"
                "WARC-Target-URI: http://example.org/resource/%06d\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Content-Length: %d\r\n"
                "\r\n"
                % (rid, i, len(body))
            ).encode("ascii")
            payload = header + body + b"\r\n\r\n"
            comp = zlib.compressobj(6, zlib.DEFLATED, 31)
            member = comp.compress(payload) + comp.flush()
            f.write(member)
            ids.append((rid, offset, len(member)))
            offset += len(member)
    return ids


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "sample.warc.gz"
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 32
    size = int(sys.argv[3]) if len(sys.argv) > 3 else 128 * SECTOR + 513 * 1024
    recs = build_sample(out, n, size)
    print("生成 %s：%d 条记录，%d 字节" % (out, n, os.path.getsize(out)))
