#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""warcfix 测试套件。默认跑快速规模（约 10 MiB 样本），--full 追加 128 MiB
全量集成测试（校验 10 MiB 修复资料上限）。"""

import gzip
import hashlib
import os
import random
import shutil
import sys
import zlib

sys.path.insert(0, "/workspace/warcfix")
sys.path.insert(0, "/workspace/warcfix_tests")

import warcfix
from warcfix import (ArchiveFormatError, RecoveryError, RepairDataError,
                     SECTOR_SIZE, extract_record, generate_repair_data,
                     inspect_repair_data, load_repair_data, recover_archive)
from make_sample import build_sample

WORK = "/workspace/work"
SECTOR = SECTOR_SIZE


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def rewrite_sectors(path, indices, filler="random"):
    """把指定区段改写为垃圾字节（filler='random'）或合法 gzip 数据（'gzip'）。"""
    size = os.path.getsize(path)
    with open(path, "r+b") as f:
        for idx in indices:
            start = idx * SECTOR
            n = min(SECTOR, size - start)
            if filler == "random":
                blob = random.Random(999 + idx).randbytes(n)
            else:  # 一段完全合法的 gzip 数据，用来模拟"仍能解压"的改写
                payload = zlib.compress(b"forged-sector-%d " % idx * 40000, 9)
                blob = (payload * (n // len(payload) + 1))[:n]
            f.seek(start)
            f.write(blob)


def rewrite_range(path, offset, length):
    """只改写文件中间 [offset, offset+length) 的字节。"""
    with open(path, "r+b") as f:
        f.seek(offset)
        f.write(random.Random(offset).randbytes(length))


def truncate_file(path, new_size):
    with open(path, "r+b") as f:
        f.truncate(new_size)


def member_bytes(pristine_path, entry):
    with open(pristine_path, "rb") as f:
        f.seek(entry.offset)
        return f.read(entry.length)


class Ctx:
    """单个测试的独立工作目录。"""

    def __init__(self, name):
        self.dir = os.path.join(WORK, name)
        shutil.rmtree(self.dir, ignore_errors=True)
        os.makedirs(self.dir)

    def p(self, *parts):
        return os.path.join(self.dir, *parts)


def quiet(*_args):
    pass


# ---------------------------------------------------------------- 单元：GF 数学


def test_gf_math(_ctx):
    for a in range(1, 256):
        assert warcfix._gf_mul(a, warcfix._gf_inv(a)) == 1
    rng = random.Random(7)
    for trial in range(6):
        n = rng.randint(2, 20)
        sectors = [rng.randbytes(SECTOR) for _ in range(n)]
        p, q = warcfix._compute_group_parity(sectors)
        # 擦除 1 个
        victim = rng.randrange(n)
        good = {i: s for i, s in enumerate(sectors) if i != victim}
        got = warcfix._solve_group(p, q, good, [victim])
        assert got[victim] == sectors[victim]
        # 擦除 2 个
        i, j = sorted(rng.sample(range(n), 2))
        good = {k: s for k, s in enumerate(sectors) if k not in (i, j)}
        got = warcfix._solve_group(p, q, good, [i, j])
        assert got[i] == sectors[i] and got[j] == sectors[j]


# ---------------------------------------------------------------- 生成期拒绝


def test_make_refuses_missing_trailer(ctx):
    src = ctx.p("ok.warc.gz")
    build_sample(src, num_records=6, target_size=3 * SECTOR)
    data = open(src, "rb").read()
    bad = ctx.p("bad.warc.gz")
    open(bad, "wb").write(data[:-8])  # 去掉最后一个成员的 CRC/ISIZE 校验尾
    try:
        generate_repair_data(bad, ctx.p("x.wfx"))
    except ArchiveFormatError as e:
        assert "校验尾" in str(e) or "不完整" in str(e), str(e)
    else:
        raise AssertionError("缺少校验尾应当拒绝生成")
    assert not os.path.exists(ctx.p("x.wfx"))


def test_make_refuses_overlong_content_length(ctx):
    # 手工构造：Content-Length 声明越过成员终点
    payload = (b"WARC/1.1\r\nWARC-Record-ID: <urn:uuid:x>\r\n"
               b"Content-Length: 100\r\n\r\nshort\r\n\r\n")
    comp = zlib.compressobj(6, zlib.DEFLATED, 31)
    member = comp.compress(payload) + comp.flush()
    bad = ctx.p("bad2.warc.gz")
    open(bad, "wb").write(member)
    try:
        generate_repair_data(bad, ctx.p("x.wfx"))
    except ArchiveFormatError as e:
        assert "越过成员终点" in str(e), str(e)
    else:
        raise AssertionError("Content-Length 越界应当拒绝生成")


def test_make_refuses_trailing_garbage_and_bad_crc(ctx):
    src = ctx.p("ok.warc.gz")
    build_sample(src, num_records=4, target_size=2 * SECTOR)
    data = open(src, "rb").read()
    junk = ctx.p("junk.warc.gz")
    open(junk, "wb").write(data + b"\x00" * 16)
    try:
        generate_repair_data(junk, ctx.p("x.wfx"))
    except ArchiveFormatError:
        pass
    else:
        raise AssertionError("尾部垃圾应当拒绝生成")
    # 改写最后一个成员倒数第 9 字节（CRC 前一字节）→ CRC 校验失败
    corrupt = bytearray(data)
    corrupt[-9] ^= 0xFF
    badcrc = ctx.p("badcrc.warc.gz")
    open(badcrc, "wb").write(bytes(corrupt))
    try:
        generate_repair_data(badcrc, ctx.p("y.wfx"))
    except ArchiveFormatError as e:
        assert "校验" in str(e) or "解压" in str(e), str(e)
    else:
        raise AssertionError("CRC 损坏应当拒绝生成")


def test_make_refuses_duplicate_ids(ctx):
    comp = zlib.compressobj(6, zlib.DEFLATED, 31)
    payload = (b"WARC/1.1\r\nWARC-Record-ID: <urn:uuid:dup>\r\n"
               b"Content-Length: 4\r\n\r\naaaa\r\n\r\n")
    m1 = comp.compress(payload) + comp.flush()
    comp = zlib.compressobj(6, zlib.DEFLATED, 31)
    m2 = comp.compress(payload) + comp.flush()
    dup = ctx.p("dup.warc.gz")
    open(dup, "wb").write(m1 + m2)
    try:
        generate_repair_data(dup, ctx.p("x.wfx"))
    except ArchiveFormatError as e:
        assert "重复" in str(e), str(e)
    else:
        raise AssertionError("重复记录 ID 应当拒绝生成")


# ---------------------------------------------------------------- 整档恢复


def _make_pair(ctx, num_records=12, size=6 * SECTOR + 300 * 1024):
    src = ctx.p("orig.warc.gz")
    build_sample(src, num_records=num_records, target_size=size)
    rep = ctx.p("repair.wfx")
    summary = generate_repair_data(src, rep)
    return src, rep, summary


def test_repair_two_sectors_rewritten(ctx):
    src, rep, _ = _make_pair(ctx)
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    rewrite_sectors(damaged, [1, 4])
    out = ctx.p("restored.warc.gz")
    report = recover_archive(damaged, rep, out, log=quiet)
    assert sha256_file(out) == sha256_file(src)
    assert [d.offset for d in report.damaged_sectors] == [SECTOR, 4 * SECTOR]
    assert all(d.kind == "rewritten" for d in report.damaged_sectors)


def test_repair_silent_corruption(ctx):
    src, rep, _ = _make_pair(ctx)
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    rewrite_sectors(damaged, [2, 5], filler="gzip")  # 改写后仍是合法 gzip 字节
    out = ctx.p("restored.warc.gz")
    recover_archive(damaged, rep, out, log=quiet)
    assert sha256_file(out) == sha256_file(src)


def test_repair_truncation_two_sectors(ctx):
    src, rep, _ = _make_pair(ctx)
    size = os.path.getsize(src)
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    truncate_file(damaged, size - SECTOR - 100 * 1024)  # 波及最后两个区段
    out = ctx.p("restored.warc.gz")
    report = recover_archive(damaged, rep, out, log=quiet)
    assert sha256_file(out) == sha256_file(src)
    assert all(d.kind == "missing" for d in report.damaged_sectors)
    assert len(report.damaged_sectors) == 2


def test_repair_truncation_one_sector_and_extra_tail(ctx):
    src, rep, _ = _make_pair(ctx)
    size = os.path.getsize(src)
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    truncate_file(damaged, size - 50 * 1024)  # 只波及最后一个区段
    out = ctx.p("restored.warc.gz")
    report = recover_archive(damaged, rep, out, log=quiet)
    assert sha256_file(out) == sha256_file(src)
    assert len(report.damaged_sectors) == 1
    # 反向：受损档尾部多出字节
    damaged2 = ctx.p("damaged2.warc.gz")
    shutil.copy(src, damaged2)
    with open(damaged2, "ab") as f:
        f.write(b"\x00" * 12345)
    out2 = ctx.p("restored2.warc.gz")
    report2 = recover_archive(damaged2, rep, out2, log=quiet)
    assert sha256_file(out2) == sha256_file(src)
    assert report2.extra_tail_bytes == 12345


def test_repair_no_damage(ctx):
    src, rep, _ = _make_pair(ctx)
    out = ctx.p("restored.warc.gz")
    report = recover_archive(src, rep, out, log=quiet)
    assert sha256_file(out) == sha256_file(src)
    assert report.damaged_sectors == []


def test_repair_beyond_range_preserves_output_then_succeeds(ctx):
    src, rep, _ = _make_pair(ctx)
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    rewrite_sectors(damaged, [0, 2, 4])  # 3 个区段，超出可修复范围
    out = ctx.p("restored.warc.gz")
    open(out, "wb").write(b"SENTINEL")  # 目标路径已有文件
    try:
        recover_archive(damaged, rep, out, log=quiet)
    except RecoveryError as e:
        msg = str(e)
        for idx in (0, 2, 4):
            assert str(idx * SECTOR) in msg, msg
    else:
        raise AssertionError("3 个坏区段应当报不可修复")
    assert open(out, "rb").read() == b"SENTINEL"  # 已有文件未被破坏
    # 同一进程继续接受合法操作：修好输入后重试成功
    shutil.copy(src, damaged)
    rewrite_sectors(damaged, [0, 2])
    recover_archive(damaged, rep, out, log=quiet)
    assert sha256_file(out) == sha256_file(src)


# ---------------------------------------------------------------- 单记录取回


def test_fetch_intact_despite_unrepairable_file(ctx):
    src, rep, _ = _make_pair(ctx)
    rep_data = load_repair_data(rep)
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    rewrite_sectors(damaged, [0, 1, 2])  # 整档已不可修复
    # 找一条完全落在坏区段之外的记录
    victim = None
    for entry in rep_data.records:
        first = entry.offset // SECTOR
        last = (entry.offset + entry.length - 1) // SECTOR
        if all(s not in (0, 1, 2) for s in range(first, last + 1)):
            victim = entry
            break
    assert victim is not None
    out = ctx.p("record.gz")
    report = extract_record(damaged, rep, victim.record_id, out, log=quiet)
    assert report.source == "original"
    got = open(out, "rb").read()
    assert got == member_bytes(src, victim)
    payload = gzip.decompress(got)  # 交付物可独立解压
    assert payload.startswith(b"WARC/1.1\r\n")
    assert victim.record_id.encode() in payload


def test_fetch_record_sharing_sector_with_corruption(ctx):
    src, rep, _ = _make_pair(ctx)
    rep_data = load_repair_data(rep)
    # 找相邻两条记录 A、B，使 A 的结尾与 B 的开头落在同一区段
    pair = None
    for a, b in zip(rep_data.records, rep_data.records[1:]):
        if (a.offset + a.length - 1) // SECTOR == b.offset // SECTOR:
            pair = (a, b)
            break
    assert pair is not None, "样本中应存在同区段的相邻记录"
    a, b = pair
    shared_sector = b.offset // SECTOR
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    # 只改写共享区段中属于 A 的字节，B 在该区段的字节保持完好
    rewrite_range(damaged, shared_sector * SECTOR,
                  a.offset + a.length - shared_sector * SECTOR)
    # 再彻底改写另外两个区段（避开 B 的字节范围），使整档不可修复
    b_first = b.offset // SECTOR
    b_last = (b.offset + b.length - 1) // SECTOR
    n_sectors = (os.path.getsize(src) + SECTOR - 1) // SECTOR
    others = [i for i in range(n_sectors)
              if not (b_first <= i <= b_last)][:2]
    assert len(others) == 2
    rewrite_sectors(damaged, others)
    out = ctx.p("record.gz")
    report = extract_record(damaged, rep, b.record_id, out, log=quiet)
    assert report.source == "original"
    assert open(out, "rb").read() == member_bytes(src, b)
    gzip.decompress(open(out, "rb").read())


def test_fetch_reconstructs_damaged_record(ctx):
    src, rep, _ = _make_pair(ctx)
    rep_data = load_repair_data(rep)
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    target = rep_data.records[5]
    first = target.offset // SECTOR
    last = (target.offset + target.length - 1) // SECTOR
    bad = sorted({first, last})
    assert len(bad) <= 2
    rewrite_sectors(damaged, bad)
    out = ctx.p("record.gz")
    report = extract_record(damaged, rep, target.record_id, out, log=quiet)
    assert report.source == "reconstructed"
    assert open(out, "rb").read() == member_bytes(src, target)


def test_fetch_unrecoverable_record_errors_and_preserves(ctx):
    src, rep, _ = _make_pair(ctx)
    rep_data = load_repair_data(rep)
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    target = rep_data.records[3]
    first = target.offset // SECTOR
    # 让目标记录所在区段连同另外两个区段一起坏掉（超出可修复范围）
    bad = sorted({first, (first + 1) % 6, (first + 2) % 6})
    rewrite_sectors(damaged, bad)
    out = ctx.p("record.gz")
    open(out, "wb").write(b"SENTINEL")
    try:
        extract_record(damaged, rep, target.record_id, out, log=quiet)
    except RecoveryError as e:
        assert target.record_id in str(e), str(e)
    else:
        raise AssertionError("目标记录不可恢复时应当报错")
    assert open(out, "rb").read() == b"SENTINEL"
    assert not os.path.exists(ctx.p("record.gz.tmp"))


def test_fetch_unknown_id(ctx):
    src, rep, _ = _make_pair(ctx)
    try:
        extract_record(src, rep, "<urn:uuid:no-such>", ctx.p("x.gz"), log=quiet)
    except RecoveryError as e:
        assert "no-such" in str(e)
    else:
        raise AssertionError("未知记录 ID 应当报错")


def test_fetch_record_lost_by_truncation(ctx):
    src, rep, _ = _make_pair(ctx)
    rep_data = load_repair_data(rep)
    size = os.path.getsize(src)
    damaged = ctx.p("damaged.warc.gz")
    shutil.copy(src, damaged)
    truncate_file(damaged, size - 3 * SECTOR)  # 截掉 3 个区段，超出整组可修复范围
    last_record = rep_data.records[-1]
    try:
        extract_record(damaged, rep, last_record.record_id, ctx.p("x.gz"),
                       log=quiet)
    except RecoveryError as e:
        assert last_record.record_id in str(e), str(e)
    else:
        raise AssertionError("被截掉的记录应当报不可恢复")
    assert not os.path.exists(ctx.p("x.gz"))
    # 但截断点之前的完好记录仍可取回
    safe = rep_data.records[0]
    out = ctx.p("safe.gz")
    extract_record(damaged, rep, safe.record_id, out, log=quiet)
    assert open(out, "rb").read() == member_bytes(src, safe)


# ---------------------------------------------------------------- 修复资料自身损坏


def test_repair_data_truncated(ctx):
    src, rep, _ = _make_pair(ctx)
    data = open(rep, "rb").read()
    for cut in (len(data) - 10, len(data) // 2, 40):
        bad = ctx.p("cut-%d.wfx" % cut)
        open(bad, "wb").write(data[:cut])
        for fn in (lambda: recover_archive(src, bad, ctx.p("o1"), log=quiet),
                   lambda: extract_record(src, bad, "x", ctx.p("o2"), log=quiet)):
            try:
                fn()
            except RepairDataError as e:
                assert "截断" in str(e), str(e)
            else:
                raise AssertionError("修复资料被截断应当诊断报错")


def test_repair_data_corrupted(ctx):
    src, rep, _ = _make_pair(ctx)
    data = bytearray(open(rep, "rb").read())
    for pos in (5, 100, len(data) // 2, len(data) - 40):  # 魔数/头部/校验块/尾部
        corrupt = bytearray(data)
        corrupt[pos] ^= 0x01
        bad = ctx.p("corrupt-%d.wfx" % pos)
        open(bad, "wb").write(bytes(corrupt))
        for fn in (lambda: recover_archive(src, bad, ctx.p("o1"), log=quiet),
                   lambda: extract_record(src, bad, "x", ctx.p("o2"), log=quiet)):
            try:
                fn()
            except RepairDataError:
                pass
            else:
                raise AssertionError("修复资料被篡改应当诊断报错（位置 %d）" % pos)


def test_info(ctx):
    src, rep, summary = _make_pair(ctx)
    info = inspect_repair_data(rep)
    assert info["record_count"] == summary["record_count"] == 12
    assert info["sector_count"] == summary["sector_count"]
    assert len(info["records"]) == 12


# ---------------------------------------------------------------- 全量集成


def test_full_scale(ctx):
    src = ctx.p("full.warc.gz")
    build_sample(src, num_records=32, target_size=128 * SECTOR + 513 * 1024)
    size = os.path.getsize(src)
    assert 128 * SECTOR <= size <= 129 * SECTOR + SECTOR, size
    rep = ctx.p("full.wfx")
    summary = generate_repair_data(src, rep)
    repair_size = os.path.getsize(rep)
    assert repair_size <= 10 * 1024 * 1024, \
        "修复资料 %d 字节超过 10 MiB 上限" % repair_size
    print("    [全量] 原档 %.1f MiB，修复资料 %.2f MiB，%d 条记录"
          % (size / 2**20, repair_size / 2**20, summary["record_count"]))

    # 两个区段分别落在不同校验组
    damaged = ctx.p("full-damaged.warc.gz")
    shutil.copy(src, damaged)
    rewrite_sectors(damaged, [7, 128])
    out = ctx.p("full-restored.warc.gz")
    report = recover_archive(damaged, rep, out, log=quiet)
    assert sha256_file(out) == sha256_file(src)
    assert [d.index for d in report.damaged_sectors] == [7, 128]

    # 末尾截断波及最后两个区段
    damaged2 = ctx.p("full-damaged2.warc.gz")
    shutil.copy(src, damaged2)
    truncate_file(damaged2, size - SECTOR - 200 * 1024)
    out2 = ctx.p("full-restored2.warc.gz")
    recover_archive(damaged2, rep, out2, log=quiet)
    assert sha256_file(out2) == sha256_file(src)

    # 整档不可修复时仍能取回完好记录
    damaged3 = ctx.p("full-damaged3.warc.gz")
    shutil.copy(src, damaged3)
    rewrite_sectors(damaged3, [10, 11, 12])
    rep_data = load_repair_data(rep)
    victim = next(e for e in rep_data.records
                  if e.offset // SECTOR > 12)
    out3 = ctx.p("full-record.gz")
    extract_record(damaged3, rep, victim.record_id, out3, log=quiet)
    assert open(out3, "rb").read() == member_bytes(src, victim)


# ---------------------------------------------------------------- 运行器


def main():
    full = "--full" in sys.argv
    tests = [
        test_gf_math,
        test_make_refuses_missing_trailer,
        test_make_refuses_overlong_content_length,
        test_make_refuses_trailing_garbage_and_bad_crc,
        test_make_refuses_duplicate_ids,
        test_repair_two_sectors_rewritten,
        test_repair_silent_corruption,
        test_repair_truncation_two_sectors,
        test_repair_truncation_one_sector_and_extra_tail,
        test_repair_no_damage,
        test_repair_beyond_range_preserves_output_then_succeeds,
        test_fetch_intact_despite_unrepairable_file,
        test_fetch_record_sharing_sector_with_corruption,
        test_fetch_reconstructs_damaged_record,
        test_fetch_unrecoverable_record_errors_and_preserves,
        test_fetch_unknown_id,
        test_fetch_record_lost_by_truncation,
        test_repair_data_truncated,
        test_repair_data_corrupted,
        test_info,
    ]
    if full:
        tests.append(test_full_scale)
    os.makedirs(WORK, exist_ok=True)
    failures = 0
    for fn in tests:
        ctx = Ctx(fn.__name__)
        try:
            fn(ctx)
        except Exception as exc:
            failures += 1
            import traceback
            print("FAIL %s: %s" % (fn.__name__, exc))
            traceback.print_exc()
        else:
            print("PASS %s" % fn.__name__)
    print("=" * 60)
    print("%d 项通过，%d 项失败" % (len(tests) - failures, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
