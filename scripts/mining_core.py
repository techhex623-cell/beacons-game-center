"""Core Bitcoin proof-of-work primitives."""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class MiningJob:
    job_id: str
    prev_hash: str
    coinbase1: str
    coinbase2: str
    merkle_branches: tuple[str, ...]
    version: str
    bits: str
    ntime: str
    clean_jobs: bool = False


def double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def target_from_bits(bits: str) -> int:
    encoded = int(bits, 16)
    exponent = encoded >> 24
    mantissa = encoded & 0xFFFFFF
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def little_endian_uint32(value: str) -> bytes:
    return struct.pack("<I", int(value, 16))


def coinbase_tx(job: MiningJob, extranonce1: str, extranonce2: str) -> bytes:
    return bytes.fromhex(job.coinbase1 + extranonce1 + extranonce2 + job.coinbase2)


def merkle_root(job: MiningJob, extranonce1: str, extranonce2: str) -> bytes:
    current = double_sha256(coinbase_tx(job, extranonce1, extranonce2))[::-1]
    for branch_hex in job.merkle_branches:
        branch = bytes.fromhex(branch_hex)[::-1]
        current = double_sha256(current + branch)[::-1]
    return current[::-1]


def build_block_header(job: MiningJob, extranonce1: str, extranonce2: str, nonce: int) -> bytes:
    if not 0 <= nonce <= 0xFFFFFFFF:
        raise ValueError("nonce must fit in 32 bits")
    return b"".join(
        (
            little_endian_uint32(job.version),
            bytes.fromhex(job.prev_hash)[::-1],
            merkle_root(job, extranonce1, extranonce2),
            little_endian_uint32(job.ntime),
            little_endian_uint32(job.bits),
            struct.pack("<I", nonce),
        )
    )


def scan_headers(job: MiningJob, extranonce1: str, extranonce2: str,
                 start_nonce: int = 0, end_nonce: int = 0xFFFFFFFF):
    target = target_from_bits(job.bits)
    for nonce in range(start_nonce, end_nonce + 1):
        header = build_block_header(job, extranonce1, extranonce2, nonce)
        digest = double_sha256(header)
        if int.from_bytes(digest, "little") <= target:
            yield nonce, header
