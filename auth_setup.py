#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PC-Bridge v1.3.3 — 인증 토큰 1회 생성기.

256-bit 랜덤 토큰(secrets.token_urlsafe(32))을 만들어 화면에 한 번만 표시하고,
state/token.json 에는 SHA-256 해시와 생성/만료 시각만 저장한다 (원문은 절대 저장하지 않음).

사용법:
    python auth_setup.py                 # config.json 의 token_ttl_minutes 사용
    python auth_setup.py --ttl-minutes 120
    python auth_setup.py --base-dir C:\\PC-Bridge
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_ttl_minutes(base_dir) -> float:
    cfg_path = Path(base_dir) / "config.json"
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
        ttl = float(cfg.get("token_ttl_minutes", 60))
        return ttl if ttl > 0 else 60.0
    except Exception:
        return 60.0


def issue_token(base_dir, ttl_minutes=None, now=None):
    """Create a new token. Returns (plaintext_token, token_record).

    The record (hash only) is written atomically to <base_dir>/state/token.json.
    Any previous token file is replaced, which invalidates the old token at once.
    """
    base = Path(base_dir)
    state_dir = base / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    if ttl_minutes is None:
        ttl_minutes = load_ttl_minutes(base)
    ttl_minutes = float(ttl_minutes)
    if ttl_minutes <= 0:
        raise ValueError("ttl_minutes must be > 0")
    now_ts = time.time() if now is None else float(now)

    token = secrets.token_urlsafe(32)  # 256 bits of entropy
    expires_at = now_ts + ttl_minutes * 60.0
    record = {
        "version": 1,
        "token_id": secrets.token_hex(4),
        "hash_algorithm": "sha256",
        "token_hash": sha256_hex(token),
        "created_at": now_ts,
        "created_iso": _iso(now_ts),
        "expires_at": expires_at,
        "expires_iso": _iso(expires_at),
    }

    token_path = state_dir / "token.json"
    tmp_path = state_dir / f".token.json.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    tmp_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, token_path)
    return token, record


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="PC-Bridge v1.3.3 인증 토큰 생성 (해시만 저장)")
    parser.add_argument("--base-dir", default=None, help="state/token.json 기준 폴더 (기본: 이 파일 폴더)")
    parser.add_argument("--ttl-minutes", type=float, default=None,
                        help="토큰 유효기간(분). 기본은 config.json 의 token_ttl_minutes")
    args = parser.parse_args(argv)

    base_dir = Path(args.base_dir).resolve() if args.base_dir else Path(__file__).resolve().parent
    ttl = args.ttl_minutes if args.ttl_minutes is not None else load_ttl_minutes(base_dir)
    try:
        token, record = issue_token(base_dir, ttl)
    except (ValueError, OSError) as exc:
        print(f"[PC-Bridge] 토큰 생성 실패: {exc}")
        return 1

    print("=" * 64)
    print(" PC-Bridge v1.3.3 — 새 인증 토큰이 생성되었습니다 (지금 한 번만 표시)")
    print("=" * 64)
    print()
    print("   " + token)
    print()
    print("=" * 64)
    print("  ※ 이 토큰은 다시 표시되지 않습니다. 안전한 곳에 따로 적어 두세요.")
    print("  ※ 서버(state/token.json)에는 SHA-256 해시만 저장됩니다 (원문 미저장).")
    print(f"  ※ 유효기간: {float(ttl):g}분  (만료 UTC: {record['expires_iso']})")
    print("  ※ 만료 후 재발급: auth_setup.py 다시 실행 (기존 토큰 즉시 무효)")
    print("  ※ 즉시 파기: revoke.bat")
    print("=" * 64)
    return 0


if __name__ == "__main__":
    sys.exit(main())
