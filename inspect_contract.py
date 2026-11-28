#!/usr/bin/env python3
"""Read-only EVM contract and proxy inspector."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
from typing import Any
from urllib import parse, request

MAX_RESPONSE_BYTES = 1_048_576

ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
EIP1967_IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
MINIMAL_PROXY_PREFIX = "363d3d373d3d3d363d73"
MINIMAL_PROXY_SUFFIX = "5af43d82803e903d91602b57fd5bf3"


def rpc_call(url: str, method: str, params: list[Any], timeout: float) -> Any:
    if not isinstance(url, str) or not url or any(char.isspace() for char in url):
        raise ValueError("RPC URL must not be empty or contain whitespace")
    parsed_url = parse.urlsplit(url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
        raise ValueError("RPC URL must be an absolute HTTP(S) URL with a hostname")
    if parsed_url.username is not None or parsed_url.password is not None:
        raise ValueError("RPC URL must not embed credentials; use a provider URL without userinfo")
    if parsed_url.fragment:
        raise ValueError("RPC URL must not contain a fragment")
    try:
        port = parsed_url.port
    except ValueError as exc:
        raise ValueError("RPC URL contains an invalid port") from exc
    if port == 0:
        raise ValueError("RPC URL port must be between 1 and 65535")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite number greater than zero")
    if not isinstance(method, str) or not method or not isinstance(params, list):
        raise ValueError("JSON-RPC method and params are invalid")
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = request.Request(url, data=payload, headers={"Content-Type": "application/json", "User-Agent": "EVMContractInspector/1.0"})
    with request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise RuntimeError("RPC response exceeds the 1 MiB safety limit")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("RPC endpoint returned invalid JSON") from exc
    if (
        not isinstance(body, dict)
        or body.get("jsonrpc") != "2.0"
        or type(body.get("id")) is not int
        or body.get("id") != 1
    ):
        raise RuntimeError("Invalid JSON-RPC response envelope")
    if body.get("error") is not None:
        error = body["error"]
        if not isinstance(error, dict) or isinstance(error.get("code"), bool) or not isinstance(error.get("code"), int) or not isinstance(error.get("message"), str):
            raise RuntimeError("Invalid JSON-RPC error object")
        safe_message = " ".join(error["message"].split())[:512] or "unspecified RPC error"
        raise RuntimeError(f"JSON-RPC error {error['code']}: {safe_message}")
    if "result" not in body:
        raise RuntimeError("JSON-RPC response is missing result")
    return body["result"]


def decode_bytecode(value: str) -> bytes:
    """Decode RPC bytecode while rejecting malformed hexadecimal data."""
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("eth_getCode must return a 0x-prefixed hex string")
    raw = value[2:]
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})*", raw) is None:
        raise ValueError("eth_getCode returned malformed hexadecimal bytecode")
    try:
        return bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError("eth_getCode returned non-hexadecimal bytecode") from exc


def parse_quantity(value: Any, field: str) -> int:
    """Parse a JSON-RPC QUANTITY without accepting malformed or non-string data."""
    if not isinstance(value, str) or re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", value) is None:
        raise ValueError(f"{field} must be a valid 0x-prefixed JSON-RPC quantity")
    return int(value[2:], 16)


def storage_address(value: str | None) -> str | None:
    if value in (None, "0x", "0x0"):
        return None
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", value):
        raise ValueError("storage slot must be a 0x-prefixed value of at most 32 bytes")
    raw = value[2:].rjust(64, "0")
    address = raw[-40:]
    if int(address, 16) == 0:
        return None
    return "0x" + address


def detect_minimal_proxy(code_hex: str) -> str | None:
    raw = code_hex[2:].lower() if code_hex.startswith("0x") else code_hex.lower()
    idx = raw.find(MINIMAL_PROXY_PREFIX)
    if idx < 0:
        return None
    start = idx + len(MINIMAL_PROXY_PREFIX)
    target = raw[start : start + 40]
    suffix = raw[start + 40 : start + 40 + len(MINIMAL_PROXY_SUFFIX)]
    if len(target) == 40 and suffix == MINIMAL_PROXY_SUFFIX:
        return "0x" + target
    return None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Inspect EVM bytecode and common proxy patterns.")
    parser.add_argument("--rpc", default=os.getenv("RPC_URL"), help="EVM JSON-RPC URL or set RPC_URL.")
    parser.add_argument("--address", required=True, help="EVM address to inspect.")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--expected-code-sha256", help="Require the runtime bytecode SHA-256 to match this 64-character hex digest.")
    parser.add_argument("--json", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.rpc:
        raise SystemExit("Provide --rpc or set RPC_URL.")
    if not ADDRESS_RE.fullmatch(args.address):
        raise SystemExit("Invalid EVM address. Expected 0x followed by 40 hex characters.")

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise SystemExit("--timeout must be a finite number greater than zero.")
    expected_hash = getattr(args, "expected_code_sha256", None)
    if expected_hash is not None and re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash) is None:
        raise SystemExit("--expected-code-sha256 must be exactly 64 hexadecimal characters.")
    code = rpc_call(args.rpc, "eth_getCode", [args.address, "latest"], args.timeout)
    code_bytes = decode_bytecode(code)
    block_number = parse_quantity(rpc_call(args.rpc, "eth_blockNumber", [], args.timeout), "eth_blockNumber")
    chain_id = parse_quantity(rpc_call(args.rpc, "eth_chainId", [], args.timeout), "eth_chainId")
    has_code = bool(code_bytes)

    impl_storage = None
    if has_code:
        impl_storage = storage_address(
            rpc_call(args.rpc, "eth_getStorageAt", [args.address, EIP1967_IMPLEMENTATION_SLOT, "latest"], args.timeout)
        )

    minimal_target = detect_minimal_proxy(code) if has_code else None
    actual_hash = hashlib.sha256(code_bytes).hexdigest() if has_code else None
    hash_matches = None if expected_hash is None else actual_hash == expected_hash.lower()
    report = {
        "address": args.address,
        "chain_id": chain_id,
        "latest_block": block_number,
        "has_code": has_code,
        "address_type": "contract" if has_code else "eoa_or_empty",
        "bytecode_bytes": len(code_bytes),
        "bytecode_sha256": actual_hash,
        "expected_bytecode_sha256": expected_hash.lower() if expected_hash else None,
        "bytecode_hash_match": hash_matches,
        "eip1967_implementation": impl_storage,
        "eip1167_minimal_proxy_target": minimal_target,
        "proxy_hint": bool(impl_storage or minimal_target),
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for key, value in report.items():
            print(f"{key}: {value}")
    return 5 if hash_matches is False else 0


if __name__ == "__main__":
    raise SystemExit(main())
