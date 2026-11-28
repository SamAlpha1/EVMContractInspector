# EVM Contract Inspector

A read-only command-line inspector for EVM addresses and smart contracts.

It checks whether an address has bytecode, reports bytecode size and SHA-256 fingerprint, and looks for common proxy patterns including EIP-1967 implementation storage and EIP-1167 minimal proxies.

## Features

- Contract vs EOA detection
- Runtime bytecode size
- SHA-256 bytecode fingerprint
- EIP-1967 implementation-slot inspection
- EIP-1167 minimal-proxy target detection
- Latest chain block height
- Human-readable or JSON output
- No wallet or private key required
- Standard-library only

## Requirements

- Python 3.10+

## Quick start

```bash
git clone https://github.com/SamAlpha1/EVMContractInspector.git
cd EVMContractInspector
python inspect_contract.py --rpc https://ethereum-rpc.publicnode.com --address 0xCONTRACT_ADDRESS
```

JSON output:

```bash
python inspect_contract.py --rpc https://ethereum-rpc.publicnode.com --address 0xCONTRACT_ADDRESS --json
```

Or set an RPC endpoint in the environment:

```bash
cp .env.example .env
export RPC_URL="https://ethereum-rpc.publicnode.com"
python inspect_contract.py --address 0xCONTRACT_ADDRESS
```


## Pin and verify runtime bytecode

When you already have a trusted runtime-bytecode fingerprint, require the inspected contract to match it:

```bash
python inspect_contract.py \
  --rpc https://ethereum-rpc.publicnode.com \
  --address 0xCONTRACT_ADDRESS \
  --expected-code-sha256 YOUR_64_CHARACTER_SHA256 \
  --json
```

The expected digest is validated before any RPC request. The report includes `expected_bytecode_sha256` and `bytecode_hash_match`; a mismatch returns exit code `5` (a normal inspection returns `0`). This is an integrity comparison against a digest you supply, not proof that the supplied digest is trustworthy or that the contract is safe.

## Validation

The RPC client validates JSON-RPC response envelopes and rejects malformed bytecode or storage-slot data instead of treating malformed responses as valid inspection results. The test suite runs on Python 3.11, 3.12, and 3.13.

## Important

Proxy detection is heuristic and read-only. A positive result indicates a common proxy pattern or populated implementation slot; it is not a full security audit.

---

## More from SamAlpha1

Before running unfamiliar GitHub or Web3 code, scan the account and its public repositories with **[GitHub Trust Auditor](https://samalpha1.github.io/GitHubTrustAuditor/)**.

Maintained by **[SamAlpha1](https://github.com/SamAlpha1)** · Follow **[@samalpha_ on X](https://x.com/samalpha_)**
