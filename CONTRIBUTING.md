# Contributing

Thanks for helping improve EVMContractInspector.

## Before opening a change

- Open an issue for substantial behavior changes so the expected behavior can be discussed first.
- Keep inspection read-only. Do not add transaction signing, contract writes, wallet connection, or private-key collection without an explicit project-level design review.
- Treat RPC responses and contract metadata as untrusted input.
- Add regression tests for malformed JSON-RPC envelopes, invalid quantities, unexpected bytecode, and provider failures when relevant.
- Keep proxy detection explicitly heuristic; do not describe it as a complete security audit.

## Local checks

Use Python 3.11 or newer:

```bash
python -m unittest discover -s tests -v
python -m py_compile inspect_contract.py
```

If a change affects documented command-line behavior, update the README and include a copy-pasteable example.

## Pull requests

Describe the problem, the behavioral change, tests executed, and any known limitations. Never include API keys, RPC credentials, private keys, wallet seed phrases, or real user data in commits, issues, or test fixtures.

## Security reports

Do not publish exploitable vulnerabilities or secrets in a public issue. Follow [SECURITY.md](SECURITY.md).
