import json
import unittest
from unittest.mock import patch

import inspect_contract


class BytecodeTests(unittest.TestCase):
    def test_decode_empty_and_valid_bytecode(self):
        self.assertEqual(inspect_contract.decode_bytecode("0x"), b"")
        self.assertEqual(inspect_contract.decode_bytecode("0x60016000"), bytes.fromhex("60016000"))

    def test_decode_rejects_malformed_hex(self):
        for value in ("6001", "0x0", "0xzz"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inspect_contract.decode_bytecode(value)

    def test_storage_address_extracts_low_20_bytes(self):
        target = "12" * 20
        self.assertEqual(inspect_contract.storage_address("0x" + "00" * 12 + target), "0x" + target)

    def test_storage_address_rejects_oversized_or_invalid_values(self):
        for value in ("0x" + "1" * 65, "0xnot-hex"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inspect_contract.storage_address(value)

    def test_zero_storage_slot_is_not_an_implementation(self):
        self.assertIsNone(inspect_contract.storage_address("0x" + "00" * 32))

    def test_minimal_proxy_target(self):
        target = "ab" * 20
        code = "0x" + inspect_contract.MINIMAL_PROXY_PREFIX + target + inspect_contract.MINIMAL_PROXY_SUFFIX
        self.assertEqual(inspect_contract.detect_minimal_proxy(code), "0x" + target)

    def test_rpc_call_rejects_invalid_envelope(self):
        response = unittest.mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"jsonrpc": "1.0", "id": 1, "result": "0x1"}
        ).encode()
        with patch.object(inspect_contract.request, "urlopen", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "envelope"):
                inspect_contract.rpc_call("https://rpc.invalid", "eth_chainId", [], 2)

    def test_rpc_call_rejects_missing_result(self):
        response = unittest.mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"jsonrpc": "2.0", "id": 1}
        ).encode()
        with patch.object(inspect_contract.request, "urlopen", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "missing result"):
                inspect_contract.rpc_call("https://rpc.invalid", "eth_chainId", [], 2)

    def test_rpc_call_rejects_nonpositive_timeout(self):
        with self.assertRaisesRegex(ValueError, "timeout"):
            inspect_contract.rpc_call("https://rpc.invalid", "eth_chainId", [], 0)


if __name__ == "__main__":
    unittest.main()
