import json
import unittest
from unittest.mock import patch

import inspect_contract


class BytecodeTests(unittest.TestCase):

    def test_rpc_error_omits_untrusted_data_and_bounds_message(self):
        import json
        from unittest.mock import MagicMock, patch
        import inspect_contract as target

        secret_payload = "PRIVATE_RPC_DIAGNOSTIC_" + ("x" * 2000)
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": -32000, "message": "  " + ("failure " * 100), "data": secret_payload},
        }).encode()
        with patch.object(target.request, "urlopen", return_value=response):
            with self.assertRaises(RuntimeError) as caught:
                target.rpc_call("https://rpc.invalid", "eth_chainId", [], 2)

        message = str(caught.exception)
        self.assertIn("JSON-RPC error -32000:", message)
        self.assertNotIn(secret_payload, message)
        self.assertLessEqual(len(message.split(": ", 1)[1]), 512)

    def test_decode_empty_and_valid_bytecode(self):
        self.assertEqual(inspect_contract.decode_bytecode("0x"), b"")
        self.assertEqual(inspect_contract.decode_bytecode("0x60016000"), bytes.fromhex("60016000"))

    def test_decode_rejects_malformed_hex(self):
        for value in ("6001", "0x0", "0xzz", "0x60 01"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                inspect_contract.decode_bytecode(value)

    def test_main_rejects_nonfinite_timeout_before_rpc(self):
        from argparse import Namespace
        for timeout in (float("nan"), float("inf"), 0):
            args = Namespace(rpc="https://rpc.invalid", address="0x" + "1" * 40,
                             timeout=timeout, json=True)
            with self.subTest(timeout=timeout), patch.object(
                inspect_contract, "parse_args", return_value=args
            ):
                with self.assertRaisesRegex(SystemExit, "finite number"):
                    inspect_contract.main()

    def test_parse_quantity_accepts_valid_rpc_quantities(self):
        self.assertEqual(inspect_contract.parse_quantity("0x0", "block"), 0)
        self.assertEqual(inspect_contract.parse_quantity("0x10", "block"), 16)

    def test_parse_quantity_rejects_malformed_rpc_quantities(self):
        for value in (None, 16, "0x", "0x00", "10", "0xgg"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "quantity"):
                inspect_contract.parse_quantity(value, "block")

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

    def test_rpc_call_rejects_oversized_response(self):
        from unittest.mock import MagicMock, patch
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b"x" * (inspect_contract.MAX_RESPONSE_BYTES + 1)
        with patch.object(inspect_contract.request, "urlopen", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "1 MiB safety limit"):
                inspect_contract.rpc_call("https://rpc.invalid", "eth_chainId", [], 2)

    def test_rpc_call_reports_invalid_json_or_encoding(self):
        from unittest.mock import MagicMock, patch
        for raw in (b"not-json", b"\\xff"):
            response = MagicMock()
            response.__enter__.return_value.read.return_value = raw
            with patch.object(inspect_contract.request, "urlopen", return_value=response):
                with self.subTest(raw=raw), self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                    inspect_contract.rpc_call("https://rpc.invalid", "eth_chainId", [], 2)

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




    def test_rpc_call_rejects_nonfinite_and_boolean_timeouts(self):
        for timeout in (float("nan"), float("inf"), True):
            with self.subTest(timeout=timeout), self.assertRaisesRegex(ValueError, "timeout"):
                inspect_contract.rpc_call("https://rpc.invalid", "eth_chainId", [], timeout)

    def test_rpc_call_rejects_non_http_or_credential_bearing_urls(self):
        for url in (
            "file:///tmp/rpc",
            "https://user:secret@rpc.invalid",
            "https://rpc.invalid/#fragment",
            "https://rpc.invalid/path with space",
            "https://rpc.invalid:0",
            "https://rpc.invalid:bad",
        ):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "RPC URL"):
                inspect_contract.rpc_call(url, "eth_chainId", [], 2)

    def test_rpc_call_rejects_boolean_response_id(self):
        response = unittest.mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"jsonrpc": "2.0", "id": True, "result": "0x1"}
        ).encode()
        with patch.object(inspect_contract.request, "urlopen", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "envelope"):
                inspect_contract.rpc_call("https://rpc.invalid", "eth_chainId", [], 2)

    def test_rpc_call_rejects_malformed_error_object(self):
        response = unittest.mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "error": "bad"}
        ).encode()
        with patch.object(inspect_contract.request, "urlopen", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "error object"):
                inspect_contract.rpc_call("https://rpc.invalid", "eth_chainId", [], 2)


class BytecodePinningTests(unittest.TestCase):
    def _run_inspector(self, expected_hash):
        import hashlib
        from argparse import Namespace
        from io import StringIO

        expected = expected_hash
        args = Namespace(
            rpc="https://rpc.invalid",
            address="0x" + "1" * 40,
            timeout=10,
            json=True,
            expected_code_sha256=expected,
        )
        with patch.object(inspect_contract, "parse_args", return_value=args):
            with patch.object(
                inspect_contract,
                "rpc_call",
                side_effect=["0x6001", "0x10", "0x1", "0x" + "0" * 64],
            ):
                output = StringIO()
                with patch("sys.stdout", output):
                    status = inspect_contract.main()
        return status, json.loads(output.getvalue()), hashlib.sha256(bytes.fromhex("6001")).hexdigest()

    def test_expected_bytecode_hash_match_passes(self):
        import hashlib
        expected = hashlib.sha256(bytes.fromhex("6001")).hexdigest()
        status, report, actual = self._run_inspector(expected.upper())
        self.assertEqual(status, 0)
        self.assertEqual(actual, expected)
        self.assertTrue(report["bytecode_hash_match"])
        self.assertEqual(report["expected_bytecode_sha256"], expected)

    def test_expected_bytecode_hash_mismatch_returns_dedicated_exit_code(self):
        status, report, _ = self._run_inspector("0" * 64)
        self.assertEqual(status, 5)
        self.assertFalse(report["bytecode_hash_match"])

    def test_invalid_expected_hash_is_rejected_before_rpc(self):
        from argparse import Namespace
        args = Namespace(
            rpc="https://rpc.invalid",
            address="0x" + "1" * 40,
            timeout=10,
            json=True,
            expected_code_sha256="not-a-hash",
        )
        with patch.object(inspect_contract, "parse_args", return_value=args):
            with patch.object(inspect_contract, "rpc_call") as rpc:
                with self.assertRaisesRegex(SystemExit, "--expected-code-sha256"):
                    inspect_contract.main()
        rpc.assert_not_called()


if __name__ == "__main__":
    unittest.main()
