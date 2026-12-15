# SPDX-License-Identifier: MPL-2.0
import importlib.util
import io
import json
from pathlib import Path
import struct
import unittest

spec = importlib.util.spec_from_file_location("workspace_native_host", Path(__file__).with_name("native_host.py"))
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


class NativeMessagingTests(unittest.TestCase):
    def test_frame_roundtrip(self):
        buffer = io.BytesIO()
        expected = {"operation": "callback", "callback": "https://example.test/?code=test"}
        host.write_message(buffer, expected)
        buffer.seek(0)
        self.assertEqual(host.read_message(buffer), expected)
        self.assertIsNone(host.read_message(buffer))

    def test_incomplete_and_oversized_frames(self):
        with self.assertRaises(EOFError):
            host.read_message(io.BytesIO(b"\x01\x00"))
        with self.assertRaises(EOFError):
            host.read_message(io.BytesIO(struct.pack("=I", 20) + b"{}"))
        with self.assertRaises(ValueError):
            host.read_message(io.BytesIO(struct.pack("=I", host.MAX_MESSAGE + 1)))

    def test_only_challenge_and_callback_requests(self):
        self.assertEqual(host.sanitize_request({"operation": "challenge", "extra": True}), {"operation": "challenge"})
        for value in [
            {"operation": "authenticate", "account": "someone@example.test"},
            {"operation": "callback", "callback": ""},
            {"operation": "callback", "callback": "x" * (host.MAX_CALLBACK + 1)},
            {"operation": "callback", "callback": {"code": "test"}},
        ]:
            with self.assertRaises(ValueError):
                host.sanitize_request(value)

    def test_reject_non_object_messages(self):
        body = json.dumps(["test"]).encode()
        with self.assertRaises(ValueError):
            host.read_message(io.BytesIO(struct.pack("=I", len(body)) + body))


if __name__ == "__main__":
    unittest.main()
