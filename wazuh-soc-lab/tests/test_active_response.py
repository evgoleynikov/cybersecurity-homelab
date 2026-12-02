"""Локальные проверки с синтетическим вводом, без Wazuh и без записи в /var/ossec."""

import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "active-response/soc-lab-response.py"
SPEC = importlib.util.spec_from_file_location("soc_lab_response", SCRIPT)
response = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(response)

MESSAGE = {
    "version": 1,
    "command": "add",
    "parameters": {
        "alert": {
            "rule": {"id": "100100"},
            "agent": {"name": "synthetic-test-agent"},
            "syscheck": {"path": "/tmp/synthetic-test.txt"},
            "full_log": "SYNTHETIC_PRIVATE_TEXT",
        }
    },
}


class ActiveResponseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.log = Path(self.temporary.name) / "response.log"

    def run_script(self, raw):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.object(response, "LOG_FILE", str(self.log)),
            patch("sys.stdin", io.StringIO(raw)),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            result = response.main()
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn("SYNTHETIC_PRIVATE_TEXT", stderr.getvalue())
        return result, stderr.getvalue()

    def send(self, message):
        return self.run_script(json.dumps(message) + "\n")

    def test_append_preserves_old_log_and_omits_full_alert(self):
        self.log.write_text("existing historical line\n")
        code, error = self.send(MESSAGE)
        self.assertEqual((code, error), (0, ""))
        lines = self.log.read_text().splitlines()
        self.assertEqual(lines[0], "existing historical line")
        record = json.loads(lines[1])
        self.assertEqual(record["rule_id"], "100100")
        self.assertEqual(record["agent"], "synthetic-test-agent")
        self.assertTrue(record["timestamp"].endswith("+00:00"))
        self.assertNotIn("SYNTHETIC_PRIVATE_TEXT", self.log.read_text())

    def test_malformed_and_wrong_shape_input_never_creates_log(self):
        for raw in ("", "{", "[]", "null", '"text"', '{"version":1}'):
            with self.subTest(raw=raw):
                self.assertEqual(self.run_script(raw + "\n")[0], 1)
                self.assertFalse(self.log.exists())

    def test_invalid_nested_types_are_rejected(self):
        for key in ("parameters", "alert", "rule", "agent", "syscheck"):
            for invalid in (None, [], "SYNTHETIC_PRIVATE_TEXT"):
                message = copy.deepcopy(MESSAGE)
                if key == "parameters":
                    message[key] = invalid
                elif key == "alert":
                    message["parameters"][key] = invalid
                else:
                    message["parameters"]["alert"][key] = invalid
                with self.subTest(key=key, invalid=invalid):
                    self.assertEqual(self.send(message)[0], 1)
                    self.assertFalse(self.log.exists())

    def test_version_command_rule_and_required_fields_are_checked(self):
        cases = []
        for key, value in (("version", True), ("version", 2), ("command", "unknown")):
            message = copy.deepcopy(MESSAGE)
            message[key] = value
            cases.append(message)
        for section, key, value in (
            ("rule", "id", "5715"),
            ("rule", "id", []),
            ("agent", "name", ""),
            ("agent", "name", "x" * 257),
            ("syscheck", "path", "relative.txt"),
            ("syscheck", "path", "/" + "x" * 4096),
        ):
            message = copy.deepcopy(MESSAGE)
            message["parameters"]["alert"][section][key] = value
            cases.append(message)
        for message in cases:
            with self.subTest(message=message):
                self.assertEqual(self.send(message)[0], 1)
                self.assertFalse(self.log.exists())

    def test_delete_is_a_noop(self):
        self.log.write_text("keep\n")
        self.assertEqual(self.send({"version": 1, "command": "delete"}), (0, ""))
        self.assertEqual(self.log.read_text(), "keep\n")

    def test_newlines_cannot_forge_extra_log_entries(self):
        message = copy.deepcopy(MESSAGE)
        message["parameters"]["alert"]["agent"]["name"] = "test\nforged\r\x1b"
        self.assertEqual(self.send(message)[0], 0)
        self.assertEqual(len(self.log.read_text().splitlines()), 1)
        self.assertEqual(json.loads(self.log.read_text())["agent"], "test\nforged\r\x1b")

    def test_oversized_and_deep_json_are_rejected(self):
        self.assertEqual(self.run_script("x" * (response.MAX_MESSAGE_CHARS + 1))[0], 1)
        self.assertEqual(self.run_script("[" * 2000 + "]" * 2000)[0], 1)
        self.assertFalse(self.log.exists())

    def test_reads_one_line_without_waiting_for_eof(self):
        class OneLine(io.StringIO):
            def read(self, *args):
                raise AssertionError("Чтение до EOF запрещено")

        record = response.read_record(OneLine(json.dumps(MESSAGE) + "\n{bad second line"))
        self.assertEqual(record["rule_id"], "100100")

    def test_symlink_is_rejected_without_changing_target(self):
        target = self.log.with_name("target.txt")
        target.write_text("keep\n")
        self.log.symlink_to(target)
        self.assertEqual(self.send(MESSAGE)[0], 1)
        self.assertEqual(target.read_text(), "keep\n")

    def test_hardlink_and_unsafe_permissions_are_rejected(self):
        self.log.write_text("keep\n")
        alias = self.log.with_name("hardlink.txt")
        os.link(self.log, alias)
        self.assertEqual(self.send(MESSAGE)[0], 1)
        self.assertEqual(self.log.read_text(), "keep\n")
        alias.unlink()
        self.log.chmod(0o666)
        self.assertEqual(self.send(MESSAGE)[0], 1)
        self.assertEqual(self.log.read_text(), "keep\n")

    def test_fifo_is_rejected_without_blocking(self):
        os.mkfifo(self.log)
        self.assertEqual(self.send(MESSAGE)[0], 1)

    def test_new_log_permissions_and_filesystem_error(self):
        self.assertEqual(self.send(MESSAGE)[0], 0)
        mode = self.log.stat().st_mode & 0o777
        self.assertEqual(mode & 0o137, 0)
        self.assertEqual(mode & 0o600, 0o600)
        self.log.unlink()
        self.log.mkdir()
        code, error = self.send(MESSAGE)
        self.assertEqual(code, 1)
        self.assertIn("запись журнала не выполнена", error)


if __name__ == "__main__":
    unittest.main()
