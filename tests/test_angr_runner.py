"""The angr subprocess protocol: the answer must survive whatever a dependency prints."""

import contextlib
import io
import json
import sys
import unittest
from unittest import mock

from assay import angr_runner


class MainOutputTests(unittest.TestCase):
    def test_output_a_dependency_prints_does_not_corrupt_the_answer(self):
        def noisy_loads(text):
            print("noise from a dependency")
            raise ValueError("bad request")

        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"{}"))), \
                mock.patch.object(angr_runner.json, "loads", noisy_loads), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            angr_runner._main()
        document = json.loads(stdout.getvalue())
        self.assertEqual(document["error"], "bad request")
        self.assertEqual(document["error_type"], "ValueError")
        self.assertIn("noise from a dependency", stderr.getvalue())


class ResponseTests(unittest.TestCase):
    def test_an_error_from_the_child_keeps_its_type(self):
        with self.assertRaisesRegex(RuntimeError, "ValueError: bad request"):
            angr_runner.response(b'{"error": "bad request", "error_type": "ValueError"}')

    def test_an_error_without_a_type_is_reported_unchanged(self):
        with self.assertRaisesRegex(RuntimeError, "^bad request$"):
            angr_runner.response(b'{"error": "bad request"}')

    def test_output_that_is_not_json_falls_back_to_the_last_stderr_line(self):
        with self.assertRaisesRegex(RuntimeError, "^last line$"):
            angr_runner.response(b"not json", b"first line\nlast line\n")


if __name__ == "__main__":
    unittest.main()
