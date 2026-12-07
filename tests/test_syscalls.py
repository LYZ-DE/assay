import os
import tempfile
import unittest
from unittest import mock

from assay.case import Case, Span
from assay.engine import Session
from assay.run_config import describe_config, export_config, load_config
from assay.syscalls import parse_syscalls
from assay.verification import verify_fixed_input


ENTRY, BUFFER = 0x1000, 0x300000


def case_for(code: str) -> Case:
    data = bytes.fromhex(code)
    return Case("x86_64", "sysv64", ENTRY, ENTRY + len(data), (Span(ENTRY, data, "code"),), "syscall_fixture")


def run(code: str, *, syscalls=None, buffer=b"\0" * 4096):
    session = Session(case_for(code), (Span(BUFFER, buffer, "buffer"),), syscalls=syscalls)
    return session.run(100, 250, 0)


GETRANDOM = "b83e010000" "bf00003000" "be08000000" "31d2" "0f05" "0fb6042500003000" "c3"
WRITE = "b801000000" "bf01000000" "be00003000" "ba02000000" "0f05" "b800000000" "c3"
MMAP = ("b809000000" "bf00000000" "be00100000" "ba03000000" "41ba22000000" "4531c0" "4531c9" "0f05"
        "c60041" "0fb600" "c3")
UNKNOWN = "b8e7030000" "0f05" "c3"  # syscall 999


class SyscallTests(unittest.TestCase):
    def test_syscalls_are_off_by_default(self):
        result = run(GETRANDOM)
        self.assertEqual(result["reason"], "unmodeled_system_call")
        self.assertEqual(result["syscalls"], [])

    def test_getrandom_is_deterministic_for_a_seed(self):
        first = run(GETRANDOM, syscalls={"model": "linux_x64", "seed": 7})
        again = run(GETRANDOM, syscalls={"model": "linux_x64", "seed": 7})
        other = run(GETRANDOM, syscalls={"model": "linux_x64", "seed": 8})
        self.assertEqual((first["reason"], first["return_value"]), ("returned", again["return_value"]))
        self.assertNotEqual(first["return_value"], other["return_value"])
        self.assertEqual(first["syscalls"][0]["number"], 318)

    def test_write_records_the_output_and_returns_the_count(self):
        result = run(WRITE, syscalls={"model": "linux_x64"}, buffer=b"hi" + bytes(4094))
        self.assertEqual((result["reason"], result["return_value"]), ("returned", "0x0"))
        self.assertEqual(result["syscall_output"], ["hi"])

    def test_mmap_maps_memory_the_guest_can_use(self):
        result = run(MMAP, syscalls={"model": "linux_x64"})
        self.assertEqual((result["reason"], result["return_value"]), ("returned", "0x41"))

    def test_unmodeled_number_still_stops_and_reports_it(self):
        result = run(UNKNOWN, syscalls={"model": "linux_x64"})
        self.assertEqual(result["reason"], "unmodeled_system_call")
        self.assertEqual(result["detail"]["number"], 999)

    def test_option_validation(self):
        self.assertIsNone(parse_syscalls(None))
        self.assertEqual(parse_syscalls({"seed": 3})["model"], "linux_x64")
        for value, message in (({"model": "windows"}, "模型"), ({"seed": -1}, "seed"),
                               ({"stdin": "zz"}, "stdin"), ({"extra": 1}, "只支持")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                parse_syscalls(value)


class SyscallConfigTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        environment = mock.patch.dict(os.environ, {"ASSAY_CASE_DIR": directory.name})
        environment.start()
        self.addCleanup(environment.stop)

    def test_the_model_survives_a_saved_configuration(self):
        config_id = export_config(case_for(GETRANDOM), buffers=(Span(BUFFER, bytes(4096), "buffer"),),
                                  syscalls={"model": "linux_x64", "seed": 7})
        config = load_config(config_id)
        self.assertEqual(config.syscalls, {"model": "linux_x64", "seed": 7, "stdin": ""})
        self.assertEqual(describe_config(config_id)["syscalls"], config.syscalls)
        report = verify_fixed_input(config, expect="returned", instructions=100, timeout_ms=250)
        self.assertEqual(report["status"], "passed")

    def test_a_saved_configuration_without_a_model_still_stops(self):
        config = load_config(export_config(case_for(GETRANDOM), buffers=(Span(BUFFER, bytes(4096), "buffer"),)))
        self.assertIsNone(config.syscalls)
        report = verify_fixed_input(config, expect="returned", instructions=100, timeout_ms=250)
        self.assertEqual((report["status"], report["stop"]["reason"]), ("blocked", "unmodeled_system_call"))


if __name__ == "__main__":
    unittest.main()
