"""A configuration survives the document form the MCP bridge hands to a worker thread."""

import unittest

from assay.case import Case, Span
from assay.run_config import RunConfig, config_document, parse_config
from assay.stubs import parse_stubs, stubs_to_json


class ConfigDocumentTests(unittest.TestCase):
    def test_a_configuration_round_trips_through_its_document(self):
        case = Case("x86_64", "win64", 0x1000, 0x1001, (Span(0x1000, b"\xc3", "code"),), "round_trip")
        config = RunConfig(case, (1, 2), {"rcx": 0x3000}, (Span(0x3000, bytes(4096), "buffer"),),
                           signature=None, checkpoints={"success": 0x1000},
                           stubs=parse_stubs([{"name": "memcmp", "behavior": "memcmp"}]))
        parsed = parse_config(config_document(config))
        self.assertEqual(parsed.case.to_json(), case.to_json())
        self.assertEqual(list(parsed.args), list(config.args))
        self.assertEqual(parsed.registers, config.registers)
        self.assertEqual([span.to_json() for span in parsed.buffers],
                         [span.to_json() for span in config.buffers])
        self.assertEqual(parsed.checkpoints, config.checkpoints)
        self.assertEqual(stubs_to_json(parsed.stubs), stubs_to_json(config.stubs))
        self.assertEqual(parsed.syscalls, config.syscalls)


if __name__ == "__main__":
    unittest.main()
