"""Stub string reads must stop at the terminator, not at the edge of a mapped span."""

import unittest

from assay.stubs import Stub, StubContext, StubState


def reader(memory, base, size):
    def read(address, count):
        offset = address - base
        if offset < 0 or offset + count > size:
            raise ValueError(f"unmapped read at {address:#x}")
        return memory[offset:offset + count]

    return read


class StubStringTests(unittest.TestCase):
    def _context(self, memory, base, size):
        return StubContext(Stub("fopen", "fopen"), (base,), reader(memory, base, size),
                           lambda *_: None, StubState())

    def test_a_string_ends_at_its_terminator_inside_a_small_span(self):
        # A 64-byte read would cross past the 4 mapped bytes and fail; a byte-wise read stops.
        context = self._context(b"abc\0", 0x1000, 4)
        self.assertEqual(context.string(0x1000), b"abc")

    def test_an_empty_string_is_read_without_touching_the_next_byte(self):
        context = self._context(b"\0", 0x1000, 1)
        self.assertEqual(context.string(0x1000), b"")

    def test_a_null_pointer_reads_as_empty(self):
        context = self._context(b"abc\0", 0x1000, 4)
        self.assertEqual(context.string(0), b"")

    def test_an_unterminated_string_still_reports_the_unmapped_read(self):
        context = self._context(b"abc", 0x1000, 3)
        with self.assertRaisesRegex(ValueError, "unmapped read"):
            context.string(0x1000)


if __name__ == "__main__":
    unittest.main()
