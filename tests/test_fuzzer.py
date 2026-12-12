"""Coverage-guided fuzzing of a captured function with the Unicorn engine."""

import os
import random
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from time import monotonic
from unittest import mock

from assay.case import Case, Span
from assay.engine import Session
from assay.fuzzer import _dictionary, _mutate, build_layout, fuzz, read_seed_files, replay_inputs, write_seeds
from assay.run_config import RunConfig, export_config, load_config
from assay.stubs import parse_stubs

ENTRY, DATA, BUFFER, FOPEN, FGETS = 0x1000, 0x2000, 0x3000, 0x5000, 0x5010
# cmp rsi, 4 ; jb .short ; cmp byte [rdi], 'A' ; jne .bad ; cmp dword [rdi+4], "SAY!" ; je .rare ;
# xor ecx, ecx ; .loop: cmp rcx, rsi ; jae .ok ; cmp byte [rdi+rcx], 0xff ; je .crash ; inc rcx ; jmp .loop ;
# .rare: mov eax, 3 ; ret ; .crash: mov rax, [rdi+0x1000] ; ret ; .bad: mov eax, 1 ; ret ;
# .short: xor eax, eax ; ret ; .ok: mov eax, 2 ; ret
PARSE = bytes.fromhex(
    "4883fe04" "7234" "803f41" "7529" "817f0453415921" "7412" "31c9" "4839f1" "7322"
    "803c0fff" "740b" "48ffc1" "ebf0" "b803000000" "c3" "488b8700100000" "c3"
    "b801000000" "c3" "31c0" "c3" "b802000000" "c3")
RET, RARE, CRASH = ENTRY + 0x39, ENTRY + 0x26, ENTRY + 0x2C
# mov rdi, 0x2000 ; mov rsi, 0x2010 ; call fopen ; mov rdi, 0x3000 ; mov esi, 16 ; mov rdx, rax ;
# call fgets ; movzx eax, byte [rdi] ; cmp al, 'B' ; je .hit ; xor eax, eax ; jmp .done ;
# .hit: mov eax, 1 ; .done: ret
READER = bytes.fromhex(
    "48bf0020000000000000" "48be1020000000000000" "e8e73f0000" "48bf0030000000000000"
    "be10000000" "4889c2" "e8e03f0000" "0fb607" "3c42" "7404" "31c0" "eb05" "b801000000" "c3")
HIT = ENTRY + 0x3B


def parse_case(data: bytes = b"") -> Case:
    spans = (Span(ENTRY, PARSE, "code"),) + ((Span(DATA, data, "data"),) if data else ())
    return Case("x86_64", "sysv64", ENTRY, ENTRY + len(PARSE), spans, "parse")


def parse_config(*, data: bytes = b"", initial: bytes = b"") -> RunConfig:
    return RunConfig(parse_case(data), (BUFFER, 16), {}, (Span(BUFFER, initial.ljust(4096, b"\0"), "buffer"),),
                     signature=None)


def reader_config() -> RunConfig:
    case = Case("x86_64", "sysv64", ENTRY, ENTRY + len(READER),
                (Span(ENTRY, READER, "code"), Span(DATA, b"/dev/stdin\0", "data"),
                 Span(DATA + 0x10, b"r\0", "data")), "reader", imports={FOPEN: "fopen", FGETS: "fgets"})
    stubs = parse_stubs([{"name": "fopen", "behavior": "fopen"},
                         {"name": "fgets", "behavior": "fgets", "params": {"stdin": "41"}}])
    return RunConfig(case, (), {}, (Span(BUFFER, bytes(4096), "buffer"),), signature=None, stubs=stubs)


class FuzzTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        environment = mock.patch.dict(os.environ, {"ASSAY_CASE_DIR": directory.name})
        environment.start()
        self.addCleanup(environment.stop)

    def test_the_configured_inputs_run_first(self):
        report = fuzz(parse_config(), max_runs=1, save=False)
        self.assertEqual((report["status"], report["runs"]), ("completed", 1))
        self.assertEqual((report["baseline"]["kind"], report["baseline"]["return_value"]), ("returned", "0x1"))

    def test_incomplete_runs_never_create_crash_files_or_return_values(self):
        for code, kind, reason in ((b"\x90\x90\xc3", "budget_exhausted", "instruction_limit"),
                                   (b"\x0f\x05\xc3", "unmodeled", "unmodeled_system_call"),
                                   (b"\x90", "range_end", "range_end")):
            with self.subTest(reason=reason):
                case = replace(parse_case(), end=ENTRY + len(code), spans=(Span(ENTRY, code, "code"),))
                config = replace(parse_config(), case=case)
                report = fuzz(config, max_runs=1, instructions=1, seed_dir=self.directory / reason)
                self.assertEqual(report["outcomes"], {kind: 1})
                self.assertEqual(report["baseline"]["reason"], reason)
                self.assertIsNone(report["baseline"]["return_value"])
                self.assertEqual((report["findings"], report["return_values"]), ([], {}))
                self.assertFalse((self.directory / reason / "crashes").exists())
                replay = replay_inputs(config, [("input", b"A")], instructions=1)
                self.assertEqual(replay["counts"], {kind: 1})
                self.assertIsNone(replay["results"][0]["return_value"])

    def test_failure_checkpoint_is_a_finding_but_not_a_crash_file(self):
        report = fuzz(replace(parse_config(), checkpoints={"failure": ENTRY}), max_runs=1,
                      seed_dir=self.directory / "failure")
        self.assertEqual(report["findings"][0]["kind"], "failure")
        self.assertFalse((self.directory / "failure" / "crashes").exists())

    def test_the_default_regions_follow_the_bytes_the_function_reads(self):
        report = fuzz(parse_config(), max_runs=1, save=False)
        self.assertEqual([(item["kind"], item["size"], item["fixed"]) for item in report["input"]["regions"]],
                         [("buffer", 64, False), ("arg", 8, True), ("arg", 8, False)])

    def test_the_sweep_finds_a_crash_behind_a_known_magic_byte(self):
        report = fuzz(parse_config(initial=b"A"), max_runs=200, save=False)
        crashes = [item for item in report["findings"] if item["kind"] == "crash"]
        self.assertEqual(len(crashes), 1)
        self.assertEqual((crashes[0]["reason"], crashes[0]["stop"]["instruction_pc"]), ("memory_fault", hex(CRASH)))
        self.assertTrue(crashes[0]["reproduced"])

    def test_a_found_crash_replays_from_its_saved_configuration(self):
        report = fuzz(parse_config(initial=b"A"), max_runs=200)
        crash = next(item for item in report["findings"] if item["kind"] == "crash")
        config = load_config(crash["config_id"])
        replay = Session(config.case, config.buffers, config.registers, args=config.args,
                         stubs=config.stubs).run(2000, 250, 0)
        self.assertEqual((replay["reason"], replay["stop"]["instruction_pc"]), ("memory_fault", hex(CRASH)))

    def test_an_unknown_magic_byte_is_found_before_the_crash_behind_it(self):
        report = fuzz(parse_config(), max_runs=2500, seed=1, save=False)
        self.assertIn("crash", report["outcomes"])
        self.assertTrue(any(item["kind"] == "crash" and item["reproduced"] for item in report["findings"]))

    def test_a_pointer_argument_is_never_mutated(self):
        report = fuzz(parse_config(), max_runs=400, save=False)
        self.assertTrue(report["input"]["regions"][1]["fixed"])
        # A mutated pointer would fault at a wild address; every fault stays at or above the buffer.
        self.assertTrue(all(int(item["stop"].get("memory", {}).get("address", hex(BUFFER)), 16) >= BUFFER
                            for item in report["findings"]))

    def test_the_same_seed_reproduces_the_same_search(self):
        first = fuzz(parse_config(), max_runs=300, seed=7, save=False)
        second = fuzz(parse_config(), max_runs=300, seed=7, save=False)
        self.assertEqual((first["runs"], first["corpus"], first["coverage"]),
                         (second["runs"], second["corpus"], second["coverage"]))
        self.assertEqual([(item["signature"], item["input"]) for item in first["findings"]],
                         [(item["signature"], item["input"]) for item in second["findings"]])

    def test_the_budget_bounds_the_search(self):
        report = fuzz(parse_config(), max_runs=40, save=False)
        self.assertEqual((report["status"], report["runs"]), ("completed", 40))
        expired = fuzz(parse_config(), max_runs=100_000, timeout_ms=1, save=False)
        self.assertEqual(expired["status"], "budget_exhausted")
        self.assertLessEqual(expired["runs"], 20)

    def test_a_stop_request_ends_the_search_and_progress_reports_the_counts(self):
        snapshots = []
        report = fuzz(parse_config(), max_runs=1000, save=False, progress=snapshots.append,
                      stop=lambda: len(snapshots) >= 2)
        self.assertEqual(report["status"], "stopped")
        self.assertEqual([item["runs"] for item in snapshots], [64, 128])
        self.assertEqual(report["runs"], 128)
        self.assertEqual(set(snapshots[-1]), {"runs", "corpus", "edges", "findings"})

    def test_new_edges_grow_the_corpus(self):
        report = fuzz(parse_config(), max_runs=200, save=False)
        self.assertGreater(report["coverage"]["edges"], report["baseline"]["edges"])
        self.assertGreater(report["corpus"], 1)
        self.assertIn("0x0", report["return_values"])

    def test_a_token_from_captured_data_is_offered_to_the_mutator(self):
        config = parse_config(data=b"\0SAY!\0")
        self.assertIn(b"SAY!", _dictionary(config))
        layout = build_layout(config, [{"kind": "buffer", "address": hex(BUFFER), "size": 8}])
        rng = random.Random(5)
        produced = [_mutate(rng, layout.seed, layout, [layout.seed]) for _ in range(2000)]
        self.assertTrue(any(blob[4:8] == b"SAY!" for blob in produced))

    def test_stdin_is_fuzzed_through_a_stub(self):
        report = fuzz(reader_config(), regions=[{"kind": "stdin", "size": 4}], max_runs=200, save=False)
        self.assertEqual(report["baseline"]["return_value"], "0x0")
        self.assertIn("0x1", report["return_values"])

    def test_afl_output_folders_are_replayed_and_classified(self):
        output = self.directory / "afl-out"
        for folder, name, data in (("queue", "id-000000-orig-seed", b"A\0\0\0"),
                                   ("crashes", "id-000000-sig-SEGV", b"A\0\0\xff"),
                                   ("hangs", "id-000000-timeout", b"x")):
            (output / folder).mkdir(parents=True)
            (output / folder / name).write_bytes(data)
        regions = [{"kind": "buffer", "address": hex(BUFFER), "size": 16}]
        report = replay_inputs(parse_config(initial=b"A"), read_seed_files([output]), regions=regions)
        self.assertEqual({item["name"]: item["kind"] for item in report["results"]},
                         {"id-000000-orig-seed": "returned", "id-000000-sig-SEGV": "crash",
                          "id-000000-timeout": "returned"})
        self.assertEqual(report["counts"], {"returned": 2, "crash": 1})
        crash = next(item for item in report["results"] if item["kind"] == "crash")
        self.assertEqual(crash["stop"]["instruction_pc"], hex(CRASH))
        self.assertTrue(load_config(crash["config_id"]).buffers)

    def test_seed_export_writes_queue_and_crashes_folders(self):
        target = self.directory / "seeds"
        report = fuzz(parse_config(initial=b"A"), max_runs=200, seed_dir=target, save=False)
        self.assertEqual(report["seeds"]["queue"], report["corpus"])
        self.assertGreaterEqual(report["seeds"]["crashes"], 1)
        self.assertTrue((target / "queue" / "seed-0001.bin").is_file())
        self.assertEqual(len(list((target / "crashes").iterdir())), report["seeds"]["crashes"])
        with self.assertRaisesRegex(ValueError, "空目录"):
            write_seeds(target, [b"x"], [])

    def test_invalid_requests_are_rejected(self):
        config = parse_config()
        for regions, message in (([], "非空"),
                                 ([{"kind": "buffer", "address": "0x4000"}], "不在运行配置"),
                                 ([{"kind": "buffer", "address": "0x3000", "size": 5000}], "缓冲区大小"),
                                 ([{"kind": "stdin"}], "stdin"),
                                 ([{"kind": "file", "path": "nope"}], "不在已配置"),
                                 ([{"kind": "arg", "index": 5}], "参数下标"),
                                 ([{"kind": "arg", "index": 0, "size": 3}], "参数宽度"),
                                 ([{"kind": "magic"}], "未知输入区域")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                fuzz(config, regions=regions, max_runs=1, save=False)
        for options in ({"max_runs": 0}, {"instructions": 0}, {"run_timeout_ms": 5000}, {"timeout_ms": 0},
                        {"seed": "x"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                fuzz(config, save=False, **({"max_runs": 1} | options))


class SavedConfigurationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        environment = mock.patch.dict(os.environ, {"ASSAY_CASE_DIR": directory.name})
        environment.start()
        self.addCleanup(environment.stop)

    def test_fuzz_and_replay_run_from_a_saved_configuration(self):
        from assay.model_solver import fuzz_config, replay_config

        config = parse_config(initial=b"A")
        config_id = export_config(config.case, args=config.args, registers=config.registers,
                                  buffers=config.buffers)
        report = fuzz_config(config_id, max_runs=200, save=False)
        self.assertEqual(report["config_id"], config_id)
        self.assertIn("crash", report["outcomes"])
        seed = self.directory / "seed.bin"
        seed.write_bytes(b"A\0\0\xff")
        replay = replay_config(config_id, [seed], regions=[{"kind": "buffer", "address": hex(BUFFER), "size": 16}],
                               save=False)
        self.assertEqual((replay["counts"], replay["results"][0]["name"]), ({"crash": 1}, "seed.bin"))


class EngineSupportTests(unittest.TestCase):
    def test_the_inline_timeout_stops_a_function_that_never_returns(self):
        spin = Case("x86_64", "sysv64", ENTRY, ENTRY + 2, (Span(ENTRY, bytes.fromhex("ebfe"), "code"),), "spin")
        started = monotonic()
        result = Session(spin).run(100_000, 20, 0, inline_timeout=True, snapshot_registers=False)
        self.assertEqual((result["reason"], result["changed_registers"]), ("timeout", {}))
        self.assertLess(monotonic() - started, 5)

    def test_coverage_and_touched_record_what_one_run_did(self):
        session = Session(parse_case(), (Span(BUFFER, bytes(4096), "buffer"),), {}, args=(BUFFER, 16))
        session.set_coverage(True)
        session.set_touched(True)
        result = session.run(2000, 250, 0, inline_timeout=True, snapshot_registers=False)
        self.assertEqual(result["reason"], "returned")
        self.assertIn((None, ENTRY), session.coverage)
        self.assertIn((RET, session.return_pc), session.coverage)
        self.assertTrue(any(address <= BUFFER < address + size for address, size in session.touched))


if __name__ == "__main__":
    unittest.main()
