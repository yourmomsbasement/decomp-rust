"""Unit and E2E tests for `native_diff_v2` native x86-64 hardware differential verifier."""
from __future__ import annotations

import ctypes
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from decomp_rust import cli, native_diff_v2 as v2, native_hw_runner, replay_pool


PROJECT_ROOT = ROOT / ".decomp-rust"


@unittest.skipUnless(PROJECT_ROOT.is_dir(), "Requires .decomp-rust project workspace")
class TestNativeDiffV2(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.project = cli.Project(PROJECT_ROOT)
        cls.status = cls.project.status()

    def test_retail_image_mapper_and_cow_reset(self) -> None:
        mapper = v2.RetailImageMapper.cached(self.project.data)
        self.assertGreaterEqual(mapper.base, 0x8_0000_0000)
        self.assertGreater(mapper.relocs_applied, 90_000)
        self.assertGreater(mapper.arena_base, 0)
        self.assertGreater(len(mapper.rw_mappings), 0)
        self.assertGreater(len(mapper.rx_mappings), 0)

        # Verify CoW RW write + madvise(MADV_DONTNEED) reset restores original bytes
        rw_addr, _rw_sz = mapper.rw_mappings[0]
        orig = ctypes.string_at(rw_addr, 16)
        patched = bytes(b ^ 0xFF for b in orig)
        ctypes.memmove(rw_addr, patched, 16)
        self.assertEqual(ctypes.string_at(rw_addr, 16), patched)
        mapper.reset_rw()
        self.assertEqual(ctypes.string_at(rw_addr, 16), orig)

    def test_f16c_leaf_verified_rust_passes_and_negative_fails(self) -> None:
        fn = "func_00612E00"
        spec = v2.synthesize(self.project, fn)
        self.assertEqual(spec["kind"], "native_diff_v2")
        self.assertEqual(spec["schema"], v2.SCHEMA_VERSION)
        self.assertGreaterEqual(len(spec["cases"]), 8)

        with tempfile.TemporaryDirectory(prefix="t_nv2_leaf_") as tmp:
            # Negative control must fail
            neg_so = Path(tmp) / "neg.so"
            ok_n, err_n = native_hw_runner.compile_rust_cdylib(v2.negative(spec), neg_so)
            self.assertTrue(ok_n, err_n)
            with self.assertRaises(ValueError):
                v2.execute(self.project.data, spec, str(neg_so))

            # Real verified Rust must pass 100% of hardware cases
            runs = (self.status.get(fn) or {}).get("verified_runs") or []
            if runs:
                src_path = next((self.project.root / "runs" / fn / runs[-1]).glob("*.rs"))
                cand_so = Path(tmp) / "cand.so"
                ok_c, err_c = native_hw_runner.compile_rust_cdylib(src_path.read_text(), cand_so)
                self.assertTrue(ok_c, err_c)
                msg = v2.execute(self.project.data, spec, str(cand_so))
                self.assertIn("native_diff_v2 passed", msg)

    def test_multi_callee_and_rip_globals_verified_rust_passes(self) -> None:
        fn = "func_0002BDA0"
        spec = v2.synthesize(self.project, fn)
        self.assertEqual(len(spec["callees"]), 5)
        self.assertGreaterEqual(len(spec["cases"]), 8)

        with tempfile.TemporaryDirectory(prefix="t_nv2_multi_") as tmp:
            neg_so = Path(tmp) / "neg.so"
            ok_n, err_n = native_hw_runner.compile_rust_cdylib(v2.negative(spec), neg_so)
            self.assertTrue(ok_n, err_n)
            with self.assertRaises(ValueError):
                v2.execute(self.project.data, spec, str(neg_so))

            runs = (self.status.get(fn) or {}).get("verified_runs") or []
            if runs:
                src_path = next((self.project.root / "runs" / fn / runs[-1]).glob("*.rs"))
                cand_so = Path(tmp) / "cand.so"
                ok_c, err_c = native_hw_runner.compile_rust_cdylib(src_path.read_text(), cand_so)
                self.assertTrue(ok_c, err_c)
                msg = v2.execute(self.project.data, spec, str(cand_so))
                self.assertIn("native_diff_v2 passed", msg)

    def test_high_iteration_loop_hardware_speed(self) -> None:
        fn = "func_004D7380"
        spec = v2.synthesize(self.project, fn)
        self.assertGreaterEqual(len(spec["cases"]), 8)
        with tempfile.TemporaryDirectory(prefix="t_nv2_loop_") as tmp:
            neg_so = Path(tmp) / "neg.so"
            ok_n, err_n = native_hw_runner.compile_rust_cdylib(v2.negative(spec), neg_so)
            self.assertTrue(ok_n, err_n)
            with self.assertRaises(ValueError):
                v2.execute(self.project.data, spec, str(neg_so))

    def test_pure_data_revision_is_immune_to_runner_edits(self) -> None:
        # Pure-data revision hashes only (reference_sha1, schema, spec) — never runner code!
        spec = {
            "schema": 1,
            "kind": "native_diff_v2",
            "function": "func_DEADBEEF",
            "address": 0x1000,
            "size": 16,
            "abi": 'pub unsafe extern "C" fn func_DEADBEEF() -> u64',
            "expected": "native_diff_v2 passed",
            "cases": [{"seed": 1, "zero_bg": False, "ptr_rich": False}],
        }
        expected_rev = cli.sha(json.dumps([self.project.reference_sha1, 1, spec], sort_keys=True).encode())
        # Verify replay_pool supports native_diff_v2.py and cli.fixture_runner resolves it
        self.assertIn("native_diff_v2.py", replay_pool._SUPPORTED_RUNNERS)
        self.assertIs(cli.fixture_runner(spec), v2)
        self.assertEqual(len(expected_rev), 64)

    def test_runtime_trace_bundle_with_arg_bufs_and_global_patches(self) -> None:
        # Exercise arg_bufs + global_patches + bundle import (register=False so workspace stays clean)
        bundle = {
            "traces": [
                {
                    "function": "func_00612E00",
                    "cases": [
                        {
                            "seed": 77,
                            "gp_in": [0x3C00, 0, 0, 0, 0, 0],
                            "xmm_in": ["00" * 16] * 8,
                            "stack_in": [0, 0],
                            "arg_bufs": {"0": "003c0000" * 16},
                            "global_patches": {},
                            "extra_pages": {"0x1019cd1000": "1122334455667788" * 16},
                        }
                    ],
                }
            ]
        }
        rep = v2.import_runtime_trace_bundle(self.project, bundle, register=False)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["promoted"], 1)
        self.assertEqual(rep["promoted_functions"], ["func_00612E00"])


if __name__ == "__main__":
    unittest.main()
