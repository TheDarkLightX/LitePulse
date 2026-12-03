import unittest

import analyze


class AnalysisTest(unittest.TestCase):
    def test_partition_nested_concurrent_work(self):
        trace = {
            "rpc_id": "probe/1", "start_ns": 0, "end_ns": 100,
            "rounds": [{"inline_fetches": 2, "inline_success": 1}],
            "spans": [
                {"kind": "evm", "start_ns": 10, "end_ns": 90, "round": 1},
                {"kind": "peer_wait", "start_ns": 20, "end_ns": 45},
                {"kind": "peer_wait", "start_ns": 30, "end_ns": 70},
                {"kind": "verify", "start_ns": 25, "end_ns": 35},
                {"kind": "verify", "start_ns": 70, "end_ns": 75},
            ],
            "peers": [], "cache": {},
        }
        result = analyze.partition(trace)
        self.assertEqual(result["stage_ns"],
                         {"verify": 15, "peer_wait": 40, "evm": 25, "other": 20})
        self.assertEqual(result["evm_raw_per_round_ns"], [80])
        self.assertEqual(result["logical_peer_requests"], 2)
        self.assertEqual(result["peer_round_trips"], 0)
        self.assertEqual(result["closure_ns"], 0)
        self.assertEqual(result["clipped_spans"], 0)

    def test_paired_timings_require_the_same_successful_compared_request(self):
        upstream = {"outcome": "ok", "compare": True, "params_sha256": "pinned", "comparison": {}}
        candidate = {**upstream, "comparison": {"upstream": "equal"}}
        self.assertTrue(analyze.comparable_pair(upstream, candidate))
        self.assertTrue(analyze.comparable_pair(
            {**upstream, "comparison": {"candidate": "equal"}}, upstream))
        self.assertFalse(analyze.comparable_pair(upstream, None))
        for patch in ({"outcome": "rpc_error"}, {"compare": False}, {"params_sha256": "other"},
                      {"comparison": {"upstream": "different"}}, {"comparison": {}}):
            self.assertFalse(analyze.comparable_pair(upstream, {**candidate, **patch}))

    def test_rank_and_tail_requirement(self):
        self.assertEqual(analyze.quantiles([4, 1, 2, 3]),
                         {"p50": 2, "p90": 4, "p99": 4, "n": 4, "max": 4})
        self.assertIsNone(analyze.precision([.1])["target"])
        self.assertEqual(analyze.precision([.1, .1])["target"], 299)


if __name__ == "__main__":
    unittest.main()
