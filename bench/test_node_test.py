"""Check how the final node test classifies a pair of JSON-RPC replies."""

import unittest

from unittest.mock import patch

import node_test
from node_test import AVAILABILITY_CODE, classify, padded


def result(value):
    return {"jsonrpc": "2.0", "id": 1, "result": value}


def error(code, message="refused"):
    return {"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": message}}


class ClassifyTest(unittest.TestCase):
    def test_equal_results_are_the_same(self):
        self.assertEqual(classify(result("0x10"), result("0x10"))[0], "same")

    def test_a_different_value_is_different(self):
        verdict, notes = classify(result("0x10"), result("0x11"))
        self.assertEqual(verdict, "different")
        self.assertIn('"0x10" against "0x11"', notes[0])

    def test_a_key_only_one_side_returns_is_a_shape_note_not_a_difference(self):
        verdict, notes = classify(result({"a": 1, "extra": 2}), result({"a": 1}))
        self.assertEqual(verdict, "same")
        self.assertEqual(notes, ["shape: result.extra only from LitePulse"])

    def test_a_shared_nested_key_that_differs_is_different(self):
        ours = result({"logs": [{"data": "0x1"}]})
        theirs = result({"logs": [{"data": "0x2"}]})
        self.assertEqual(classify(ours, theirs)[0], "different")

    def test_lists_of_different_length_are_different(self):
        self.assertEqual(classify(result([1, 2]), result([1]))[0], "different")

    def test_null_against_a_value_is_different(self):
        self.assertEqual(classify(result(None), result({"hash": "0x1"}))[0], "different")

    def test_an_availability_refusal_is_unavailable(self):
        busy = error(AVAILABILITY_CODE, "no verified serving peers")
        self.assertEqual(classify(busy, result("0x1"))[0], "unavailable")

    def test_an_availability_refusal_against_a_revert_is_unavailable_not_the_same(self):
        busy = error(AVAILABILITY_CODE, "every serving peer is answering another request")
        self.assertEqual(classify(busy, error(3, "execution reverted"))[0], "unavailable")

    def test_another_refusal_from_litepulse_is_different(self):
        self.assertEqual(classify(error(-32602), result("0x1"))[0], "different")
        self.assertEqual(classify(error(AVAILABILITY_CODE, "out of gas"), result("0x1"))[0], "different")

    def test_a_reference_refusal_is_unavailable(self):
        self.assertEqual(classify(result("0x1"), error(-32603))[0], "unavailable")

    def test_the_same_execution_failure_is_the_same(self):
        revert = {"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted", "data": "0xe1b8efe8"}}
        self.assertEqual(classify(revert, revert)[0], "same")
        self.assertEqual(classify(error(-32000, "execution reverted"), error(-32000, "execution reverted"))[0], "same")

    def test_different_execution_failures_are_different(self):
        ours = {"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted", "data": "0x01"}}
        theirs = {"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted", "data": "0x02"}}
        self.assertEqual(classify(ours, theirs)[0], "different")
        self.assertEqual(classify(error(-32000, "out of gas"), error(3, "execution reverted"))[0], "different")

    def test_no_reply_is_unavailable(self):
        self.assertEqual(classify(None, result("0x1"))[0], "unavailable")
        self.assertEqual(classify(result("0x1"), None)[0], "unavailable")


class PaddedTest(unittest.TestCase):
    def test_an_address_becomes_one_lowercase_abi_word(self):
        word = padded("0xABCDEF0000000000000000000000000000000001")
        self.assertEqual(len(word), 2 + 64)
        self.assertTrue(word.endswith("abcdef0000000000000000000000000000000001"))


class GethRewardsTest(unittest.TestCase):
    """The go-ethereum percentile rule: tips sorted, weighted by receipt gas, against block gasUsed."""

    def rewards(self, txs, gas_used, percentiles):
        block = {"baseFeePerGas": hex(100), "gasUsed": hex(gas_used),
                 "transactions": [{"maxPriorityFeePerGas": hex(tip), "maxFeePerGas": hex(10**6)} for tip, _ in txs]}
        receipts = [{"gasUsed": hex(gas)} for _, gas in txs]
        replies = {"eth_getBlockByNumber": block, "eth_getBlockReceipts": receipts}
        with patch.object(node_test, "value", lambda _url, method, _params: replies[method]):
            return node_test.geth_rewards("reference", "0x1", percentiles)

    def test_zero_tips_that_fill_the_lowest_quarter_give_a_zero_25th_percentile(self):
        # The case from Node test run 48669511307: zero tips hold 28% of the block's gas.
        txs = [(0, 28), (5, 72)]
        self.assertEqual(self.rewards(txs, 100, [25, 50, 75]), ["0x0", "0x5", "0x5"])

    def test_the_fee_cap_limits_the_tip(self):
        block = {"baseFeePerGas": hex(100), "gasUsed": hex(10),
                 "transactions": [{"maxPriorityFeePerGas": hex(50), "maxFeePerGas": hex(120)}]}
        replies = {"eth_getBlockByNumber": block, "eth_getBlockReceipts": [{"gasUsed": hex(10)}]}
        with patch.object(node_test, "value", lambda _url, method, _params: replies[method]):
            self.assertEqual(node_test.geth_rewards("reference", "0x1", [50]), [hex(20)])

    def test_an_empty_block_rewards_zero(self):
        self.assertEqual(self.rewards([], 0, [25, 75]), ["0x0", "0x0"])


if __name__ == "__main__":
    unittest.main()
