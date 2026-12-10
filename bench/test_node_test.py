"""Check how the final node test classifies a pair of JSON-RPC replies."""

import unittest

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
        self.assertEqual(classify(error(AVAILABILITY_CODE), result("0x1"))[0], "unavailable")

    def test_another_refusal_from_litepulse_is_different(self):
        self.assertEqual(classify(error(-32602), result("0x1"))[0], "different")

    def test_a_reference_refusal_is_unavailable(self):
        self.assertEqual(classify(result("0x1"), error(-32603))[0], "unavailable")

    def test_both_refusing_is_the_same(self):
        self.assertEqual(classify(error(-32000), error(3, "execution reverted"))[0], "same")

    def test_no_reply_is_unavailable(self):
        self.assertEqual(classify(None, result("0x1"))[0], "unavailable")
        self.assertEqual(classify(result("0x1"), None)[0], "unavailable")


class PaddedTest(unittest.TestCase):
    def test_an_address_becomes_one_lowercase_abi_word(self):
        word = padded("0xABCDEF0000000000000000000000000000000001")
        self.assertEqual(len(word), 2 + 64)
        self.assertTrue(word.endswith("abcdef0000000000000000000000000000000001"))


if __name__ == "__main__":
    unittest.main()
