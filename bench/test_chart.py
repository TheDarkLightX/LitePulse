"""Check the comparison figure: every compared kind is drawn, deterministically, as well-formed SVG."""

from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
import xml.etree.ElementTree as ElementTree

import chart

SVG = "{http://www.w3.org/2000/svg}"


def stratum(endpoint, phase, scenario, method, go_ns, rust_ns, *, compared=8, interval=None, verdict="no difference shown"):
    return {"endpoint": endpoint, "phase": phase, "scenario": scenario, "method": method, "compared": compared,
            "upstream_latency_ns": {"median": go_ns}, "candidate_latency_ns": {"median": rust_ns},
            "ratio_of_medians": go_ns / rust_ns if compared else None, "bootstrap_95": interval, "verdict": verdict}


def summary(**extra):
    # Artificial values chosen to exercise each branch; they describe no measurement.
    return {"schema": chart.SUMMARY_SCHEMA, "speed_ratio_suppression": None, "strata": [
        stratum("E3", "cold", "balance", "eth_getBalance", 90_000_000, 30_000_000, interval=[2.5, 3.5],
                verdict="at least 2x faster"),
        stratum("E1", "warm", "balance", "eth_getBalance", 1_200_000, 1_000_000, interval=[1.05, 1.4], verdict="faster"),
        stratum("E3", "cold", "estimate_transfer", "eth_estimateGas", 40_000_000, 60_000_000, interval=[0.5, 0.8],
                verdict="slower"),
        stratum("E2", "cold", "logs", "eth_getLogs", 9_000_000, 9_500_000, interval=[0.8, 1.2]),
        stratum("E2", "warm", "receipt", "eth_getTransactionReceipt", 5_000_000, 500_000, compared=5),
        stratum("E9", "later", "new_kind", "eth_newMethod", 2_000_000, 1_000_000, interval=[1.5, 2.5], verdict="faster"),
        {**stratum("E2", "cold", "gas_price", "eth_gasPrice", 1, 1, compared=0),
         "upstream_latency_ns": {"median": None}, "candidate_latency_ns": {"median": None}},
    ], **extra}


def texts(document):
    return ["".join(node.itertext()) for node in ElementTree.fromstring(document).iter(SVG + "text")]


class ChartTest(unittest.TestCase):
    def draw(self, data, theme="light"):
        return chart.render(data, theme, "Go service", "LitePulse (Rust)", "test")

    def test_every_compared_kind_is_drawn_once_and_none_without_pairs(self):
        labels = texts(self.draw(summary()))
        for name in ("Balance", "Gas estimate, plain transfer", "Logs of one block", "Transaction receipt"):
            self.assertIn(name, labels)
        self.assertEqual(labels.count("Balance"), 2)  # asked again, and asked for the first time
        self.assertIn("new_kind (eth_newMethod)", labels)  # a kind the table does not name keeps its raw name
        self.assertFalse(any("gas_price" in label for label in labels))
        rows = sum(len(items) for _, items in chart.rows(summary()))
        self.assertEqual(rows, 6)

    def test_order_is_fixed_and_independent_of_the_results(self):
        data = summary()
        expected = [(title, [name for name, _ in items]) for title, items in chart.rows(data)]
        data["strata"].reverse()
        for row in data["strata"]:
            if row["compared"]:
                row["ratio_of_medians"] = 1 / row["ratio_of_medians"]
        self.assertEqual([(title, [name for name, _ in items]) for title, items in chart.rows(data)], expected)
        self.assertEqual(expected[0][0], dict(chart.GROUPS)["E1", "warm"])

    def test_verdict_words_and_missing_intervals(self):
        labels = texts(self.draw(summary()))
        for words in ("at least 2× faster", "faster", "slower", "no difference shown", "too few pairs"):
            self.assertIn(words, labels)
        self.assertIn("3.0×", labels)
        self.assertIn("2.5–3.5×", labels)
        self.assertIn("0.67×", labels)
        ranked = texts(self.draw(summary(speed_ratio_suppression="traced")))
        self.assertIn("not ranked", ranked)
        self.assertNotIn("at least 2× faster", ranked[6:])  # only the footnote may name the words

    def test_svg_is_well_formed_deterministic_and_text_never_wears_a_series_colour(self):
        for theme, colors in chart.THEMES.items():
            first = self.draw(summary(), theme)
            self.assertEqual(first, self.draw(summary(), theme))
            root = ElementTree.fromstring(first)
            series = {colors["upstream"], colors["candidate"]}
            self.assertTrue(all(node.attrib["fill"] not in series for node in root.iter(SVG + "text")))
            dots = [node for node in root.iter(SVG + "circle") if node.attrib["fill"] in series]
            self.assertEqual(len(dots), 2 * 6 + 2)  # two per row and two in the legend
            self.assertTrue(all(float(node.attrib["r"]) >= 4 for node in dots))

    def test_table_has_the_figure_rows_in_the_same_order_and_words(self):
        data = summary()
        lines = chart.table(data, "Go service", "LitePulse (Rust)").splitlines()
        body = [line.split("|")[1].strip() for line in lines[2:]]
        expected = []
        for title, items in chart.rows(data):
            expected.append(f"**{title}**")
            expected.extend(name for name, _ in items)
        self.assertEqual(body, expected)
        self.assertIn("| Balance | 90.0 | 30.0 | **3.0×** | 2.5–3.5× | **at least 2× faster** | 8 |", lines)
        self.assertIn("| Gas estimate, plain transfer | 40.0 | 60.0 | 0.67× | 0.50–0.80× | slower | 8 |", lines)
        self.assertIn("| Transaction receipt | 5.00 | 0.50 | 10× | — | too few pairs | 5 |", lines)
        ranked = chart.table(summary(speed_ratio_suppression="traced"), "Go service", "LitePulse (Rust)")
        self.assertNotIn("**at least", ranked)
        self.assertIn("not ranked", ranked)

    def test_rounding_keeps_a_ratio_just_under_two_visible(self):
        self.assertEqual(chart.multiple(1.96), "1.96×")
        self.assertEqual(chart.multiple(1.996), "2.0×")
        self.assertEqual(chart.multiple(9.978), "10×")
        self.assertEqual(chart.multiple(35.5), "36×")

    def test_command_writes_both_themes_and_refuses_another_schema(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "summary.json").write_text(json.dumps(summary()))
            self.assertEqual(chart.main([str(root / "summary.json"), "--out", str(root / "figure")]), 0)
            self.assertEqual(sorted(path.name for path in (root / "figure").iterdir()),
                             ["comparison-dark.svg", "comparison-light.svg"])
            (root / "other.json").write_text(json.dumps({"schema": "something-else", "strata": []}))
            self.assertEqual(chart.main([str(root / "other.json"), "--out", str(root / "none")]), 1)


if __name__ == "__main__":
    unittest.main()
