"""Tests for the Zipia payload encoding / transformation engine."""
from __future__ import annotations

import base64
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from agent.encoding import (
    EncodingError,
    EncodingResult,
    apply_chain,
    apply_chain_spec,
    augment_payloads_with_encoding,
    bytes_representation,
    cesu8_decode,
    cesu8_encode,
    combine_surrogates,
    decode_base64,
    decode_bytes,
    decode_html_entities,
    decode_surrogate_escapes,
    decode_unicode_escape,
    decode_utf16_units,
    encode_html_entities,
    encode_surrogate_pair_escapes,
    encode_text,
    encode_unicode_escape,
    encode_utf16_units,
    encode_utf16_units_text,
    encoding_chain_variants,
    encoding_variants_for_feedback,
    generate_encoding_variants,
    parse_byte_representation,
    parse_chain_spec,
    summarize_encoding_library,
    surrogate_pair_for_codepoint,
    url_decode,
    url_encode,
)
import agent as agent_pkg
from zipia_brain import normalize_payloads
from zipia_discovery import (
    NoveltyScorer,
    ensure_exploration_budget,
    generate_feedback_mutations,
    polyglot_first_probe,
    synthetic_novel_payloads,
)


class UrlEncodingTests(unittest.TestCase):
    def test_nested_levels_exact(self):
        self.assertEqual(url_encode("'", level=1), "%27")
        self.assertEqual(url_encode("'", level=2), "%2527")
        self.assertEqual(url_encode("'", level=3), "%252527")
        self.assertEqual(url_decode("%27"), "'")
        self.assertEqual(url_decode("%2527", level=2), "'")
        self.assertEqual(url_decode("%252527", level=3), "'")
        # Multi-byte UTF-8 nests each percent sign per level.
        self.assertEqual(url_encode("é", level=1), "%C3%A9")
        self.assertEqual(url_encode("é", level=2), "%25C3%25A9")
        self.assertEqual(url_encode("é", level=3), "%2525C3%2525A9")
        for level in (1, 2, 3):
            s = url_encode("'é OR 1=1--", level=level, scope="all")
            self.assertEqual(url_decode(s, level=level), "'é OR 1=1--")

    def test_all_non_alnum_key_and_custom_scopes(self):
        payload = "' OR 1=1--"
        self.assertEqual(
            url_encode(payload, level=1, scope="non_alnum"),
            "%27%20OR%201%3D1%2D%2D",
        )
        self.assertEqual(url_encode("abc", level=1, scope="all"), "%61%62%63")
        self.assertEqual(url_encode("'a<b", level=1, scope="key"), "%27a%3Cb")
        self.assertEqual(url_encode("'a<b", level=1, scope="custom", chars="<"), "'a%3Cb")
        self.assertEqual(url_encode("abc", level=1, chars="b"), "a%62c")
        self.assertEqual(url_encode("a-b", level=1, scope="key", safe="-"), "a-b")
        self.assertEqual(url_encode("'", level=1, hex_case="lower"), "%27")
        self.assertEqual(url_encode("<", level=1, hex_case="lower"), "%3c")
        self.assertEqual(url_encode("<", level=1, hex_case="upper"), "%3C")

    def test_partial_selection_first_indices_predicate_ratio(self):
        self.assertEqual(url_encode("abcdef", level=1, scope="all", first=2), "%61%62cdef")
        self.assertEqual(
            url_encode("abcdef", level=1, scope="all", indices=[0, 3]),
            "%61bc%64ef",
        )
        self.assertEqual(
            url_encode("abcdef", level=1, scope="all", predicate=lambda ch, i: i % 2 == 1),
            "a%62c%64e%66",
        )
        # partial double-encoded subset leaves unselected part raw
        partial = url_encode("' OR 1=1--", level=2, scope="all", first=3)
        self.assertTrue(partial.startswith("%2527%2520%254F"))
        self.assertTrue(partial.endswith(" 1=1--"))
        ratio = url_encode("abcdef", level=1, scope="all", ratio=0.5)
        self.assertEqual(ratio, "%61b%63d%65f")
        self.assertEqual(url_encode("abcdef", level=1, ratio=0), "abcdef")
        self.assertEqual(url_encode("abcdef", level=1, ratio=1, scope="all"), "%61%62%63%64%65%66")

    def test_space_as_plus_and_bytes_input(self):
        self.assertEqual(url_encode("a b", level=1, scope="all", space_as_plus=True), "%61+%62")
        self.assertEqual(url_encode("a b", level=2, scope="all", space_as_plus=True), "%2561%2B%2562")
        self.assertEqual(url_encode("a b", level=3, scope="all", space_as_plus=True), "%252561%252B%252562")
        self.assertEqual(url_decode("a+b"), "a b")
        self.assertEqual(url_decode("a+b", plus_as_space=False), "a+b")
        self.assertEqual(url_encode(b"' OR 1=1--", scope="non_alnum"), "%27%20OR%201%3D1%2D%2D")

    def test_malformed_decode_is_safe(self):
        self.assertEqual(url_decode("%"), "%")
        self.assertEqual(url_decode("%2"), "%2")
        self.assertEqual(url_decode("%ZZ%27"), "%ZZ'")
        self.assertEqual(url_decode("%2527", level=1), "%27")
        self.assertEqual(url_decode(""), "")


class UnicodeAndSurrogateTests(unittest.TestCase):
    def test_unicode_styles_and_roundtrip(self):
        src = "a'😀é"
        self.assertEqual(encode_unicode_escape("'", style="u4", scope="all"), "\\u0027")
        self.assertEqual(encode_unicode_escape("😀", style="u4", scope="all"), "\\uD83D\\uDE00")
        self.assertEqual(encode_unicode_escape("😀", style="percent_u", scope="all"), "%uD83D%uDE00")
        self.assertEqual(encode_unicode_escape("😀", style="u_braced", scope="all"), "\\u{1F600}")
        self.assertEqual(encode_unicode_escape("😀", style="u8", scope="all"), "\\U0001F600")
        self.assertEqual(encode_unicode_escape("é", style="u4", scope="non_ascii"), "\\u00E9")
        self.assertEqual(encode_unicode_escape("é", style="u4", scope="non_ascii", hex_case="lower"), "\\u00e9")
        self.assertEqual(encode_unicode_escape("a'é", style="u4", scope="key"), "a\\u0027é")
        for style in ("u4", "percent_u", "u_braced", "u8"):
            enc = encode_unicode_escape(src, style=style, scope="all")
            self.assertEqual(decode_unicode_escape(enc), src, (style, enc))
        self.assertEqual(decode_unicode_escape("\\uD83D\\uDE00"), "😀")
        self.assertEqual(decode_unicode_escape("%uD83D%uDE00"), "😀")
        self.assertEqual(decode_unicode_escape("\\u{1F600}"), "😀")
        self.assertEqual(decode_unicode_escape("\\U0001F600"), "😀")
        # malformed escapes remain untouched
        self.assertEqual(decode_unicode_escape("\\uZZZZ \\u{}"), "\\uZZZZ \\u{}")

    def test_utf16_units(self):
        units = encode_utf16_units("a😀")
        self.assertEqual(units, [0x61, 0xD83D, 0xDE00])
        self.assertEqual(decode_utf16_units(units), "a😀")
        self.assertEqual(encode_utf16_units_text("😀", style="u4"), "\\uD83D\\uDE00")
        self.assertEqual(encode_utf16_units_text("😀", style="percent_u"), "%uD83D%uDE00")
        with self.assertRaises(EncodingError):
            decode_utf16_units([0xDC00], errors="strict")
        self.assertEqual(decode_utf16_units([0xDC00], errors="replace"), "\ufffd")
        self.assertEqual(decode_utf16_units([0xDC00], errors="ignore"), "")
        self.assertEqual(decode_utf16_units([0xDC00], errors="surrogateescape"), "\udc00")

    def test_html_numeric_entities(self):
        self.assertEqual(encode_html_entities("'", style="hex", scope="all"), "&#x27;")
        self.assertEqual(encode_html_entities("'", style="decimal", scope="all"), "&#39;")
        self.assertEqual(encode_html_entities("'", style="decimal", scope="all", padding=4), "&#0039;")
        self.assertEqual(encode_html_entities("'", style="hex", scope="all", padding=4, hex_case="lower"), "&#x0027;")
        self.assertEqual(encode_html_entities("😀", style="hex", scope="all"), "&#x1F600;")
        self.assertEqual(
            encode_html_entities("😀", style="hex", scope="all", astral="surrogate_pair"),
            "&#xD83D;&#xDE00;",
        )
        self.assertEqual(encode_html_entities("<é", style="hex", scope="all", omit_semicolon=True), "&#x3C&#xE9")
        for style in ("hex", "decimal"):
            for astral in ("codepoint", "surrogate_pair"):
                src = "a'😀é<>"
                enc = encode_html_entities(src, style=style, scope="all", astral=astral, padding=3)
                self.assertEqual(decode_html_entities(enc), src)
        self.assertEqual(decode_html_entities("&#0039;&#x00027;&#x1F600;"), "''😀")
        self.assertEqual(decode_html_entities("&#xD83D;&#xDE00;"), "😀")
        self.assertEqual(decode_html_entities("&quot;x&amp;y"), '"x&y')
        self.assertEqual(decode_html_entities("&#xZZ; &#;"), "&#xZZ; &#;")

    def test_surrogate_pairs_and_cesu8(self):
        self.assertEqual(surrogate_pair_for_codepoint(0x1F600), (0xD83D, 0xDE00))
        self.assertEqual(combine_surrogates(0xD83D, 0xDE00), "😀")
        with self.assertRaises(EncodingError):
            combine_surrogates(0xDE00, 0xD83D)
        self.assertEqual(
            encode_surrogate_pair_escapes("a😀é", style="u4", scope="non_ascii"),
            "a\\uD83D\\uDE00\\u00E9",
        )
        self.assertEqual(
            encode_surrogate_pair_escapes("😀", style="percent_u"),
            "%uD83D%uDE00",
        )
        self.assertEqual(decode_surrogate_escapes("\\uD83D\\uDE00"), "😀")
        cesu = cesu8_encode("😀")
        self.assertEqual(cesu, b"\xed\xa0\xbd\xed\xb8\x80")
        self.assertEqual(cesu8_decode(cesu), "😀")
        self.assertEqual(cesu8_decode(b"a" + cesu + b"b"), "a😀b")
        # lone surrogate error handling
        with self.assertRaises(EncodingError):
            cesu8_encode("a\ud800b", errors="strict")
        with self.assertRaises(EncodingError):
            cesu8_decode(b"\xed\xa0\x80", errors="strict")
        for policy in ("replace", "ignore", "backslashreplace", "xmlcharrefreplace", "surrogateescape"):
            encoded = cesu8_encode("a\ud800b", errors=policy)
            decoded = cesu8_decode(encoded, errors="replace")
            self.assertIsInstance(decoded, str)
        self.assertEqual(cesu8_decode(b"\xed\xa0\x80", errors="replace"), "\ufffd")
        self.assertEqual(cesu8_decode(b"\xed\xa0\x80", errors="ignore"), "")

    def test_lone_surrogate_decode_policies(self):
        with self.assertRaises(EncodingError):
            decode_unicode_escape("\\uD83D", errors="strict")
        self.assertEqual(decode_unicode_escape("\\uD83D", errors="replace"), "\ufffd")
        self.assertEqual(decode_unicode_escape("\\uD83D", errors="ignore"), "")
        self.assertEqual(decode_unicode_escape("\\uD83D", errors="backslashreplace"), "\\uD83D")
        self.assertEqual(decode_unicode_escape("\\uD83D", errors="xmlcharrefreplace"), "&#55357;")
        self.assertEqual(decode_unicode_escape("\\uD83D", errors="surrogateescape"), "\ud83d")
        with self.assertRaises(EncodingError):
            decode_html_entities("&#xD83D;", errors="strict")
        self.assertEqual(decode_html_entities("&#xD83D;", errors="replace"), "\ufffd")


class Latin1AndByteTests(unittest.TestCase):
    def test_encoding_roundtrips_and_error_policies(self):
        src = "café"
        for enc in ("latin-1", "cp1252", "utf-8", "utf-16", "utf-16-le", "utf-16-be"):
            data = encode_text(src, enc, "strict")
            self.assertIsInstance(data, bytes)
            self.assertEqual(decode_bytes(data, enc, "strict"), src)
        self.assertEqual(encode_text("é", "latin-1"), b"\xe9")
        with self.assertRaises(EncodingError):
            encode_text("a😀", "latin-1", "strict")
        expected = {
            "replace": b"a?",
            "ignore": b"a",
            "backslashreplace": b"a\\U0001f600",
            "xmlcharrefreplace": b"a&#128512;",
            "surrogateescape": b"a?",
        }
        for policy, value in expected.items():
            self.assertEqual(encode_text("a😀", "latin-1", policy), value, policy)
        # Errors in decode never crash with explicit policies.
        self.assertEqual(decode_bytes(b"a\xff", "utf-8", "replace"), "a\ufffd")
        self.assertEqual(decode_bytes(b"a\xff", "utf-8", "ignore"), "a")
        self.assertEqual(decode_bytes(b"a\xff", "utf-8", "backslashreplace"), "a\\xff")
        self.assertEqual(decode_bytes(b"a\xff", "utf-8", "xmlcharrefreplace"), "a&#255;")
        self.assertEqual(decode_bytes(b"a\xff", "utf-8", "surrogateescape"), "a\udcff")
        with self.assertRaises(EncodingError):
            decode_bytes(b"a\xff", "utf-8", "strict")
        # utf-16 lone-surrogate bytes strict vs replace
        lone = b"\xff\xfe\x00\xd8"
        with self.assertRaises(EncodingError):
            decode_bytes(lone, "utf-16", "strict")
        self.assertIsInstance(decode_bytes(lone, "utf-16", "replace"), str)

    def test_byte_representations_and_parsing(self):
        src = "' OR 1=1--"
        self.assertEqual(bytes_representation(src, form="hex", uppercase=False), "27204f5220313d312d2d")
        self.assertEqual(bytes_representation(src, form="x_escape", uppercase=False), "\\x27\\x20\\x4f\\x52\\x20\\x31\\x3d\\x31\\x2d\\x2d")
        self.assertEqual(bytes_representation("'", form="url"), "%27")
        self.assertEqual(bytes_representation("'", form="base64"), base64.b64encode(b"'").decode())
        self.assertEqual(bytes_representation("'", form="base64url"), "Jw==")
        self.assertEqual(bytes_representation("'", form="raw"), b"'")
        self.assertEqual(bytes_representation("'", form="octal"), "\\047")
        self.assertEqual(bytes_representation("'", form="decimal"), "39")
        self.assertEqual(bytes_representation("'", form="c_array"), "{0x27}")
        self.assertEqual(parse_byte_representation("\\x27\\x20", form="x"), b"' ")
        self.assertEqual(parse_byte_representation("2720", form="hex"), b"' ")
        self.assertEqual(parse_byte_representation("%27%20", form="url"), b"' ")
        self.assertEqual(parse_byte_representation("39 32", form="decimal"), b"' ")
        self.assertEqual(parse_byte_representation("Jw==", form="base64"), b"'")
        self.assertEqual(decode_base64("Jw"), b"'")
        self.assertEqual(parse_byte_representation("\\x27", form="auto"), b"'")
        with self.assertRaises(EncodingError):
            parse_byte_representation("zz", form="hex", errors="strict")
        with self.assertRaises(EncodingError):
            decode_base64("!!!", errors="strict")
        self.assertEqual(decode_base64("!!!", errors="ignore"), b"")

    def test_bytes_vs_str_inputs_are_safe(self):
        self.assertEqual(url_decode(b"%27"), "'")
        self.assertEqual(encode_text(b"abc", "latin-1"), b"abc")
        self.assertEqual(decode_bytes("already text", "latin-1"), "already text")
        self.assertEqual(bytes_representation(b"'", form="hex"), "27")


class ChainTests(unittest.TestCase):
    def test_parser_and_chain_metadata(self):
        steps = parse_chain_spec("latin1 -> url(level=2, scope=non_alnum) -> unicode:u4")
        self.assertEqual([s["name"] for s in steps], ["latin1_encode", "url_encode", "encode_unicode_escape"])
        res = apply_chain_spec(
            "url(level=1, scope=non_alnum) -> unicode(style=u4, scope=all)",
            "' OR 1=1--",
        )
        self.assertIsInstance(res, EncodingResult)
        self.assertTrue(res.ok, res.error)
        self.assertEqual(res.value[:18], "\\u0025\\u0032\\u0037")
        self.assertEqual([s["name"] for s in res.metadata["steps"]], ["url_encode", "encode_unicode_escape"])
        self.assertTrue(res.metadata["roundtrip_ok"], res.metadata)
        for spec, src in (
            ("url:2", "' OR 1=1--"),
            ("unicode(style=u4, scope=all)", "a'😀é"),
            ("latin1 -> hex", "' OR 1=1--"),
            ("latin1 -> base64", "' OR 1=1--"),
            ("latin1 -> url_bytes", "' OR 1=1--"),
            ("utf8 -> url_bytes", "é' OR 1=1--"),
            ("unicode(style=u4, scope=all) -> url(level=1, scope=all)", "a'😀é"),
        ):
            r = apply_chain_spec(spec, src)
            self.assertTrue(r.ok, (spec, r.error))
            self.assertTrue(r.metadata.get("roundtrip_ok"), (spec, r.metadata))
            self.assertTrue(r.metadata.get("chain"))
        # Pipeline with bytes intermediate and decoding back to text.
        r = apply_chain("héllo", "utf8 -> base64 -> base64_decode -> utf8_decode")
        self.assertTrue(r.ok, r.error)
        self.assertEqual(r.value, "héllo")

    def test_chain_errors_do_not_raise(self):
        for spec in ("", "nope -> url", "url(level=2", "url(level=9)", "url(score=1)", "latin1 -> bogus"):
            res = apply_chain_spec(spec, "x")
            self.assertFalse(res.ok, spec)
            self.assertTrue(res.error_code, spec)
            self.assertTrue(res.error, spec)
        # Strict failure in a step returns ok=False instead of escaping.
        res = apply_chain_spec("latin1:strict", "😀")
        self.assertFalse(res.ok)
        self.assertEqual(res.error_code, "encode_error")
        # Non-strict policy succeeds.
        res = apply_chain_spec("latin1:xmlcharrefreplace -> hex", "😀")
        self.assertTrue(res.ok, res.error)
        self.assertEqual(res.value, "26233132383531323B")
        # Chain parser supports quoted params and list form.
        steps = parse_chain_spec("url(level=1, scope=custom, chars=\"'\")")
        self.assertEqual(steps[0]["params"]["chars"], "'")
        self.assertTrue(apply_chain("abc", [steps[0], {"name": "reverse_text"}]).ok)
        variants = encoding_chain_variants("'", ["url:1", "latin1 -> hex", "bad -> step"])
        self.assertEqual(len(variants), 3)
        self.assertEqual([v["ok"] for v in variants], [True, True, False])


class MutationIntegrationTests(unittest.TestCase):
    def test_generate_variants_has_all_families_and_lineage(self):
        variants = generate_encoding_variants(
            [{"payload": "' OR 1=1--", "category": "sqli"}],
            count=60,
        )
        families = {v["encoding"]["family"] for v in variants}
        self.assertTrue(
            {"url_full", "url_partial", "unicode", "latin1_bytes", "chain"}.issubset(families),
            families,
        )
        self.assertTrue(any(v.get("mutation") == "encoding_variant" for v in variants))
        for v in variants:
            self.assertEqual(v["parent_payload"], "' OR 1=1--")
            self.assertEqual(v["category"], "sqli")
            self.assertTrue(v["payload"])
            self.assertTrue(v["encoding"]["chain"])
            self.assertIn("technique", v)
        payloads = {v["payload"] for v in variants}
        self.assertIn("%27%20OR%201%3D1%2D%2D", payloads)
        self.assertIn("%2527%2520OR%25201%253D1%252D%252D", payloads)
        self.assertIn("%252527%252520OR%2525201%25253D1%25252D%25252D", payloads)
        # astral input produces surrogate / CESU-8 variants and error policies
        astral = generate_encoding_variants(["😀'"], count=80)
        astral_families = {v["encoding"]["family"] for v in astral}
        self.assertIn("surrogate", astral_families)
        self.assertIn("latin1_error_policy", astral_families)
        self.assertTrue(any("\\uD83D\\uDE00" in v["payload"] for v in astral))
        self.assertTrue(any("\\xed\\xa0\\xbd" in v["payload"] for v in astral))

    def test_augment_respects_count_and_avoids(self):
        items = [
            {"payload": "' OR 1=1--", "category": "sqli", "technique": "seed"},
            {"payload": "<svg/onload=confirm(1)>", "category": "xss", "technique": "seed"},
        ]
        out, summary = augment_payloads_with_encoding(items, count=4, url_position=True)
        self.assertEqual(len(out), 4)
        self.assertGreaterEqual(summary["added"], 1)
        self.assertTrue(any(p.get("encoding") for p in out))
        self.assertEqual(out[0]["payload"], "' OR 1=1--")
        # ensure existing payloads are preserved and avoid is respected
        out2, summary2 = augment_payloads_with_encoding(
            items,
            count=4,
            url_position=True,
            avoid=["%27%20OR%201%3D1%2D%2D"],
        )
        self.assertNotIn("%27%20OR%201%3D1%2D%2D", [p["payload"] for p in out2])
        self.assertEqual(len(out2), 4)
        # exact count cap with full list replaces trailing (non-polyglot) entries
        full = [dict(items[0]), dict(items[1]), {"payload": "poly", "category": "polyglot", "pinned": True}]
        out3, _ = augment_payloads_with_encoding(full, count=3, url_position=True)
        self.assertEqual(len(out3), 3)
        self.assertTrue(any(p["category"] == "polyglot" for p in out3))
        self.assertTrue(any(p.get("encoding") for p in out3))

    def test_discovery_synthetic_feedback_polyglot_integration(self):
        seeds = [
            {"payload": "' OR 1=1--", "category": "sqli", "technique": "seed"},
            {"payload": "0", "category": "sqli", "technique": "plain"},
        ]
        synth = synthetic_novel_payloads(seeds=seeds, count=10, url_position=True)
        self.assertTrue(any(p.get("mutation") == "encoding_variant" for p in synth), synth)
        enc_variants = [p for p in synth if p.get("mutation") == "encoding_variant"]
        self.assertTrue(all(p.get("parent_payload") and p.get("encoding") for p in enc_variants))
        normalized = normalize_payloads(synth, count=10, url_position=True)
        self.assertTrue(any(p.get("mutation") == "encoding_variant" for p in normalized))

        scorer = NoveltyScorer()
        items = [
            {"payload": "0", "category": "sqli", "technique": "plain"},
            {"payload": "admin", "category": "sqli", "technique": "plain"},
            {"payload": "' OR 1=1--", "category": "sqli", "technique": "classic"},
            {"payload": "undefined", "category": "xss", "technique": "plain"},
        ]
        budgeted, expl = ensure_exploration_budget(items, scorer, budget=0.5, url_position=True)
        self.assertEqual(len(budgeted), 4)
        self.assertGreaterEqual(expl["high_novelty"], expl["target"])

        feedback = [
            {
                "payload": "<script>alert(1)</script>",
                "category": "xss",
                "filter_behavior": "rejected",
                "signals": [],
            }
        ]
        muts = generate_feedback_mutations(feedback, count=8, url_position=True)
        enc_muts = [m for m in muts if m.get("encoding")]
        self.assertTrue(enc_muts, muts)
        for m in enc_muts:
            self.assertEqual(m["mutation"], "feedback_guided")
            self.assertEqual(m["parent_payload"], "<script>alert(1)</script>")
            self.assertTrue(m["mutation_reason"])
            self.assertIn("filter evasion", m["technique"])

        probes = polyglot_first_probe(
            [{"payload": "{{7*7}}", "category": "ssti", "technique": "t"}],
            fresh=True,
            count=4,
        )
        self.assertEqual(probes[0]["category"], "polyglot")
        self.assertTrue(any(p.get("mutation") == "encoding_variant" for p in probes[1:]))

        fb_variants = encoding_variants_for_feedback(feedback, count=3, url_position=True)
        self.assertTrue(fb_variants and all(v.get("parent_payload") for v in fb_variants))

    def test_zipia_worker_payload_plan_includes_encoded_variants(self):
        import zipia
        from zipia_auth import Identity

        class FakeBrain:
            def generate_payloads(self, context, count=8, focus=None, avoid=None, extra_rules=None, reasoning_tier="cheap"):
                return (
                    [{"payload": "' OR 1=1--", "category": "sqli", "technique": "brain seed"}],
                    "raw",
                )

        class FakeWorker:
            worker_id = "w1"

            def __init__(self):
                self.vault = None

            def activity(self, *a, **k):
                pass

        with tempfile.TemporaryDirectory() as tmp:
            engine = object.__new__(zipia.ZipiaTaskEngine)
            engine.args = SimpleNamespace(count=5, timeout=2, insecure=True, max_analyze_hits=4)
            engine.verify_tls = False
            engine.primary = Identity(name="primary")
            engine.secondary = None
            engine.base_cookie = ""
            engine.brain = FakeBrain()
            engine.work_root = tmp
            engine.vault = None
            engine._findings_store_ref = None
            engine._surface_cache = None
            engine._payload_lock = __import__("threading").Lock()
            engine._seen_payloads = {}
            engine._vault_matches = {}
            template = zipia.RequestTemplate(
                url="http://t.example/search?q=FUZZ",
                method="GET",
                headers=[],
                data=None,
                keyword="FUZZ",
            )
            intent = {"id": "intent:1", "label": "test", "data": {"focus": "sqli", "param": "q", "location": "query"}}
            payloads, _seconds, source = engine._payload_plan(template, {"status": 200}, intent, FakeWorker(), "intent:1")
            self.assertEqual(source, "brain")
            # U0: fresh injection point receives ONE normal single-family payload;
            # no polyglot-first prepend and no mechanical encoding batch.
            self.assertEqual(len(payloads), 1)
            self.assertNotEqual(payloads[0]["category"], "polyglot")
            self.assertFalse(any(p.get("mutation") == "encoding_variant" for p in payloads), payloads)
            self.assertIn(payloads[0]["category"], ("sqli", "xss", "ssti", "lfi", "cmdi", "nosqli", "generic"))

    def test_public_exports_and_error_handling_matrix(self):
        for name in (
            "url_encode",
            "url_decode",
            "encode_unicode_escape",
            "encode_html_entities",
            "encode_text",
            "decode_bytes",
            "apply_chain_spec",
            "generate_encoding_variants",
        ):
            self.assertTrue(hasattr(agent_pkg, name), name)
        lib = summarize_encoding_library()
        self.assertEqual(lib["url_levels"], [1, 2, 3])
        self.assertIn("strict", lib["error_policies"])
        # invalid params fail cleanly with structured EncodingError
        for fn in (
            lambda: url_encode("x", level=0),
            lambda: url_encode("x", scope="nope"),
            lambda: url_encode("x", scope="custom"),
            lambda: url_encode("x", ratio=2),
            lambda: encode_unicode_escape("x", style="bogus"),
            lambda: encode_html_entities("x", style="bogus"),
            lambda: encode_text("x", "no-such-codec"),
            lambda: decode_bytes(b"x", "no-such-codec"),
            lambda: encode_text("x", "latin-1", "bogus-policy"),
            lambda: bytes_representation("x", form="bogus"),
        ):
            with self.assertRaises(EncodingError):
                fn()
        # Generators swallow failures on odd inputs rather than raising.
        weird = generate_encoding_variants([None, 123, {"payload": None}, {"payload": ""}, b"bytes"], count=5)
        self.assertIsInstance(weird, list)
        self.assertEqual(generate_encoding_variants("x", count=0), [])
        self.assertEqual(url_encode(""), "")
        self.assertEqual(encode_text("", "latin-1"), b"")
        self.assertEqual(decode_bytes(b"", "latin-1"), "")
        self.assertEqual(apply_chain_spec("", "").ok, False)


if __name__ == "__main__":
    unittest.main()
