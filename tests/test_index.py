import unittest

from soccopilot.rag.index import HybridIndex
from soccopilot.rag import embed


class IndexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = HybridIndex.from_kb("kb")

    def test_chunks_loaded(self):
        kinds = {chunk["kind"] for chunk in self.index.chunks}
        self.assertEqual(kinds, {"attack", "sigma", "nist", "runbook"})
        self.assertGreater(len(self.index.chunks), 30)

    def test_brute_force_retrieval(self):
        results = self.index.search("sshd failed password for root from 203.0.113.45 many attempts", k=3)
        self.assertEqual(results[0]["chunk"]["technique"], "T1110")

    def test_encoded_powershell_retrieval(self):
        results = self.index.search("powershell -nop -w hidden -enc base64 payload", k=3)
        self.assertEqual(results[0]["chunk"]["technique"], "T1059")

    def test_hint_boost_changes_order(self):
        query = "outbound connection to a new destination"
        plain = self.index.search(query, k=5)
        boosted = self.index.search(query, k=5, technique_hint=["T1071"])
        self.assertEqual(boosted[0]["chunk"]["technique"], "T1071")
        self.assertGreaterEqual(boosted[0]["score"], plain[0]["score"])

    def test_kind_filter(self):
        results = self.index.search("containment isolation", k=3, kind="runbook")
        self.assertTrue(results)
        self.assertTrue(all(item["chunk"]["kind"] == "runbook" for item in results))

    def test_vectors_normalised(self):
        vector = embed.vectorize("failed password for root")
        norm = sum(value * value for value in vector.values()) ** 0.5
        self.assertAlmostEqual(norm, 1.0, places=6)

    def test_self_similarity_is_one(self):
        vector = embed.vectorize("ssh brute force")
        self.assertAlmostEqual(embed.cosine(vector, vector), 1.0, places=6)


if __name__ == "__main__":
    unittest.main()
