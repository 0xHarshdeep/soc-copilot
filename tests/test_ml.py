import unittest

from soccopilot.ml import Booster
from soccopilot import features, datagen, dataset


def synthetic(seed=7):
    rows, labels = [], []
    for index in range(120):
        strong = index % 2 == 0
        rows.append([
            0.9 if strong else 0.1,
            1.0 if strong else 0.0,
            (index % 5) / 5.0,
        ])
        labels.append(1 if strong else 0)
    return rows, labels


class BoosterTests(unittest.TestCase):
    def test_separable_data_learns(self):
        rows, labels = synthetic()
        model = Booster(rounds=30, depth=3).fit(rows, labels)
        probabilities = model.predict(rows)
        accuracy = sum((p >= 0.5) == bool(y) for p, y in zip(probabilities, labels)) / len(labels)
        self.assertGreater(accuracy, 0.9)

    def test_save_load_roundtrip(self):
        rows, labels = synthetic()
        model = Booster(rounds=20).fit(rows, labels)
        path = "/tmp/opencode/booster-test.json"
        model.save(path, ["a", "b", "c"])
        reloaded = Booster.load(path)
        left = model.predict(rows[:10])
        right = reloaded.predict(rows[:10])
        for a, b in zip(left, right):
            self.assertAlmostEqual(a, b, places=9)

    def test_real_corpus_beats_chance(self):
        records = datagen.build(count_attack=60, count_benign=60, seed=11)
        parts = dataset.stratified_split(records)
        x_train, y_train, _ = features.build_dataset(parts["train"])
        x_test, y_test, _ = features.build_dataset(parts["test"])
        model = Booster(rounds=40).fit(x_train, y_train)
        predictions = [1 if p >= 0.5 else 0 for p in model.predict(x_test)]
        accuracy = sum(1 for a, b in zip(predictions, y_test) if a == b) / len(y_test)
        self.assertGreater(accuracy, 0.75)


if __name__ == "__main__":
    unittest.main()
