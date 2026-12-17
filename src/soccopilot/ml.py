from __future__ import annotations

import json
import math
from pathlib import Path


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    exp = math.exp(z)
    return exp / (1.0 + exp)


class Booster:
    def __init__(self, rounds=140, depth=3, learning_rate=0.18, reg_lambda=1.0,
                 min_hess=1.0, min_rows=4, max_thresholds=24):
        self.rounds = rounds
        self.depth = depth
        self.learning_rate = learning_rate
        self.reg_lambda = reg_lambda
        self.min_hess = min_hess
        self.min_rows = min_rows
        self.max_thresholds = max_thresholds
        self.base = 0.0
        self.trees = []
        self.features = []

    def _grow(self, rows, grad, hess, idx, depth):
        total_grad = sum(grad[i] for i in idx)
        total_hess = sum(hess[i] for i in idx)
        leaf = {"v": -total_grad / (total_hess + self.reg_lambda)}
        if depth >= self.depth or len(idx) < 2 * self.min_rows:
            return leaf

        best = None
        width = len(rows[0])
        for feature in range(width):
            values = sorted({rows[i][feature] for i in idx})
            if len(values) < 2:
                continue
            if len(values) > self.max_thresholds + 1:
                stride = (len(values) - 1) / self.max_thresholds
                values = sorted({values[min(len(values) - 1, int(round(k * stride)))]
                                 for k in range(self.max_thresholds + 1)})
            for low, high in zip(values, values[1:]):
                threshold = (low + high) / 2.0
                left_grad = left_hess = right_grad = right_hess = 0.0
                for i in idx:
                    if rows[i][feature] <= threshold:
                        left_grad += grad[i]
                        left_hess += hess[i]
                    else:
                        right_grad += grad[i]
                        right_hess += hess[i]
                if left_hess < self.min_hess or right_hess < self.min_hess:
                    continue
                gain = (left_grad * left_grad / (left_hess + self.reg_lambda)
                        + right_grad * right_grad / (right_hess + self.reg_lambda)
                        - total_grad * total_grad / (total_hess + self.reg_lambda))
                if best is None or gain > best[0]:
                    best = (gain, feature, threshold)

        if best is None or best[0] <= 1e-7:
            return leaf

        _, feature, threshold = best
        left_idx = [i for i in idx if rows[i][feature] <= threshold]
        right_idx = [i for i in idx if rows[i][feature] > threshold]
        if len(left_idx) < self.min_rows or len(right_idx) < self.min_rows:
            return leaf

        return {
            "f": feature,
            "t": threshold,
            "l": self._grow(rows, grad, hess, left_idx, depth + 1),
            "r": self._grow(rows, grad, hess, right_idx, depth + 1),
        }

    def _value(self, tree, row):
        while "v" not in tree:
            tree = tree["l"] if row[tree["f"]] <= tree["t"] else tree["r"]
        return tree["v"]

    def fit(self, rows, labels):
        count = len(rows)
        positive = sum(labels)
        prior = (positive + 0.5) / (count + 1.0)
        self.base = math.log(prior / (1.0 - prior))
        scores = [self.base] * count
        self.trees = []
        for _ in range(self.rounds):
            probs = [_sigmoid(score) for score in scores]
            grad = [probs[i] - labels[i] for i in range(count)]
            hess = [max(1e-6, probs[i] * (1.0 - probs[i])) for i in range(count)]
            tree = self._grow(rows, grad, hess, list(range(count)), 0)
            self.trees.append(tree)
            for i in range(count):
                scores[i] += self.learning_rate * self._value(tree, rows[i])
        return self

    def predict_one(self, row) -> float:
        score = self.base + self.learning_rate * sum(self._value(tree, row) for tree in self.trees)
        return _sigmoid(score)

    def predict(self, rows) -> list[float]:
        return [self.predict_one(row) for row in rows]

    def save(self, path, feature_names=None):
        payload = {
            "kind": "gradient_boosting",
            "params": {"rounds": self.rounds, "depth": self.depth,
                       "learning_rate": self.learning_rate, "reg_lambda": self.reg_lambda,
                       "min_hess": self.min_hess, "min_rows": self.min_rows,
                       "max_thresholds": self.max_thresholds},
            "base": self.base,
            "trees": self.trees,
            "features": feature_names or self.features,
        }
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload))
        return target

    @classmethod
    def load(cls, path):
        payload = json.loads(Path(path).read_text())
        model = cls(**payload["params"])
        model.base = payload["base"]
        model.trees = payload["trees"]
        model.features = payload.get("features", [])
        return model
