from __future__ import annotations


def confusion(labels, predictions):
    tp = fp = tn = fn = 0
    for truth, guess in zip(labels, predictions):
        if truth == 1 and guess == 1:
            tp += 1
        elif truth == 0 and guess == 1:
            fp += 1
        elif truth == 0 and guess == 0:
            tn += 1
        else:
            fn += 1
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def scores(labels, predictions, probabilities=None):
    matrix = confusion(labels, predictions)
    tp, fp, tn, fn = matrix["tp"], matrix["fp"], matrix["tn"], matrix["fn"]
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (tp + tn) / len(labels) if labels else 0.0
    out = {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "confusion": matrix,
    }
    if probabilities is not None:
        out["pr_auc"] = round(pr_auc(labels, probabilities), 4)
        out["brier"] = round(
            sum((p - y) ** 2 for p, y in zip(probabilities, labels)) / len(labels), 4
        )
    return out


def pr_auc(labels, probabilities):
    pairs = sorted(zip(probabilities, labels), reverse=True)
    positives = sum(labels)
    if positives == 0:
        return 0.0
    tp = 0
    fp = 0
    area = 0.0
    previous_recall = 0.0
    for _, label in pairs:
        if label == 1:
            tp += 1
        else:
            fp += 1
        recall = tp / positives
        precision = tp / (tp + fp)
        area += (recall - previous_recall) * precision
        previous_recall = recall
    return area


def table(metrics):
    matrix = metrics["confusion"]
    return "\n".join([
        f"accuracy  {metrics['accuracy']:.4f}",
        f"precision {metrics['precision']:.4f}",
        f"recall    {metrics['recall']:.4f}",
        f"f1        {metrics['f1']:.4f}",
        f"pr_auc    {metrics.get('pr_auc', float('nan')):.4f}",
        f"tp {matrix['tp']}  fp {matrix['fp']}  tn {matrix['tn']}  fn {matrix['fn']}",
    ])
