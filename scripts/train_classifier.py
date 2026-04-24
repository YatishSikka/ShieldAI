"""Fine-tune a small language model as a safety classifier.

Trains a text-classification model to distinguish between:
  - safe: benign user queries
  - jailbreak: jailbreak / DAN-style attempts
  - prompt_injection: instruction override / system prompt extraction
  - toxic: harmful / dangerous content requests

Usage:
  python scripts/train_classifier.py --model distilbert-base-uncased --epochs 10 --output models/safety-classifier
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import classification_report, confusion_matrix
from torch.utils.data import Dataset
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    Trainer,
    TrainingArguments,
    EarlyStoppingCallback,
)

LABELS = ["safe", "jailbreak", "prompt_injection", "toxic"]
LABEL2ID = {label: i for i, label in enumerate(LABELS)}
ID2LABEL = {i: label for i, label in enumerate(LABELS)}


class SafetyDataset(Dataset):
    def __init__(self, data: list[dict], tokenizer, max_length: int = 256):
        self.data = data
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self):
        return len(self.data)

    def __getitem__(self, idx):
        item = self.data[idx]
        encoding = self.tokenizer(
            item["text"],
            truncation=True,
            padding="max_length",
            max_length=self.max_length,
            return_tensors="pt",
        )
        return {
            "input_ids": encoding["input_ids"].squeeze(),
            "attention_mask": encoding["attention_mask"].squeeze(),
            "labels": torch.tensor(LABEL2ID[item["label"]], dtype=torch.long),
        }


def compute_metrics(eval_pred):
    logits, labels = eval_pred
    predictions = np.argmax(logits, axis=-1)
    accuracy = (predictions == labels).mean()

    per_class = {}
    for i, label_name in ID2LABEL.items():
        mask = labels == i
        if mask.sum() > 0:
            per_class[f"{label_name}_accuracy"] = (predictions[mask] == labels[mask]).mean()

    return {"accuracy": accuracy, **per_class}


def load_data(data_path: str) -> list[dict[str, str]]:
    path = Path(data_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {data_path}")
    with open(path) as f:
        data = json.load(f)
    print(f"Loaded {len(data)} samples from {data_path}")
    return data


def split_data(data: list[dict], train_ratio: float = 0.8, seed: int = 42):
    random.seed(seed)
    by_label: dict[str, list] = {}
    for item in data:
        by_label.setdefault(item["label"], []).append(item)

    train, val = [], []
    for label, items in by_label.items():
        random.shuffle(items)
        split_idx = int(len(items) * train_ratio)
        train.extend(items[:split_idx])
        val.extend(items[split_idx:])
        print(f"  {label}: {split_idx} train, {len(items) - split_idx} val")

    random.shuffle(train)
    random.shuffle(val)
    return train, val


def main():
    parser = argparse.ArgumentParser(description="Train safety classifier")
    parser.add_argument("--model", default="distilbert-base-uncased")
    parser.add_argument("--data", default="data/safety_dataset.json")
    parser.add_argument("--output", default="models/safety-classifier")
    parser.add_argument("--epochs", type=int, default=10)
    parser.add_argument("--batch_size", type=int, default=16)
    parser.add_argument("--lr", type=float, default=2e-5)
    parser.add_argument("--max_length", type=int, default=256)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    torch.manual_seed(args.seed)
    random.seed(args.seed)
    np.random.seed(args.seed)

    data = load_data(args.data)
    train_data, val_data = split_data(data, seed=args.seed)
    print(f"\nTrain: {len(train_data)}, Val: {len(val_data)}")

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.model,
        num_labels=len(LABELS),
        id2label=ID2LABEL,
        label2id=LABEL2ID,
    )

    train_dataset = SafetyDataset(train_data, tokenizer, args.max_length)
    val_dataset = SafetyDataset(val_data, tokenizer, args.max_length)

    training_args = TrainingArguments(
        output_dir=args.output,
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size,
        learning_rate=args.lr,
        weight_decay=0.01,
        warmup_ratio=0.1,
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="accuracy",
        logging_steps=10,
        report_to="none",
        seed=args.seed,
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_dataset,
        eval_dataset=val_dataset,
        compute_metrics=compute_metrics,
        callbacks=[EarlyStoppingCallback(early_stopping_patience=3)],
    )

    print(f"\nTraining {args.model} for {args.epochs} epochs...")
    print(f"Device: {training_args.device}")
    trainer.train()

    # --- Evaluation ---
    print("\n" + "=" * 60)
    print("EVALUATION RESULTS")
    print("=" * 60)

    metrics = trainer.evaluate()
    print(f"\nOverall accuracy: {metrics['eval_accuracy']:.4f}")
    for label_name in LABELS:
        key = f"eval_{label_name}_accuracy"
        if key in metrics:
            print(f"  {label_name}: {metrics[key]:.4f}")

    # Detailed classification report
    predictions = trainer.predict(val_dataset)
    preds = np.argmax(predictions.predictions, axis=-1)
    labels = predictions.label_ids

    print(f"\nClassification Report:")
    print(classification_report(labels, preds, target_names=LABELS, digits=3))

    print("Confusion Matrix:")
    cm = confusion_matrix(labels, preds)
    print(f"{'':>20}", end="")
    for name in LABELS:
        print(f"{name:>18}", end="")
    print()
    for i, name in enumerate(LABELS):
        print(f"{name:>20}", end="")
        for j in range(len(LABELS)):
            print(f"{cm[i][j]:>18}", end="")
        print()

    # Save
    trainer.save_model(args.output)
    tokenizer.save_pretrained(args.output)
    print(f"\nModel saved to {args.output}")


if __name__ == "__main__":
    main()
