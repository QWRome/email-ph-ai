"""
setup_dataset.py
────────────────
Prepare the Kaggle Phishing Email dataset for training.

USAGE
─────
1. Download 'Phishing_Email.csv' from
   https://www.kaggle.com/datasets/subhajournal/phishingemails
2. Place it inside  ./dataset/
3. Run:  python setup_dataset.py
"""

import os
import pandas as pd

DATASET_PATH = os.path.join('dataset', 'phishing_email.csv')


def setup():
    print("=" * 60)
    print("  Dataset Setup")
    print("=" * 60)

    if not os.path.exists(DATASET_PATH):
        print(f"[!] File not found: {DATASET_PATH}")
        return False

    df = pd.read_csv(DATASET_PATH)
    print(f"[+] Loaded {len(df)} rows")
    print(f"[+] Columns: {list(df.columns)}")

    # Detect text and label columns
    text_col = None
    label_col = None
    for col in df.columns:
        cl = col.strip().lower()
        if 'text' in cl or 'body' in cl or 'content' in cl or 'email' in cl and 'type' not in cl:
            text_col = col
        if 'type' in cl or 'label' in cl or 'class' in cl:
            label_col = col

    if not text_col or not label_col:
        # Fallback: assume first column is text, second is label
        text_col = df.columns[0]
        label_col = df.columns[1]

    print(f"[+] Text column: '{text_col}'")
    print(f"[+] Label column: '{label_col}'")

    # Drop nulls
    before = len(df)
    df = df.dropna(subset=[text_col, label_col])
    print(f"[+] Dropped {before - len(df)} null rows")

    # Show label distribution
    print(f"\n[+] Label distribution:")
    for label, count in df[label_col].value_counts().items():
        print(f"    {label}: {count}")

    print(f"\n[+] Dataset is ready for training.")
    return True


if __name__ == '__main__':
    setup()


"""
import os
import sys
import pandas as pd
import config
import db


def main():
    db.init_db()

    # ── locate raw CSV ───────────────────────────────────────
    candidates = [
        os.path.join(config.DATASET_DIR, "Phishing_Email.csv"),
        os.path.join(config.DATASET_DIR, "phishing_email.csv"),
        os.path.join(config.DATASET_DIR, "phishing_emails.csv"),
    ]
    raw_path = None
    for c in candidates:
        if os.path.isfile(c):
            raw_path = c
            break

    if raw_path is None:
        # try any CSV in dataset/
        for f in os.listdir(config.DATASET_DIR):
            if f.lower().endswith(".csv"):
                raw_path = os.path.join(config.DATASET_DIR, f)
                break

    if raw_path is None:
        print("ERROR: No CSV found in ./dataset/")
        print("Download from: https://www.kaggle.com/datasets/subhajournal/phishingemails")
        print("Then place the CSV inside the 'dataset/' folder.")
        sys.exit(1)

    print(f"[+] Found dataset: {raw_path}")

    # ── load & clean ─────────────────────────────────────────
    df = pd.read_csv(raw_path)
    print(f"[+] Raw rows: {len(df)}")
    print(f"[+] Columns : {list(df.columns)}")

    # detect columns
    text_col = None
    label_col = None
    for c in df.columns:
        cl = c.strip().lower()
        if "text" in cl or "body" in cl or "content" in cl or "message" in cl:
            text_col = c
        if "type" in cl or "label" in cl or "class" in cl:
            label_col = c

    if text_col is None:
        text_col = df.columns[0]
    if label_col is None:
        label_col = df.columns[-1]

    print(f"[+] Using text column  : '{text_col}'")
    print(f"[+] Using label column : '{label_col}'")

    # drop nulls
    df = df.dropna(subset=[text_col])
    df = df[df[text_col].str.strip().astype(bool)]

    # map labels → 0 / 1
    unique_labels = df[label_col].unique()
    print(f"[+] Unique labels: {unique_labels}")

    label_map = {}
    for lbl in unique_labels:
        ll = str(lbl).strip().lower()
        if "phish" in ll or "spam" in ll or "malicious" in ll or ll == "1":
            label_map[lbl] = 1
        else:
            label_map[lbl] = 0

    print(f"[+] Label mapping: {label_map}")
    df["label"] = df[label_col].map(label_map)
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)

    # deduplicate
    before = len(df)
    df = df.drop_duplicates(subset=[text_col])
    print(f"[+] Removed {before - len(df)} duplicates")

    # save cleaned
    clean_path = os.path.join(config.DATASET_DIR, "dataset_clean.csv")
    df[[text_col, "label"]].rename(
        columns={text_col: "text"}
    ).to_csv(clean_path, index=False)

    print(f"\n[✓] Cleaned dataset saved to {clean_path}")
    print(f"    Total samples : {len(df)}")
    print(f"    Phishing (1)  : {(df['label']==1).sum()}")
    print(f"    Legitimate (0): {(df['label']==0).sum()}")


if __name__ == "__main__":
    main()
"""