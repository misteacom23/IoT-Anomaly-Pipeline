# train_from_dataset.py
import os, argparse
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
import joblib

def load_zeek_conn(path):
    cols = None
    with open(path, 'r', errors='ignore') as f:
        for line in f:
            if line.startswith("#fields"):
                parts = line.strip().split("\t")
                cols = parts[1:]
                break
    if not cols:
        raise RuntimeError("Could not find #fields header")
    df = pd.read_csv(path, sep="\t", comment="#", header=None,
                     names=cols, engine="python", dtype=str,
                     na_values=["-",""])
    df = df.loc[:, ~df.columns.str.contains('^Unnamed')]
    return df

def to_float(s):
    try:
        return float(s)
    except Exception:
        return np.nan

def build_features(df):
    for c in ["duration","orig_bytes","resp_bytes","orig_pkts","resp_pkts"]:
        if c not in df.columns:
            df[c] = np.nan
        df[c] = df[c].map(to_float)
    duration = df["duration"].fillna(0.0).astype(float)
    orig_bytes = df["orig_bytes"].fillna(0.0).astype(float)
    resp_bytes = df["resp_bytes"].fillna(0.0).astype(float)
    pkts = df["orig_pkts"].fillna(0.0).astype(float) + df["resp_pkts"].fillna(0.0).astype(float)
    proto = df["proto"].fillna("").str.lower() if "proto" in df.columns else ""
    proto_tcp = (proto == "tcp").astype(float)
    proto_udp = (proto == "udp").astype(float)
    X = np.column_stack([duration, orig_bytes, resp_bytes, pkts, proto_tcp, proto_udp])
    mask = (X.sum(axis=1) > 0)
    X = X[mask]
    return X, mask

def estimate_contamination(df, mask):
    contam = 0.07
    for candidate in ["label", "detailed-label", "detailed_label"]:
        if candidate in df.columns:
            labs = df.loc[mask, candidate].fillna("").str.lower()
            is_anom = ~labs.str.contains("benign")
            if is_anom.any():
                frac = is_anom.mean()
                return float(np.clip(frac, 0.01, 0.3))
    return contam

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, help="Path to conn.log.labeled")
    ap.add_argument("--output", default="isolation_forest.joblib")
    args = ap.parse_args()

    df = load_zeek_conn(args.input)
    X, mask = build_features(df)
    contam = 0.1

    clf = IsolationForest(n_estimators=300, contamination=contam,
                          random_state=7, n_jobs=-1)
    clf.fit(X)
    joblib.dump(clf, args.output)
    print(f"Saved {args.output} with contamination={contam:.3f}, samples={X.shape[0]}")

if __name__ == "__main__":
    main()
