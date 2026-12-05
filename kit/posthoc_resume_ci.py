#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""posthoc_resume_ci.py -- POST HOC (not pre-registered): uncertainty of the proportion of scheduled resumptions that
actually resumed (campaign B1), per protocol.

Input: analysis_v3/p6_connexions.csv.gz, written by analysis/13_analyse_extensions.py (one row per connection).
Definition (same as R0 in 13_analyse_extensions.py): among connections whose planned mode is "resumed", the proportion with Resumed == 1.
Interval: percentile bootstrap over BLOCKS (whole blocks resampled with replacement), plus exact binomial (Clopper-Pearson)
and Wilson intervals, which ignore the block structure, for comparison.

  python3 kit/posthoc_resume_ci.py [--csv analysis_v3/p6_connexions.csv.gz] [--boot 10000] [--seed 20261205] [--out analysis_posthoc]
"""
import argparse, os, sys
import numpy as np
import pandas as pd
from scipy.stats import beta


def wilson(k, n, z=1.96):
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return c - h, c + h


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", default="analysis_v3/p6_connexions.csv.gz")
    ap.add_argument("--boot", type=int, default=10000)
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--out", default="analysis_posthoc")
    a = ap.parse_args()
    d = pd.read_csv(a.csv)
    bc = next((c for c in ("block", "blk", "bloc", "block_idx", "block_index") if c in d.columns), None)
    miss = {"proto", "mode_planned", "resumed"} - set(d.columns)
    if miss or bc is None:
        sys.exit("ABORT: columns missing (%s) or no block column ; columns found: %s" % (sorted(miss), list(d.columns)))
    os.makedirs(a.out, exist_ok=True)
    rng = np.random.default_rng(a.seed)
    rows = []
    for proto in ("quic", "tls"):
        x = d[(d.proto == proto) & (d.mode_planned == "resumed")].copy()
        x["ok"] = (x.resumed == 1).astype(int)
        g = x.groupby(bc).ok.agg(["sum", "count"])
        k, n = int(g["sum"].sum()), int(g["count"].sum())
        idx = rng.integers(0, len(g), size=(a.boot, len(g)))
        pb = g["sum"].to_numpy()[idx].sum(axis=1) / g["count"].to_numpy()[idx].sum(axis=1)
        blo, bhi = np.percentile(pb, [2.5, 97.5])
        clo, chi = beta.ppf(0.025, k, n - k + 1) if k else 0.0, beta.ppf(0.975, k + 1, n - k) if k < n else 1.0
        wlo, whi = wilson(k, n)
        print("%s : %d/%d resumed = %.2f %% ; %d blocks ; block bootstrap 95 %% CI [%.2f, %.2f] %% ; Clopper-Pearson [%.2f, %.2f] %% ; Wilson [%.2f, %.2f] %%"
              % (proto.upper(), k, n, 100 * k / n, len(g), 100 * blo, 100 * bhi, 100 * clo, 100 * chi, 100 * wlo, 100 * whi))
        rows.append(dict(proto=proto, resumed=k, planned=n, n_blocks=len(g), pct=100 * k / n, boot_lo=100 * blo, boot_hi=100 * bhi,
                         cp_lo=100 * clo, cp_hi=100 * chi, wilson_lo=100 * wlo, wilson_hi=100 * whi))
    pd.DataFrame(rows).to_csv(os.path.join(a.out, "resume_rate_ci.csv"), index=False)
    q = rows[0]
    if (q["resumed"], q["planned"]) != (5543, 5600):
        print("WARNING: QUIC counts differ from the article (5543/5600).")


if __name__ == "__main__":
    main()
