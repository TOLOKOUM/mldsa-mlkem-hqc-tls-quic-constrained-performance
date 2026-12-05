#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""posthoc_blocs.py -- POST HOC robustness checks (NOT pre-registered) for campaigns S2 and S3.

Run from the repository root, after extracting the Zenodo archives (captures_S2_*, captures_S3_*).
It re-uses the parsing and estimator of seuil_S2/analyse_S2.py (imported, not copied), so the per-block slopes
k_b are exactly those of the registered analysis; the only change is the resampling scheme.

  python3 kit/posthoc_blocs.py s2 [--boot 10000] [--seed 20261205] [--out analysis_posthoc]
      For each S2 family (TLS_IW4, TLS_IW20, QUIC_C): circular-run resampling of blocks, run lengths 1, 2, 4, 5.
      Reports, per run length: classifications unchanged w.r.t. the registered analysis (analysis_S2_<F>/S2_cells.csv)
      and the largest distance between a 95 % interval endpoint and the nearest integer, over the discriminating primary cells.
  python3 kit/posthoc_blocs.py s3 [--boot 20000] [--seed 20261205] [--out analysis_posthoc]
      Pairs block b of the treatment arm (PAD1) with block b of the control arm (PAD0), resamples block PAIRS
      (circular runs of 1, 2, 4, 5), and builds simultaneous 95 % bands for the contrast (95th percentile of the
      maximum absolute centred deviation over all padded sizes and the unpadded ML-DSA-65 bridge).
      Writes S3_paired_bands_L<k>.csv (L4 is the data of Fig. 4b).

Whatever this script prints is what the article must say: numbers in the text are checked against its output.
"""
import argparse, json, os, sys
import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "seuil_S2"))
import analyse_S2 as A   # registered estimator

RUNS = (1, 2, 4, 5)


def circ_idx(nb, B, L, rng):
    """B resamples of nb block indices made of circular runs of L consecutive blocks (L = 1: ordinary block bootstrap)."""
    nruns = -(-nb // L)
    starts = rng.integers(0, nb, size=(B, nruns))
    idx = (starts[:, :, None] + np.arange(L)[None, None, :]) % nb
    return idx.reshape(B, -1)[:, :nb]


def cell_matrix(root, pred_dir, metric="app_ms"):
    """blocks x cells matrix of per-block slopes k_b, built with the registered functions of analyse_S2.py."""
    pred = pd.read_csv(os.path.join(pred_dir, "predictions_frozen.csv"))
    fams = json.load(open(os.path.join(pred_dir, "constants_frozen.json")))["FAMILIES"]
    df = A.walk([root])
    F = A.Frame(df, fams, metric)
    cells = pred[pred.kind.isin(["pad", "bridge"])].reset_index(drop=True)
    cols = [A.k_per_block(F, r.family, r.sig, int(r.chain_target), fams[r.family]["sig"]) for r in cells.itertuples()]
    return cells, np.column_stack(cols), list(F.blocks)


def check_against_registered(cells, K, cells_csv):
    """The slopes rebuilt here must reproduce the registered point estimates, otherwise stop."""
    ref = pd.read_csv(cells_csv)
    est = np.nanmean(K, axis=0)
    nvalid = np.isfinite(K).sum(axis=0)
    est[nvalid < A.MIN_BLOCKS] = np.nan
    d = np.nanmax(np.abs(est - ref["khat"].to_numpy(float)))
    if not d < 1e-9:
        sys.exit("ABORT: rebuilt khat differs from %s (max |diff| = %.3g): do not use this output." % (cells_csv, d))
    return ref


def run_s2(a):
    os.makedirs(a.out, exist_ok=True)
    rng = np.random.default_rng(a.seed)
    allrows = []
    for fam in ("TLS_IW4", "TLS_IW20", "QUIC_C"):
        cells, K, blocks = cell_matrix("captures_S2_%s" % fam, "seuil_S2/freeze_S2_%s" % fam)
        ref = check_against_registered(cells, K, "analysis_S2_%s/S2_cells.csv" % fam)
        sel = ((cells.disc == 1) & (cells.tier == "primary") & (cells.kind == "pad")).to_numpy()
        est = np.nanmean(K, axis=0)
        nearest = np.rint(est)
        print("\n== %s : %d blocks, %d discriminating primary cells" % (fam, len(blocks), sel.sum()))
        for L in RUNS:
            idx = circ_idx(K.shape[0], a.boot, L, rng)
            with np.errstate(all="ignore"):
                M = np.nanmean(K[idx], axis=1)
            lo, hi = np.nanpercentile(M, 2.5, axis=0), np.nanpercentile(M, 97.5, axis=0)
            va = [A.verdict(l, h, r.k_a - A.TOL, r.k_a + A.TOL) for l, h, r in zip(lo, hi, cells.itertuples())]
            vb = [A.verdict(l, h, r.k_b - A.TOL, r.k_b + A.TOL) for l, h, r in zip(lo, hi, cells.itertuples())]
            same = [(x == y and u == v) for x, y, u, v in zip(va, ref.verdict_a, vb, ref.verdict_b)]
            dev = np.maximum(np.abs(lo - nearest), np.abs(hi - nearest))
            print("  run length %d : classifications unchanged %d/%d (discriminating) ; max endpoint distance to nearest integer %.4f"
                  % (L, int(np.sum(np.array(same)[sel])), int(sel.sum()), float(np.nanmax(dev[sel]))))
            allrows.append(dict(family=fam, run_length=L, n_disc=int(sel.sum()), n_unchanged=int(np.sum(np.array(same)[sel])),
                                max_endpoint_dev=float(np.nanmax(dev[sel]))))
    pd.DataFrame(allrows).to_csv(os.path.join(a.out, "S2_circular_runs.csv"), index=False)
    t = pd.DataFrame(allrows)
    print("\nOVERALL (3 families): classifications unchanged %d/%d for every run length: %s ; largest endpoint distance %.4f"
          % (t[t.run_length == 1].n_unchanged.sum(), t[t.run_length == 1].n_disc.sum(),
             sorted(t.groupby("run_length").n_unchanged.sum().to_dict().items()), t.max_endpoint_dev.max()))


def run_s3(a):
    os.makedirs(a.out, exist_ok=True)
    rng = np.random.default_rng(a.seed)
    c1, K1, b1 = cell_matrix("captures_S3_PAD1", "seuil_S3/freeze_S3_PAD1")
    c0, K0, b0 = cell_matrix("captures_S3_PAD0", "seuil_S3/freeze_S3_PAD0")
    check_against_registered(c1, K1, "analysis_S3_PAD1/S2_cells.csv")
    check_against_registered(c0, K0, "analysis_S3_PAD0/S2_cells.csv")
    key = lambda r: (r.sig, int(float(r.chain_target)), r.kind)
    i1 = {key(r): i for i, r in enumerate(c1.itertuples())}
    i0 = {key(r): i for i, r in enumerate(c0.itertuples())}
    common = sorted(set(i1) & set(i0), key=lambda k: (k[2] != "pad", k[1]))
    blocks = sorted(set(b1) & set(b0))
    r1 = [b1.index(b) for b in blocks]; r0 = [b0.index(b) for b in blocks]
    D = np.column_stack([K1[r1][:, i1[k]] - K0[r0][:, i0[k]] for k in common])          # paired by block index
    exp = np.array([float(c1.k_a[i1[k]]) - float(c0.k_a[i0[k]]) for k in common])
    est = np.nanmean(D, axis=0)
    nb = D.shape[0]
    print("paired blocks: %d ; cells: %d (%d padded + %d bridge) -- the article says eleven padded sizes + one unpadded configuration"
          % (nb, len(common), sum(k[2] == "pad" for k in common), sum(k[2] == "bridge" for k in common)))
    for L in RUNS:
        idx = circ_idx(nb, a.boot, L, rng)
        with np.errstate(all="ignore"):
            M = np.nanmean(D[idx], axis=1)
        c = float(np.nanpercentile(np.nanmax(np.abs(M - est), axis=1), 95))
        plo, phi = np.nanpercentile(M, 2.5, axis=0), np.nanpercentile(M, 97.5, axis=0)
        lo, hi = est - c, est + c
        ok = (lo >= exp - A.TOL) & (hi <= exp + A.TOL)
        print("  run length %d : common half-width %.4f ; cells whose simultaneous band lies in expected +-0.25 : %d/%d"
              % (L, c, int(ok.sum()), len(ok)))
        pd.DataFrame(dict(sig=[k[0] for k in common], chain_target=[k[1] for k in common], kind=[k[2] for k in common],
                          delta=est, expected=exp, pointwise_lo=plo, pointwise_hi=phi, band_lo=lo, band_hi=hi,
                          half_width=c, within_tolerance=ok.astype(int))).to_csv(os.path.join(a.out, "S3_paired_bands_L%d.csv" % L), index=False)
    print("Delta range over padded cells: [%.4f, %.4f]" % (np.nanmin(est[[k[2] == 'pad' for k in common]]), np.nanmax(est[[k[2] == 'pad' for k in common]])))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("which", choices=["s2", "s3"])
    ap.add_argument("--boot", type=int, default=None)
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--out", default="analysis_posthoc")
    a = ap.parse_args()
    if a.boot is None:
        a.boot = 10000 if a.which == "s2" else 20000
    (run_s2 if a.which == "s2" else run_s3)(a)


if __name__ == "__main__":
    main()
