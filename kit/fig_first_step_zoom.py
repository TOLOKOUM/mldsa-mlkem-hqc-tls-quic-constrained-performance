#!/usr/bin/env python3
"""fig_first_step_zoom.py -- regenere la figure 'zoom lineaire du premier seuil' (7 familles des campagnes S et S2).
Usage : python3 fig_first_step_zoom.py [--repo DEPOT] [--out fig15_first_step_zoom.pdf]
Entrees (une ligne par cellule ; colonnes family, kind, chain_target, khat, ci_lo, ci_hi) :
  DEPOT/analysis_S/S_cells.csv                       familles TLS_1500, TLS_1280, QUIC_A, QUIC_B
  DEPOT/analysis_S2_TLS_IW4/S2_cells.csv             TLS_IW4
  DEPOT/analysis_S2_TLS_IW20/S2_cells.csv            TLS_IW20
  DEPOT/analysis_S2_QUIC_C/S2_cells.csv              QUIC_C
Seules les cellules kind == 'pad' sont tracees (le pont ML-DSA-44 de QUIC_C est exclu)."""
import argparse, os, numpy as np, pandas as pd, matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
ap = argparse.ArgumentParser(); ap.add_argument('--repo', default='.'); ap.add_argument('--out', default='fig15_first_step_zoom.pdf')
a = ap.parse_args(); R = a.repo
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 7.5, 'axes.labelsize': 7.5, 'axes.titlesize': 8, 'legend.fontsize': 6.8,
  'xtick.labelsize': 7, 'ytick.labelsize': 7, 'axes.spines.top': False, 'axes.spines.right': False, 'axes.linewidth': 0.7,
  'pdf.fonttype': 42, 'ps.fonttype': 42, 'axes.grid': True, 'grid.color': '#e4e4e4', 'grid.linewidth': 0.5})
BLUE, ORG = '#0072B2', '#D55E00'
def need(p):
    p = os.path.join(R, p)
    if not os.path.exists(p): raise SystemExit('fichier introuvable : ' + p)
    return pd.read_csv(p)
def take(df, fam):
    g = df[(df.family == fam) & (df.kind == 'pad')].sort_values('chain_target')
    if g.empty: raise SystemExit('aucune cellule pad pour la famille ' + fam)
    return g.chain_target.to_numpy(), g.khat.to_numpy(), g.ci_lo.to_numpy(), g.ci_hi.to_numpy()
S = need('analysis_S/S_cells.csv'); cells = {f: take(S, f) for f in ('TLS_1500', 'TLS_1280', 'QUIC_A', 'QUIC_B')}
for f in ('TLS_IW4', 'TLS_IW20', 'QUIC_C'): cells[f] = take(need('analysis_S2_%s/S2_cells.csv' % f), f)
# Constantes gelees avant les mesures (pre-enregistrements) :
# (borne basse, borne haute de l'encadrement observe ; marche predite ; libelle ; marche de la regle rivale ; libelle ; titre)
meta = {
 'TLS_1500': (11300, 11650, 11477, 'write-buffer rule', 12966, 'byte rule', 'TLS, MTU 1500,\nwindow 10 (S)'),
 'TLS_1280': (8600, 9100, 8929, 'write-buffer rule', 10766, 'byte rule', 'TLS, MTU 1280,\nwindow 10 (S)'),
 'QUIC_A': (5150, 5750, 5478, 'amplification rule', 10211, 'window-only rule', 'QUIC, X448+\nML-KEM-768 (S)'),
 'QUIC_B': (5500, 6100, 5861, 'amplification rule', 10594, 'window-only rule', 'QUIC, X25519+\nML-KEM-512 (S)'),
 'TLS_IW4': (3700, 4300, 4030, 'intervention rule', 11477, 'null (window 10)', 'TLS, window 4\n(S2)'),
 'TLS_IW20': (24450, 25050, 24790, 'intervention rule', 11477, 'null (window 10)', 'TLS, window 20\n(S2)'),
 'QUIC_C': (5400, 6000, 5736, 'amplification rule', 2206, 'null ($B_c$ 2,440)', 'QUIC, client flight\n3,660 B (S2)')}
fig, axs = plt.subplots(2, 4, figsize=(7.16, 3.9)); axs = axs.ravel()
for ax, f in zip(axs, meta):
    lo, hi, pr, pl, rv, rl, ti = meta[f]; x, k, cl, ch = cells[f]
    ax.axvspan(lo, hi, color='#d9ead3', alpha=0.9, lw=0)
    ax.axvline(pr, color=BLUE, lw=1.1, ls='-')
    c = (lo + hi) / 2; half = max(1800, (hi - lo) * 3); xl = (c - half, c + half)
    if xl[0] < rv < xl[1]: ax.axvline(rv, color=ORG, lw=1.1, ls='--')
    m = (x >= xl[0]) & (x <= xl[1])
    ax.errorbar(x[m], k[m], yerr=[(k - cl)[m], (ch - k)[m]], fmt='o', ms=3.2, color='#222', ecolor='#222', lw=0.8, capsize=1.2)
    ax.set_xlim(*xl); ax.set_ylim(-0.25, 1.3); ax.set_title(ti, fontsize=7.2)
    ax.ticklabel_format(axis='x', style='plain'); ax.set_xticks([int(round(v, -2)) for v in np.linspace(xl[0], xl[1], 3)])
    ax.set_xticklabels(['%.1f' % (v / 1000) for v in ax.get_xticks()])
    ax.set_xlabel('Chain size (kB, linear)')
    if f in ('TLS_1500', 'TLS_IW4'): ax.set_ylabel('$\\hat k$ (extra round trips)')
ax = axs[7]; ax.axis('off')
ax.legend(handles=[Patch(color='#d9ead3', label='observed bracket\nof the first step'), Line2D([], [], color=BLUE, lw=1.1, label='step predicted by\nthe stated rule'),
  Line2D([], [], color=ORG, lw=1.1, ls='--', label='rival rule or null\n(if within range)'), Line2D([], [], marker='o', ls='', color='#222', ms=3.2, label='khat, 95% block-\nbootstrap interval')],
  loc='center left', frameon=False, fontsize=6.4, bbox_to_anchor=(-0.55, 0.5))
fig.tight_layout(); fig.savefig(a.out); print('ecrit :', a.out)
