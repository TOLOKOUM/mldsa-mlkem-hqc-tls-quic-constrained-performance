#!/usr/bin/env python3
"""
analyse_causes_echecs.py -- classe les échecs QUIC sous charge à partir des lignes LOADCONN
ENRICHIES par quics_load_diag (champs conn, hs_done, close, tstatus, terr, perr, dur_ms, to).

Deux dimensions, enregistrées séparément (stade atteint / origine de la fermeture) :
  stade  : "avant_handshake" (conn=0 et hs_done=0), "pendant_handshake" (conn=0 mais un événement
           de fermeture a eu lieu après progression), "apres_handshake" (conn=1 mais ok=0)
           -- ici : conn=0 -> pas de CONNECTED ; conn=1 & ok=0 -> application non prête.
  origine: close=transport|peer|timeout|none, avec tstatus / terr / perr bruts.
Aucune cause n'est déduite d'une durée : seuls les codes réellement journalisés comptent.

Usage : python3 analyse_causes_echecs.py DOSSIER_DES_LOGS [--glob 'handshake_quic_single_*.log'] [--csv sortie.csv]
Le nom de fichier doit contenir  single_<sig>_<kem>_...block<N>of  (comme dans la campagne B3) ;
sinon la configuration est notée 'inconnue'.
"""
import argparse, collections, csv, glob, os, re, sys

kv = re.compile(r"(\w+)=(\S+)")
name_re = re.compile(r"single_([A-Za-z0-9]+)_(.+?)_none__.*block(\d+)of")


def stage(t):
    ok, conn = t.get("ok") == "1", t.get("conn") == "1"
    if ok:
        return "reussie"
    if not conn:
        return "avant_CONNECTED"
    return "apres_CONNECTED_app_non_prete"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dossier")
    ap.add_argument("--glob", default="handshake_quic_single_*.log")
    ap.add_argument("--csv", default="causes_echecs.csv")
    a = ap.parse_args()
    C = collections.Counter()
    D = collections.defaultdict(list)
    tot = collections.Counter()
    nfiles = nlines = nold = 0
    for p in sorted(glob.glob(os.path.join(a.dossier, a.glob))):
        m = name_re.search(os.path.basename(p))
        cfg = (m.group(1), m.group(2)) if m else ("inconnue", "inconnue")
        nfiles += 1
        for ln in open(p, errors="replace"):
            if not ln.startswith("LOADCONN"):
                continue
            t = dict(kv.findall(ln))
            nlines += 1
            if "close" not in t:
                nold += 1            # ligne ancienne (sans diagnostic)
                continue
            c = int(t["conc"])
            tot[(cfg, c)] += 1
            if t["ok"] == "1":
                continue
            key = (cfg, c, stage(t), t["close"], t.get("tstatus", "?"), t.get("terr", "?"), t.get("perr", "?"))
            C[key] += 1
            try:
                D[key].append(float(t["dur_ms"]))
            except (KeyError, ValueError):
                pass
    if nold:
        print("ATTENTION : %d lignes LOADCONN sans champs de diagnostic (ancien client) ignorées" % nold, file=sys.stderr)
    rows = []
    print("fichiers=%d lignes=%d" % (nfiles, nlines))
    print("sig/kem                 c  tentatives  stade                         close      tstatus      terr     perr     n   %des_tentatives  durée_médiane_ms")
    for key in sorted(C, key=lambda k: (k[0], k[1], -C[k])):
        cfg, c, st, cl, ts, te, pe = key
        n = C[key]
        d = sorted(D[key])
        med = d[len(d) // 2] if d else float("nan")
        pct = 100.0 * n / tot[(cfg, c)]
        rows.append([cfg[0], cfg[1], c, tot[(cfg, c)], st, cl, ts, te, pe, n, "%.2f" % pct, "%.1f" % med])
        print("%-22s %3d %10d  %-28s %-9s %-11s %-8s %-8s %5d %8.2f %10.1f"
              % ("%s/%s" % cfg, c, tot[(cfg, c)], st, cl, ts, te, pe, n, pct, med))
    with open(a.csv, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["sig", "kem", "conc", "tentatives", "stade", "close", "tstatus", "terr", "perr", "n", "pct", "dur_med_ms"])
        w.writerows(rows)


if __name__ == "__main__":
    main()
