#!/usr/bin/env python3
"""
quic_amp_audit_perconn.py -- audit d'amplification QUIC PAR CONNEXION (une capture block.pcap
contient plusieurs connexions : une par port source client).  Réutilise read_capture() de
quic_amp_audit.py (même dossier).

Par connexion, avant validation d'adresse (jusqu'au 1er datagramme client portant un paquet
Handshake ; coupure corrigée du RTT si la capture est prise côté client, voir ci-dessous) :
  Bc            octets UDP du client reçus avant ce datagramme
  S_all         octets UDP du serveur (normatif RFC 9000 §8.1 : tout compte)
  S_chg         octets décomptés par MsQuic (paquets sollicitant un ACK seulement)
Cas (vocabulaire du relecteur) :
  A : S_all <= 3*Bc                       (limite respectée même en comptabilité normative)
  B : S_all > 3*Bc  et  S_chg <= 3*Bc     (dépasse la lettre du RFC, respecte la comptabilité MsQuic)
  C : S_chg > 3*Bc                        (dépasse même la comptabilité MsQuic)
Point de capture : les captures du banc sont prises COTE CLIENT (tcpdump sur eth0 du conteneur client).
Les temps serveur sont donc décalés d'un délai aller (RTT/2).  Un datagramme serveur ENVOYÉ avant que le
serveur reçoive le datagramme client « validant » (1er paquet Handshake) arrive au client avant
t_valid + RTT ; ceux émis en réaction au datagramme validant arrivent après.  Le RTT est estimé par
connexion = (arrivée du 1er datagramme serveur) - (1er datagramme client), ou imposé par --rtt-ms.
Les datagrammes émis en réaction au datagramme validant arrivent à t_valid + RTT_vrai + temps de traitement,
et l'estimation de RTT contient déjà le traitement de l'ACK initial : la coupure centrale est donc placée à
t_valid + RTT_est + --off-ms (défaut -1 ms), et testée à ± --tol-ms (défaut 1 ms) autour de ce centre.
S_all_lo / S_all_hi et `cas_stable` montrent si le résultat dépend de cette coupure.  Pour une capture prise côté serveur : --rtt-ms 0.

Usage : python3 quic_amp_audit_perconn.py [--rtt-ms auto|N] [--off-ms -1] [--tol-ms 1] --out conn.csv --pcap-summary agg.csv  a/block.pcap b/block.pcap ...
(clés cherchées dans le dossier de chaque capture : sslkeys*.log)
"""
import argparse, collections, csv, glob, os, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quic_amp_audit as Q


def audit_conn(dgs, client_ip, rtt_arg, tol_s, off_s):
    cl = [d for d in dgs if d["src"] == client_ip]
    sv = [d for d in dgs if d["src"] != client_ip]
    if not cl or not sv:
        return None
    t_valid = next((d["t"] for d in cl if any(p["ptype"] == 2 for p in d["pkts"])), None)
    Bc = sum(d["payload"] for d in cl if t_valid is None or d["t"] < t_valid)
    rtt = (min(d["t"] for d in sv) - cl[0]["t"]) if rtt_arg is None else rtt_arg
    def tot(delta):
        sel = [d for d in sv if t_valid is None or d["t"] < t_valid + rtt + off_s + delta]
        return (sum(d["payload"] for d in sel),
                sum(p["plen"] for d in sel for p in d["pkts"] if p["eliciting"]),
                sum(1 for d in sel for p in d["pkts"] if not p["decrypted"]), len(sel))
    S_all, S_chg, und, n = tot(0.0)
    lo, hi = tot(-tol_s), tot(tol_s)
    def kase(t):
        return "A" if t[0] <= 3 * Bc else ("B" if t[1] <= 3 * Bc else "C")
    case = kase((S_all, S_chg))
    stable = "oui" if kase(lo) == case == kase(hi) else "NON"
    return dict(Bc=Bc, allowance_3Bc=3 * Bc, S_all=S_all, S_chg_msquic=S_chg, uncharged=S_all - S_chg,
                ratio=round(S_all / Bc, 4) if Bc else "", excess_over_3Bc=S_all - 3 * Bc,
                margin_msquic=3 * Bc - S_chg, srv_dgrams=n, undecrypted=und, rtt_est_ms=round(rtt * 1000, 2),
                S_all_lo=lo[0], S_all_hi=hi[0], cas_stable=stable,
                validated=("oui" if t_valid else "non"), cas=case)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcaps", nargs="+")
    ap.add_argument("--rtt-ms", default="auto", help="auto (estimé) ou valeur en ms ; 0 = capture côté serveur")
    ap.add_argument("--tol-ms", type=float, default=1.0)
    ap.add_argument("--off-ms", type=float, default=-1.0)
    ap.add_argument("--out", default="quic_amp_perconn.csv")
    ap.add_argument("--pcap-summary", default="quic_amp_perpcap.csv")
    a = ap.parse_args()
    rows, agg = [], []
    for p in a.pcaps:
        kls = sorted(glob.glob(os.path.join(os.path.dirname(p), "sslkeys*.log")))
        kl = kls[0] if kls else None
        if not kl:
            print("ATTENTION : pas de clés pour", p, file=sys.stderr)
        dg = Q.read_capture(p, kl)
        if not dg:
            continue
        cip = dg[0]["src"]
        byport = collections.OrderedDict()
        for d in dg:
            port = d["sport"] if d["src"] == cip else d["dport"]
            byport.setdefault(port, []).append(d)
        rs = []
        for i, (port, ds) in enumerate(byport.items(), 1):
            r = audit_conn(ds, cip, None if a.rtt_ms == "auto" else float(a.rtt_ms) / 1000.0, a.tol_ms / 1000.0, a.off_ms / 1000.0)
            if r:
                r.update(pcap=p, conn_index=i, client_port=port)
                rows.append(r); rs.append(r)
        if rs:
            c = collections.Counter(r["cas"] for r in rs)
            sa = sorted(r["S_all"] for r in rs)
            agg.append(dict(pcap=p, n_conn=len(rs), Bc_values="/".join(sorted({str(r["Bc"]) for r in rs})),
                            S_all_min=sa[0], S_all_median=int(statistics.median(sa)), S_all_max=sa[-1],
                            S_chg_max=max(r["S_chg_msquic"] for r in rs),
                            cas_A=c["A"], cas_B=c["B"], cas_C=c["C"],
                            cas_instables=sum(1 for r in rs if r["cas_stable"] != "oui"),
                            rtt_est_med_ms=round(statistics.median(r["rtt_est_ms"] for r in rs), 2),
                            undecrypted_total=sum(r["undecrypted"] for r in rs),
                            non_validated=sum(1 for r in rs if r["validated"] == "non")))
    if rows:
        f = ["pcap", "conn_index", "client_port"] + [k for k in rows[0] if k not in ("pcap", "conn_index", "client_port")]
        with open(a.out, "w", newline="") as fo:
            w = csv.DictWriter(fo, fieldnames=f); w.writeheader(); w.writerows(rows)
        with open(a.pcap_summary, "w", newline="") as fo:
            w = csv.DictWriter(fo, fieldnames=list(agg[0].keys())); w.writeheader(); w.writerows(agg)
    print("connexions=%d  captures=%d  (rtt-ms=%s, off-ms=%g, tol-ms=%g)" % (len(rows), len(agg), a.rtt_ms, a.off_ms, a.tol_ms))
    for g in agg:
        print("%s\n    n=%d Bc=%s  S_all min/med/max=%d/%d/%d  S_msquic_max=%d  cas A/B/C=%d/%d/%d  instables(±tol)=%d  RTT_est=%.1f ms  non-déchiffrés=%d  non-validées=%d"
              % (g["pcap"].split("quic/single/")[-1], g["n_conn"], g["Bc_values"], g["S_all_min"], g["S_all_median"],
                 g["S_all_max"], g["S_chg_max"], g["cas_A"], g["cas_B"], g["cas_C"], g["cas_instables"], g["rtt_est_med_ms"], g["undecrypted_total"], g["non_validated"]))
    tot = collections.Counter(r["cas"] for r in rows)
    print("TOTAL cas A/B/C = %d/%d/%d sur %d connexions" % (tot["A"], tot["B"], tot["C"], len(rows)))


if __name__ == "__main__":
    main()
