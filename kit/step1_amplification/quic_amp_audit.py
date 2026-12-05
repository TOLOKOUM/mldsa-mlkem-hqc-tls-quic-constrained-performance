#!/usr/bin/env python3
"""
quic_amp_audit.py -- deux comptabilités INDÉPENDANTES du premier tour d'un serveur QUIC
avant validation de l'adresse du client, reconstruites à partir de captures déchiffrées.

  (N) comptabilité NORMATIVE (RFC 9000 §8.1) : tous les octets de charge utile UDP envoyés
      par le serveur (ACK et PADDING compris) comparés à 3 x octets UDP reçus du client.
  (M) comptabilité MsQuic (code lu au commit 6b7302f8 : loss_detection.c, bloc
      `if (SentPacket->Flags.IsAckEliciting)` -> QuicPathDecrementAllowance) : seuls les paquets
      qui sollicitent un acquittement sont décomptés, avec leur longueur de PAQUET QUIC.

Ce script ne lit AUCUNE durée de handshake : il ne sert qu'à vérifier des octets.

Entrées : une ou plusieurs captures .pcap + leur fichier de clés (--keylog, ou à côté de la
capture : <nom>_sslkeys.log).   Sortie : CSV par datagramme serveur + résumé par flux.

Fenêtre « avant validation » : du début du flux jusqu'au premier datagramme CLIENT contenant
un paquet Handshake (le serveur valide l'adresse en traitant un tel paquet).  Le résumé donne
aussi les valeurs « tout le premier tour » (jusqu'au premier datagramme client suivant le premier
datagramme serveur) pour comparaison avec la lecture du manuscrit.

Usage :
  python3 quic_amp_audit.py --out audit.csv --summary summary.csv  capture1.pcap capture2.pcap ...
  python3 quic_amp_audit.py --keylog clés.log --out a.csv --summary s.csv capture.pcap
Dépend de : tshark (>= 3.6, déchiffrement QUIC), python3.
"""
import argparse, csv, json, os, subprocess, sys

NOT_ACK_ELICITING = {0, 2, 3, 28, 29}      # PADDING, ACK (2,3), CONNECTION_CLOSE (28,29)
PTYPE = {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"}


def _dup_hook(pairs):
    """tshark -T json répète la clé "quic" pour les paquets coalescés dans un même datagramme
    (et "quic.frame" pour plusieurs trames) : on garde TOUTES les occurrences, sous forme de liste."""
    d = {}
    for k, v in pairs:
        if k in d:
            if not (isinstance(d[k], list) and getattr(d[k], "_dup", False)):
                lst = _DupList([d[k]])
                d[k] = lst
            d[k].append(v)
        else:
            d[k] = v
    return d


class _DupList(list):
    _dup = True


def as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def frame_types(pkt):
    out = []
    for f in as_list(pkt.get("quic.frame")):
        if isinstance(f, dict):
            for v in as_list(f.get("quic.frame_type")):
                try:
                    out.append(int(v, 0))
                except (TypeError, ValueError):
                    pass
    return out


def read_capture(pcap, keylog):
    cmd = ["tshark", "-r", pcap, "-Y", "quic", "-T", "json"]
    if keylog:
        cmd += ["-o", "tls.keylog_file:" + keylog]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0 and not p.stdout:
        raise RuntimeError("tshark a échoué : " + p.stderr[:300])
    dgrams = []
    for rec in json.loads(p.stdout or "[]", object_pairs_hook=_dup_hook):
        L = rec["_source"]["layers"]
        udp = L.get("udp", {})
        ip = L.get("ip", {})
        t = float(L["frame"]["frame.time_epoch"])
        payload = int(udp["udp.length"]) - 8
        pkts = []
        for q in as_list(L.get("quic")):
            if not isinstance(q, dict):
                continue
            hf = q.get("quic.header_form")
            ptype = int(q["quic.long.packet_type"], 0) if "quic.long.packet_type" in q else None
            ft = frame_types(q)
            plen = int(q["quic.packet_length"], 0) if "quic.packet_length" in q else 0
            pkts.append(dict(long=(hf == "1"), ptype=ptype, frames=ft, plen=plen,
                             eliciting=any(x not in NOT_ACK_ELICITING for x in ft),
                             decrypted=bool(ft)))
        dgrams.append(dict(t=t, src=ip.get("ip.src"), dst=ip.get("ip.dst"),
                           sport=udp.get("udp.srcport"), dport=udp.get("udp.dstport"),
                           payload=payload, pkts=pkts))
    dgrams.sort(key=lambda d: d["t"])
    return dgrams


def audit(pcap, keylog, w_csv):
    dg = read_capture(pcap, keylog)
    if not dg:
        return None
    client = dg[0]["src"]                        # le premier datagramme est un Initial du client
    flow = pcap
    # instant de validation : 1er datagramme client avec un paquet Handshake
    t_valid = next((d["t"] for d in dg if d["src"] == client
                    and any(p["ptype"] == 2 for p in d["pkts"])), None)
    first_srv = next((d for d in dg if d["src"] != client), None)
    if first_srv is None:
        return None
    t_cut = next((d["t"] for d in dg if d["src"] == client and d["t"] > first_srv["t"]), None)

    R = 0              # octets UDP recus du client avant le datagramme serveur courant
    S_all = 0          # (N) tous les octets serveur
    S_chg = 0          # (M) octets de paquets sollicitant un ACK
    pre = dict(S_all=0, S_chg=0, n=0, R=0, nonelic_bytes=0, max_ratio=0.0, viol=0)
    rnd = dict(S_all=0, S_chg=0, n=0)
    undecrypted = 0
    ci = 0
    clients = [d for d in dg if d["src"] == client]
    for d in dg:
        if d["src"] == client:
            continue
        # octets client recus strictement avant d
        R = sum(c["payload"] for c in clients if c["t"] < d["t"])
        charged = sum(p["plen"] for p in d["pkts"] if p["eliciting"])
        undecrypted += sum(1 for p in d["pkts"] if not p["decrypted"])
        S_all += d["payload"]
        S_chg += charged
        in_pre = t_valid is None or d["t"] <= t_valid
        in_rnd = t_cut is None or d["t"] < t_cut
        kinds = "+".join("%s[%s]" % (PTYPE.get(p["ptype"], "1RTT" if not p["long"] else str(p["ptype"])),
                                      "E" if p["eliciting"] else "-") for p in d["pkts"])
        margin_N = 3 * R - S_all
        margin_M = 3 * R - S_chg
        w_csv.writerow([flow, "%.6f" % d["t"], d["payload"], charged, kinds, R, S_all, S_chg,
                        margin_N, margin_M, int(in_pre), int(in_rnd)])
        if in_pre:
            pre["S_all"], pre["S_chg"], pre["n"], pre["R"] = S_all, S_chg, pre["n"] + 1, R
            pre["nonelic_bytes"] += d["payload"] - charged
            if R > 0:
                pre["max_ratio"] = max(pre["max_ratio"], S_all / R)
            if S_all > 3 * R:
                pre["viol"] += 1
        if in_rnd:
            rnd["S_all"], rnd["S_chg"], rnd["n"] = S_all, S_chg, rnd["n"] + 1
    Bc_pre = sum(c["payload"] for c in clients if t_valid is None or c["t"] < t_valid)
    return dict(flow=flow, client=client, Bc_before_validation=Bc_pre,
                allowance_3Bc=3 * Bc_pre,
                srv_dgrams_prevalid=pre["n"], S_all_prevalid=pre["S_all"],
                S_charged_msquic_prevalid=pre["S_chg"],
                uncharged_bytes_prevalid=pre["S_all"] - pre["S_chg"],
                ratio_S_over_Bc=round(pre["S_all"] / Bc_pre, 4) if Bc_pre else "",
                excess_over_3Bc=pre["S_all"] - 3 * Bc_pre,
                dgrams_with_S_gt_3R=pre["viol"],
                S_all_firstround=rnd["S_all"], S_charged_firstround=rnd["S_chg"],
                t_valid_epoch=("%.6f" % t_valid) if t_valid else "none",
                undecrypted_packets=undecrypted)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcaps", nargs="+")
    ap.add_argument("--keylog", help="fichier de clés commun (sinon <capture>_sslkeys.log)")
    ap.add_argument("--out", default="quic_amplification_audit.csv")
    ap.add_argument("--summary", default="quic_amplification_summary.csv")
    a = ap.parse_args()
    rows = []
    with open(a.out, "w", newline="") as fo:
        w = csv.writer(fo)
        w.writerow(["flow", "t_epoch", "udp_payload", "msquic_charged_bytes", "packets(E=ack-eliciting)",
                    "R_client_bytes_before", "S_all_cum", "S_msquic_charged_cum",
                    "margin_normative_3R-S", "margin_msquic_3R-Scharged", "in_prevalidation", "in_first_round"])
        for p in a.pcaps:
            kl = a.keylog
            if not kl:
                import glob
                cand = sorted(glob.glob(os.path.join(os.path.dirname(p), "sslkeys*.log"))) \
                       + [os.path.splitext(p)[0] + "_sslkeys.log"]
                kl = next((c for c in cand if os.path.exists(c)), cand[-1])
            if not os.path.exists(kl):
                print("ATTENTION: pas de fichier de clés pour", p, file=sys.stderr)
                kl = None
            r = audit(p, kl, w)
            if r:
                rows.append(r)
    if rows:
        with open(a.summary, "w", newline="") as fs:
            w = csv.DictWriter(fs, fieldnames=list(rows[0].keys()))
            w.writeheader(); w.writerows(rows)
    # résumé lisible
    print("flux=%d" % len(rows))
    for r in rows:
        print("%s\n    Bc=%d  3Bc=%d  S(tout)=%d  S(décompté MsQuic)=%d  ratio=%s  excès=%+d  dgrammes>3R=%d  non-déchiffrés=%d"
              % (r["flow"].split("quic/single/")[-1], r["Bc_before_validation"], r["allowance_3Bc"], r["S_all_prevalid"],
                 r["S_charged_msquic_prevalid"], r["ratio_S_over_Bc"], r["excess_over_3Bc"],
                 r["dgrams_with_S_gt_3R"], r["undecrypted_packets"]))


if __name__ == "__main__":
    main()
