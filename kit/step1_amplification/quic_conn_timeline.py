#!/usr/bin/env python3
"""quic_conn_timeline.py PCAP PORT_CLIENT -- chronologie d'UNE connexion (temps relatifs au 1er datagramme client).
Colonne types : numéro de type de paquet long (0 Initial, 2 Handshake, None = paquet court 1-RTT) ; E = sollicite un ACK,
- = n'en sollicite pas ; ? = non déchiffré."""
import glob, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quic_amp_audit as Q
pcap, port = sys.argv[1], sys.argv[2]
kls = sorted(glob.glob(os.path.join(os.path.dirname(pcap), "sslkeys*.log")))
dg = Q.read_capture(pcap, kls[0] if kls else None)
cip = dg[0]["src"]
ds = [d for d in dg if str(d["sport"] if d["src"] == cip else d["dport"]) == port]
t0 = ds[0]["t"]
for d in ds:
    print("%9.2f ms  %s %5d  %s" % ((d["t"] - t0) * 1000, "C" if d["src"] == cip else "S", d["payload"],
          " + ".join("%s%s" % (p["ptype"], ("E" if p["eliciting"] else "-") if p["decrypted"] else "?") for p in d["pkts"])))
