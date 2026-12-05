# Kit d'audit — corrections de la revue du 15/11/2026

| Script | Point de la revue | Ce qu'il produit | A lancer sur |
|---|---|---|---|
| `quic_budget_audit.py` | 1 (budget d'anti-amplification QUIC) | chronologie par flux : octets reçus, octets envoyés, octets débités, budget restant, dernier datagramme | les captures **QUIC_C** (famille S2) avec les clés de session si disponibles : `python3 quic_budget_audit.py --pcap X.pcap --keylog X_sslkeys.log --out audit_quic_c` |
| `tls_flight_end_independent.py` | 3 (fin de vol TLS indépendante de la prédiction) | octets du vol serveur et première ronde, par flux, sans taille prédite | captures TLS de S et S2 : `--pcap X.pcap --pred F` |
| `oqs_trace.c` (`liboqs_trace.so`) | 4 (rôles HQC) | appels et temps CPU de `OQS_KEM_keypair/encaps/decaps` par processus | `OQS_TRACE_OUT=/tmp/t LD_PRELOAD=$PWD/liboqs_trace.so <serveur ou client>` ; vérifier d'abord que liboqs est lié dynamiquement (`ldd`) |
| `run_microbench_repeat.sh` | 4 | microbenchmarks répétés + conditions (CPU, gouverneur, turbo, versions) | dans le conteneur des handshakes |
| `compress_chain_offline.py` | 7 (compression hors ligne) | taille du message Certificate puis zlib / Brotli / Zstandard | chaînes PEM exactes (`chain1`, `chain2`) |
| `make_manifest.sh` | 6 (artefacts) | `SHA256SUMS` de l'arbre | racine du dépôt avant de tagger |
| `14_recalcul_charge_joint.py` | 5 (statistiques de charge) | effectifs de S, sensibilité au seuil, S groupé, L1b par bootstrap conjoint | `python3 14_recalcul_charge_joint.py --csv analysis_v3/p6_load_niveaux.csv --out analysis_v3 --boot 100000 --seed 20261115` |
