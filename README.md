# Predicting transport-induced latency thresholds in post-quantum TLS 1.3 and QUIC handshakes: replication package

Artifact of: D. R. Tolokoum, Y. B. Mbezoa, H. Talé Kalachi, "Predicting transport-induced latency thresholds in post-quantum TLS 1.3 and QUIC handshakes" (article DOI: to be added after publication). The study circulated earlier under the working title "Where Post-Quantum Authentication Costs Time: A Testbed Study of ML-DSA, ML-KEM, and HQC in TLS 1.3 and QUIC Handshakes", which remains the title of Zenodo versions 1 and 2.

- Version cited in the article: git tag `article-v1`.
- Raw data (large, not in git) : Zenodo, version 4, doi:10.5281/zenodo.24856992 (all versions: doi:10.5281/zenodo.23977850).
- Reproduction instructions: see `REPRODUCING.md` (verification of the data, recomputation of the analyses, re-running the campaigns).
- Pre-registrations (git tags): `prereg-S` (campaign S), `prereg-S2-TLS_IW4`, `prereg-S2-TLS_IW20`, `prereg-S2-QUIC_C` (campaign S2), `prereg-S3` (campaign S3); B1-B3: `PREREGISTRATION_v3.md`. Campaign A is exploratory (its analysis plan was not timestamped before data collection).
- The design of the first version of this study (42 configurations, five network conditions) is kept under the tag `legacy-first-version`.

## Campaigns
| Campaign | Content | Raw data (Zenodo) | Analysis outputs |
|---|---|---|---|
| A | Randomized campaign, 20 blocks, 24,440 visits, 343,800 connections | `raw_captures_v2_campaignA.tar.gz` | `analysis_v2/`, `scripts_analysis/`, `01_ingest.py`, `02_qc.py`, `04_confirmatory.py`, `ANALYSIS_PLAN.md` |
| B1 | Session resumption, level 3 | `raw_captures_v3_resume_comp_B1_B2.tar.gz` | `analysis_v3/p6_resume_*.csv` |
| B2 | Certificate compression, level 3 | `raw_captures_v3_resume_comp_B1_B2.tar.gz` | `analysis_v3/p6_comp_*.csv` |
| B3 | Concurrent load, 1-64 clients, level 3 | `raw_captures_v3_load_B3.tar.gz` | `analysis_v3/p6_load_*.csv` |
| S | Pre-registered threshold-crossing test (padded certificate chains), 24,000 connections | `campagne_S_donnees_brutes.tar.gz` (v2) | `analysis_S/`, `analysis_S_hs/` |
| S2 | TCP initial window of 4 and 20 segments (TLS); larger QUIC client flight (HQC-128) | `captures_S2_TLS_IW4.tar.gz`, `captures_S2_TLS_IW20.tar.gz`, `data_S2_QUIC_C.tar.gz` (v3) | `analysis_S2_*` |
| S3 | ClientHello intervention (private extension): control vs treatment | `data_S3_PAD0.tar.gz`, `data_S3_PAD1.tar.gz` (v3) | `analysis_S3_*`, `analysis_S3_contrast*.csv`, `audit_S3/` |
| Phase 0, diagnostic | Phase-0 calibration sets of S, S2, S3; five-block QUIC load diagnostic (section 6.3 of the article) | `data_phase0_and_load_diag.tar.gz` (v4) | `campaign_state_v3_load_diag*`, `causes_echecs_diag_*.csv` |

Packet captures of HQC-192 (RTT 50 ms, no loss): `packet_captures_hqc192.tar.gz`. Pilot runs of B1-B3 are kept for transparency. In every campaign each container's egress is shaped by netem at 100 Mbit/s (recorded in the block manifests).

## Layout
- `0-docker/`, `Dockerfile.v3`, `v3b`, `v3c`, `ctx_v3/`, `docker_ctx_overlay/`: testbed images.
- `Launcher_pq_mldsa_mlkem_hqc.sh`, `Launcher_ext.sh`, `run_campaign_ext.sh`, `make_plans_ext.sh`, `probe_features.sh`, `launchers/`, `plans/`, `plans_v3/`: launchers and randomized plans.
- `campaign_state*/`: per-campaign execution state (block, cell, visit, exit code, seed); the states of S, S2 and S3 are in the Zenodo archives.
- `PREREGISTRATION_v3.md`, `PREREG_HASHES.txt`: pre-registration of B1-B3.
- `seuil_S/`, `seuil_S2/`, `seuil_S3/`: freezes, plans, pre-registrations, deviation logs, measurement logs and analysis scripts of campaigns S, S2, S3.
- `analysis/13_analyse_extensions.py`: analysis of B1-B3.
- `analysis_S/`, `analysis_S_hs/`, `analysis_S2_*`, `analysis_S3_*`: results (`hs` = alternative handshake-time measure, `sans_bloc12` = TLS_IW4 without the block interrupted by a reboot).
- `audit_S2_QUIC_C/`, `audit_TLS_flights/`, `audit_S3/`: packet-level audits (QUIC budget, TLS flights).
- `MANIFEST_S2_S3/`: experiment manifest, per-file SHA-256 and archive SHA-256 of S2/S3 and version 4 additions.
- `kit/`: audit and recomputation scripts, including `rebuild_k_independent.py` (independent recomputation of the slopes from the raw logs).
- `paper_figs/`: regenerates figures of the article.
- `figures/`, `figures_out/`: figure generators (`figures/README_figures.md`) and their outputs; `paper_figs/`: figure of the staircase for campaign S.
- `port/`: earlier sensitivity analyses of the slopes (`port/LISEZMOI.txt`).
- `analysis_probe/`: output of the feature probe of the image (`probe_features.sh`, 23 October 2026).
- `sessions/`: ping sessions (1,000 echo requests at 0.1 s to 1.1.1.1) recorded on MTN and Orange 4G networks on 1, 20 and 21 August 2026.
- `seuil_S/LISEZMOI_S.md`, `seuil_S2/LISEZMOI_S2.md`: operator notes written during campaigns S and S2 (in French, with machine-specific paths); `REPRODUCING.md` is the maintained procedure.

## Post hoc analyses (not pre-registered)
`analysis/little_B3.py`, `analysis/duree_echecs_B3.py`, `analysis/14_recalcul_charge_joint.py`, `seuil_S2/analyse_S2_sensibilite.py` (TLS_IW4 without block 12), `kit/rebuild_k_independent.py`, `kit/quic_budget_audit.py`, `kit/tls_flight_end_independent.py`, `kit/compress_chain_offline.py`. `kit/posthoc_blocs.py` (circular-run resampling for S2; paired block resampling and simultaneous bands for S3), `kit/posthoc_resume_ci.py` (proportion of resumptions that resumed).

## Integrity
- Campaign S raw archive `campagne_S_donnees_brutes.tar.gz`: SHA-256 a3bb2df9d952a89490842b84b3c0765737008512981b9b6e0b82101dd004b5f4; frozen files: `seuil_S/SHA256_GEL.txt`; raw data: `seuil_S/SHA256_DONNEES_BRUTES.txt`.
- S2/S3: `MANIFEST_S2_S3/ARCHIVES_SHA256.txt` (all archives of versions 3 and 4), `S2_S3_DATA_SHA256SUMS.txt` (per file, authoritative), `S2_S3_EXPERIMENT_MANIFEST.csv`, `V4_ADDITIONAL_SHA256SUMS.txt`. The aggregated digest in the manifest sorts paths bytewise and therefore differs from the historical `find | sort | xargs sha256sum | sha256sum` values quoted in the supplement.
- `SHA256SUMS`: hashes of the working tree.

## Third-party components
The testbed builds on the post-quantum forks of J. A. Montenegro Montes et al. (OpenSSL: `montenegro-montes/openssl`, commit e7ac728c; MsQuic: `montenegro-montes/msquic-pq`, commit 6b7302f8), liboqs 0.12.0 and oqs-provider 0.8.0. Licences: MsQuic fork MIT (Microsoft), OpenSSL fork Apache-2.0, liboqs and oqs-provider MIT.

## Scope and limits
One host, one software stack per protocol (OpenSSL for TLS, MsQuic for QUIC), emulated network. QUIC mutual authentication was not evaluated. The results describe this testbed; see the article for the deviations from the pre-registrations.

## Licence
Code: MIT (see LICENSE). Data (Zenodo): CC BY 4.0.
