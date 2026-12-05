# Reproducing the study

Three levels, from cheapest to most expensive:
1. Verify the integrity of the published data (minutes).
2. Recompute the analyses from the raw data (minutes to hours).
3. Re-run the measurement campaigns (days of dedicated machine time).

Commands are run from the repository root. Items marked "equivalent" are not recorded verbatim in the logs of the original runs; they reproduce the same design with the same plans, seeds and images.

## 0. Reference environment
All campaigns ran on one laptop: Intel Core i5-8250U (4 cores, 8 threads), Ubuntu 24.04 (kernel 6.8.0-147-generic), Docker 29.1.3, iproute2 6.1.0 (`tc`), TShark 4.2.2, Python 3.12.3 with numpy 1.26.4, pandas 2.1.4, SciPy 1.11.4, matplotlib 3.6.3, dpkt 1.9.8 (Ubuntu `python3-*` packages).

Levels 1-2:
    sudo apt install python3-numpy python3-pandas python3-scipy python3-matplotlib python3-dpkt tshark patch

Level 3 additionally needs root, Docker, `tc`/netem, `cpupower` (`linux-tools-common linux-tools-generic`), an Intel CPU with `intel_pstate`, mains power, and network access during image builds (the base image `ubuntu:24.10` is end-of-life; packages come from `old-releases.ubuntu.com`). Pumba (and the local registry mirror it needs) is used only by the legacy `stable`/`unstable` profiles, not by any campaign of the article.

## 1. Verify the published data
    git clone https://github.com/TOLOKOUM/mldsa-mlkem-hqc-tls-quic-constrained-performance
    cd mldsa-mlkem-hqc-tls-quic-constrained-performance
    git checkout article-v1

Download the archives of the Zenodo record into the repository root (all versions: doi:10.5281/zenodo.23977850; version 4: doi:10.5281/zenodo.24856992), then:

    sha256sum -c MANIFEST_S2_S3/ARCHIVES_SHA256.txt
    for a in data_S2_QUIC_C data_S3_PAD0 data_S3_PAD1 captures_S2_TLS_IW4 captures_S2_TLS_IW20 data_phase0_and_load_diag; do tar xzf $a.tar.gz; done
    git status --short            # must print nothing: extracted folders are git-ignored and no tracked file may change
    sha256sum -c MANIFEST_S2_S3/V4_ADDITIONAL_SHA256SUMS.txt
    python3 kit/make_experiment_manifest.py --verify

Expected: six `OK` lines, an empty `git status`, all files `OK`, then "16667 fichiers, 0 ecarts". Archives extract directly under the repository root (`campaign_state_*`, `captures_*`), where the scripts look for them. The aggregated digest of the manifest sorts paths bytewise; per-file digests are authoritative. Raw data of campaigns A, B1-B3 and S come from the earlier versions of the record (see its file list) and are extracted the same way.

## 2. Recompute the analyses
### Campaign S
    python3 seuil_S/analyse_seuil.py --root captures_S --pred seuil_S/freeze_S --out analysis_S --boot 10000
    python3 seuil_S/analyse_seuil.py --root captures_S --pred seuil_S/freeze_S --out analysis_S_hs --metric hs_ms
    python3 seuil_S/fw_segments.py --pcaps captures_S --pred seuil_S/freeze_S --out analysis_S/mech

### Campaign S2 (three families)
    for F in TLS_IW4 TLS_IW20 QUIC_C; do
      python3 seuil_S2/analyse_S2.py --root captures_S2_$F --pred seuil_S2/freeze_S2_$F --out analysis_S2_$F --boot 10000
      python3 seuil_S2/analyse_S2.py --root captures_S2_$F --pred seuil_S2/freeze_S2_$F --out analysis_S2_${F}_hs --metric hs_ms > /dev/null
      python3 seuil_S/fw_segments.py --pcaps captures_S2_$F --pred seuil_S2/freeze_S2_$F --out analysis_S2_$F/mech
      python3 kit/rebuild_k_independent.py --root captures_S2_$F --pred seuil_S2/freeze_S2_$F --cells analysis_S2_$F/S2_cells.csv | tail -3
    done
    # sensitivity: TLS_IW4 without block 12 (host reboot)
    python3 seuil_S2/analyse_S2_sensibilite.py --root captures_S2_TLS_IW4 --pred seuil_S2/freeze_S2_TLS_IW4 --out analysis_S2_TLS_IW4_sans_bloc12 --exclude-blocks 12

### Campaign S3 (treatment PAD1 against control PAD0)
    for A in PAD0 PAD1; do
      python3 seuil_S2/analyse_S2.py --root captures_S3_$A --pred seuil_S3/freeze_S3_$A --out analysis_S3_$A --boot 10000
      python3 seuil_S2/analyse_S2.py --root captures_S3_$A --pred seuil_S3/freeze_S3_$A --out analysis_S3_${A}_hs --metric hs_ms > /dev/null
      python3 kit/rebuild_k_independent.py --root captures_S3_$A --pred seuil_S3/freeze_S3_$A --cells analysis_S3_$A/S2_cells.csv | tail -3
    done
    python3 seuil_S3/analyse_S3_contrast.py --cells1 analysis_S3_PAD1/S2_cells.csv --cells0 analysis_S3_PAD0/S2_cells.csv \
        --pred1 seuil_S3/freeze_S3_PAD1 --pred0 seuil_S3/freeze_S3_PAD0 --out analysis_S3_contrast.csv

Bootstrap seed of S2/S3: 20261113 (fixed in `seuil_S2/analyse_S2.py`); results are therefore identical to those in the repository.

### Post hoc robustness checks (not pre-registered)
    python3 kit/posthoc_blocs.py s2     # circular-run resampling, runs of 1, 2, 4, 5 blocks (S2)
    python3 kit/posthoc_blocs.py s3     # paired block resampling, simultaneous bands (S3); data of Fig. 4b: analysis_posthoc/S3_paired_bands_L4.csv
    python3 kit/posthoc_resume_ci.py    # proportion of scheduled QUIC/TLS resumptions that resumed (needs analysis_v3/p6_connexions.csv.gz)
Seed 20261205. Expected key numbers: S2 15/15 classifications unchanged for every run length, largest endpoint distance 0.0158 RTT equivalents; S3 common half-width 0.0101 for runs of four blocks (12/12 cells within tolerance).

### Campaigns B1-B3
    python3 analysis/13_analyse_extensions.py --root captures_v3_resume captures_v3_comp captures_v3_load --out analysis_v3
    python3 kit/14_recalcul_charge_joint.py --csv analysis_v3/p6_load_niveaux.csv --out analysis_v3 --boot 100000 --seed 20261115
Default bootstrap: 4000 replicates, seed 20261027.

### Campaign A
    python3 01_ingest.py --root captures_v2 --state campaign_state/state.csv --plan plans/plan_all.csv --out analysis_v2
    python3 02_qc.py --ana analysis_v2 --root captures_v2 --state campaign_state/state.csv
    python3 04_confirmatory.py --in analysis_v2
Further steps are in `tools/` (`03_tls_loss_process.py`, `05_figures.py`, `06_flight_timeline.py`, `07_threshold_model.py`, `08_robustesse_modele.py`); the analysis plan is `ANALYSIS_PLAN.md`.

### Figures
    python3 figures/make_figures.py --list                                  # catalogue (see figures/README_figures.md)
    python3 figures/make_figures.py --v2-dir analysis_v2 --v3-dir analysis_v3 --out figures_out
    python3 paper_figs/make_fig14.py                                        # staircase figure (campaign S)
`port/` holds earlier sensitivity analyses (see `port/LISEZMOI.txt`).

## 3. Re-run the campaigns
### 3.0 Prepare the machine (after every reboot)
    bash launchers/prepare_env.sh
Expected last line: "environnement pret" (governor `performance`, `no_turbo=1`, mains power, power managers stopped, sleep masked).

### 3.1 Build the images
    # v2 image (campaign A)
    docker build --network=host -f 0-docker/Dockerfile -t uma-tls-quic-pq-34 0-docker
    # v3 image and its build stage (B1-B3, S, S2)            [equivalent: reconstructed from the Dockerfile stages]
    docker build --network=host -f ctx_v3/Dockerfile.v3 -t uma-tls-quic-pq-34-v3 ctx_v3
    docker build --network=host -f ctx_v3/Dockerfile.v3 --target configure -t v3cfg ctx_v3
    # load generators (B3)                                    [equivalent: see README_v3.md; build only while no measurement is running]
    rm -rf /tmp/ctx_v3b && cp -r ctx_v3 /tmp/ctx_v3b && cp -r docker_ctx_overlay/. /tmp/ctx_v3b/
    docker build --network=host -f /tmp/ctx_v3b/Dockerfile.v3b -t uma-tls-quic-pq-34-v3b /tmp/ctx_v3b
    # S3
    docker build --network=host -f ctx_v3/Dockerfile.v3c -t uma-tls-quic-pq-34-v3c ctx_v3
    printf 'FROM uma-tls-quic-pq-34-v3c\nENV CH_PAD_BYTES=1450\n' | docker build -t uma-tls-quic-pq-34-v3c-pad1450 -
Software pinned by the Dockerfiles: liboqs 0.12.0, oqs-provider 0.8.0, MsQuic fork (`montenegro-montes/msquic-pq`) commit 6b7302f8676f9d0e88ad0883bf3980fe5166c4b7, OpenSSL fork commit e7ac728c4aa09f5f234363834a9f8bbac525d99d. The base image and apt packages are not pinned by digest: a rebuild will not give identical image IDs (reference build: v3 b7e8c244a3c6, v3b 38346aa072dc, v3c 69af7ca13aff, v3c-pad1450 70e3922b99fe).

### 3.2 Launcher facts
`run_campaign_ext.sh` runs one randomized block per call (`--block K`, `--blocks A-B`); re-running the same command resumes what is missing (never use `--force`). Defaults recorded in every block manifest: egress shaped by netem at 100 Mbit/s (`RATE_MBIT=100`), MTU 1500, netem queue 1000, no jitter, `no_turbo=1` required, at most 4 blocks per day (`--max-blocks-per-day`; lifted for S2 and S3, see the deviation logs), 5 warm-up connections. `--dry-run` prints the order and the commands without measuring. Master seeds, plans and images of every campaign:

| Campaign | Image | Plan | Master seed | State dir |
|---|---|---|---|---|
| A | uma-tls-quic-pq-34 | plans/ | 20261009 | campaign_state |
| B1 resumption | v3 | plans_v3/plan_resume_L3.csv | 20261201 | campaign_state_v3_resume |
| B2 compression | v3 | plans_v3/plan_certcomp_L3.csv | 20261202 | campaign_state_v3_comp |
| B3 load | v3b | plans_v3/plan_load_L3.csv | 20261203 | campaign_state_v3_load |
| S | v3 | seuil_S/plans_S/plan_S_all.csv | 20261111 (phase 0: 20261110) | campaign_state_S |
| S2 TLS_IW4 | v3 | seuil_S2/plans_S2_TLS_IW4/plan_S2_all.csv | 20261121 | campaign_state_S2_TLS_IW4 |
| S2 TLS_IW20 | v3 | seuil_S2/plans_S2_TLS_IW20/plan_S2_all.csv | 20261122 | campaign_state_S2_TLS_IW20 |
| S2 QUIC_C | v3 | seuil_S2/plans_S2_QUIC_C/plan_S2_all.csv | 20261123 | campaign_state_S2_QUIC_C |
| S3 PAD1 (treatment) | v3c-pad1450 | seuil_S3/plans_S3_PAD1/plan_S2_all.csv | 20261119 | campaign_state_S3_PAD1 |
| S3 PAD0 (control) | v3c | seuil_S3/plans_S3_PAD0/plan_S2_all.csv | 20261120 | campaign_state_S3_PAD0 |
(Phase-0 seeds: S2 20261114, S3 20261118; load diagnostic 20261117.) The frozen predictions and plans of S, S2 and S3 are in the repository (`seuil_S*/freeze_*`, hashes in `SHA256_GEL*.txt`); regenerating them is described in the operator notes `seuil_S/LISEZMOI_S.md` and `seuil_S2/LISEZMOI_S2.md` (written during the campaigns, in French, with machine-specific paths) and in each `PREREGISTRATION_*.md`.

### 3.3 Campaign S (about 34 h of bench time)
    export CAPTURES_ROOT=$PWD/captures_S
    for K in 1 2 3 4; do ./run_campaign_ext.sh --plan seuil_S/plans_S/plan_S_all.csv --master-seed 20261111 --state-dir $PWD/campaign_state_S --block $K || break; done
    # then blocks 5-8, 9-12, 13-16, 17-20 on following days

### 3.4 Campaign S2 (about 10 h per TLS family, 8 h for QUIC_C)
`Launcher_ext.sh` at the tag already contains the `INIT_CWND` patch (`seuil_S2/launcher_initcwnd.patch`). Test it (30 s, expected `OK (1,2): route portant initcwnd 4`):
    bash seuil_S2/test_initcwnd.sh uma-tls-quic-pq-34-v3 4
Then, for each family (`FAM`, `SEED` from the table above):
    export CAPTURES_ROOT=$PWD/captures_S2_$FAM
    for K in 1 2 3 4; do ./run_campaign_ext.sh --plan seuil_S2/plans_S2_$FAM/plan_S2_all.csv --master-seed $SEED --state-dir $PWD/campaign_state_S2_$FAM --no-sentinels --block $K || break; done

### 3.5 Campaign S3
    seuil_S3/run_S3_measure.sh 1 20
Interleaves the two arms block by block (odd blocks: treatment then control; even blocks: control then treatment); re-running the same command resumes. Phase-0 calibration of the two images (optional):
    for ARM in PAD0:uma-tls-quic-pq-34-v3c PAD1:uma-tls-quic-pq-34-v3c-pad1450; do A=${ARM%%:*}; I=${ARM#*:};
      export CAPTURES_ROOT=$PWD/captures_S3_phase0_$A
      IMAGE=$I ./run_campaign_ext.sh --plan seuil_S3/plans_draft_PAD1/plan_S2_phase0.csv --n-blocks 1 --block 1 \
        --master-seed 20261118 --state-dir $PWD/campaign_state_S3_phase0_$A --no-sentinels --warmup 2; done

### 3.6 Campaigns B1-B3 and A   [equivalent procedure: the original command lines were not recorded]
Plans: `make_plans_ext.sh` (already generated in `plans_v3/`) and `plans/`. One call per arm, 20 blocks, a few per day (check first with `--dry-run` and compare the printed order with `campaign_state_*/order_block*.txt`):
    IMAGE=uma-tls-quic-pq-34-v3 CAPTURES_ROOT=$PWD/captures_v3_resume ./run_campaign_ext.sh --plan plans_v3/plan_resume_L3.csv --master-seed 20261201 --state-dir $PWD/campaign_state_v3_resume --block 1
    IMAGE=uma-tls-quic-pq-34-v3 CAPTURES_ROOT=$PWD/captures_v3_comp   ./run_campaign_ext.sh --plan plans_v3/plan_certcomp_L3.csv --master-seed 20261202 --state-dir $PWD/campaign_state_v3_comp --block 1
    IMAGE=uma-tls-quic-pq-34-v3b CAPTURES_ROOT=$PWD/captures_v3_load ./run_campaign_ext.sh --plan plans_v3/plan_load_L3.csv --master-seed 20261203 --state-dir $PWD/campaign_state_v3_load --block 1
Campaign A uses `launchers/run_campaign.sh` with the v2 image, master seed 20261009 and state in `campaign_state/`; see the header of that script.

## 4. Limits of reproduction
One host, one stack per protocol (OpenSSL for TLS, MsQuic for QUIC), emulated network. Absolute latencies depend on the machine; the quantities compared with predictions (slopes in RTT equivalents, byte thresholds) are the transferable ones. Images are not bit-identical across rebuilds (see 3.1).
