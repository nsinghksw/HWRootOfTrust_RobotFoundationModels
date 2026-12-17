# Hardware-Rooted Trust for On-Device Robot Foundation Models: measurements

Companion repository for the paper *SoK: Hardware-Rooted Trust for On-Device Robot Foundation Models, from
Secure Boot to Attested Action* (N. Singh, R. Kumar, S. Singh). It contains the scripts, raw measurements and analysis behind the
paper's measured instantiation (Section VIII).

The measurements use the real public releases of two vision-language-action models, **OpenVLA-7B** (15.1 GB,
17 files) and **SmolVLA-base** (0.9 GB, 7 files), plus three 4-bit GGUF language models as quantized artifacts
of intermediate size. Every downloaded file is checked against the publisher's record before use.

## Results at a glance

| Measurement | OpenVLA-7B |
|---|---|
| Eager SHA-256 of the whole release, one core, cold cache | 24.9 s |
| Reading the release without hashing | 9.9 s |
| OpenSSF model-signing verification, 1 / 2 workers | 15.3 s / 11.6 s |
| Merkle tree (4 KiB blocks, SHA-256) size | 0.79% of the data (118.8 MB) |
| Added cost of verifying a random 4 KiB read | 0.6 us (1.6%) |
| Full in-memory rescan of the weights, one core | 13.5 s |
| TPM quote over the model-set digest (software TPM), median | 13.0 ms, 869 bytes of evidence |

Signature verification rejected every changed, added or removed file, including a single flipped bit and an edit
to the bundled Python code. It **accepted** modified weights re-signed with the publisher key and an older genuine
release with its own signature (no rollback protection). A one-bit change to weights loaded in memory was
invisible to file-level checks.

![Verification time versus release size](results/fig_verification_time.png)

## What was and was not measured

* Measured: the real release files, with production tools (`fsverity`, `veritysetup`, the OpenSSF
  `model-signing` library, `swtpm` + `tpm2-tools`) and a C program that performs the per-block check that
  dm-verity and fs-verity perform on reads.
* Not measured: robot hardware, kernel enforcement (the evaluation kernel had no dm-verity, fs-verity or IMA, so
  the mechanisms run in user space), accelerator memory, a hardware TPM, or a running control loop.
* Host: x86-64 VM, 2 vCPU Intel Xeon 2.1 GHz with SHA-NI, 8 GB RAM, Ubuntu 24.04, Linux 6.18. The VM's storage is
  cached by its host, so only the first cold read of a file is storage-bound.

## Repository layout

```
bench/
  common.py            artifact sets, cache eviction, hashing helpers
  measure.py           experiments E1-E7 (see below); appends to data/<experiment>.jsonl
  publisher_check.py   E1b: every file against the publisher's SHA-256 (LFS) or git blob id
  blockverify.c        per-block read verification (OpenSSL SHA-256), sequential or random 4 KiB reads
analysis/analyze.py    results/summary.json, results/inventory.csv, results/fig_verification_time.png
setup/                 install.sh, download_artifacts.sh (pinned revisions)
data/                  raw measurements (JSONL), see DATA_CARD.md
results/               analysis outputs
```

| Experiment | What it measures |
|---|---|
| E1 `inventory` | file-by-file inventory, classes, SHA-256, normalization statistics and loader `auto_map` |
| E2 `eager` | SHA-256 over the whole release with cold and warm page cache; raw read time |
| E3 `merkle` | `fsverity digest` and `veritysetup format/verify` time and hash-tree size per file |
| E4 `blocks` | read time per 4 KiB block with and without SHA-256 verification (sequential, random) |
| E5 `signing` | model-signing sign/verify time (1 and 2 workers) and a tamper and replay matrix |
| E6 `inmemory` | detection of a bit flip in loaded weights by file and memory checks; memory rescan throughput |
| E7 `attest` | PCR extend, quote and quote verification over the model-set digest; appraisal of a tampered digest |

## Reproducing

Run as root on Ubuntu 22.04 or 24.04 (cache eviction writes `/proc/sys/vm/drop_caches`).

1. Install tools and the Python environment, and compile `blockverify` (about 2 min):
   ```bash
   sudo bash setup/install.sh
   ```
2. Download OpenVLA-7B and SmolVLA-base at the pinned revisions (about 16 GB, 10-15 min):
   ```bash
   sudo bash setup/download_artifacts.sh
   ```
   Optional: put the three Qwen2.5 Q4_K_M GGUF files in `/opt/raha/models` (see the companion RAHA repository,
   `setup/download_models.sh`) or set `HWROT_GGUF_DIR`; they are skipped if absent.
3. Run all experiments (about 20 min on the host above):
   ```bash
   sudo /opt/hwrot/venv/bin/python bench/measure.py all
   sudo /opt/hwrot/venv/bin/python bench/publisher_check.py
   ```
   A single experiment: `bench/measure.py signing`. Repetitions: `HWROT_REPS` (default 3).
4. Analyze:
   ```bash
   /opt/hwrot/venv/bin/python analysis/analyze.py
   ```

Environment variables: `HWROT_ARTIFACTS` (default `/opt/hwrot/artifacts`), `HWROT_SCRATCH` (default
`/opt/hwrot/scratch`, needs space for a hash tree and hard-linked copies, about 100 MB), `HWROT_GGUF_DIR`.

## Citation

See `CITATION.cff`.

## License

MIT, see `LICENSE`. The model releases are distributed by their authors under their own licenses and are not
included in this repository.
