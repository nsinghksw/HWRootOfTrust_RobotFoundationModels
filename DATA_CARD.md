# Data card

Raw measurements behind Section VIII of the paper, one JSON object per line. Collected 16-17 December 2026
(UTC) on the host described in `README.md` (`data/environment.jsonl`).

| File | Content |
|---|---|
| `inventory.jsonl` | one record per file: set, path, bytes, class, SHA-256, publisher SHA-256 for LFS files, normalization statistics and `auto_map` for `config.json` |
| `publisher.jsonl` | every file checked against the publisher: LFS SHA-256 or git blob SHA-1, pinned revision |
| `eager.jsonl` | whole-release SHA-256 time per repetition and cache state (`cold`, `warm`, `cold_read_only`) |
| `merkle.jsonl` | per file: `fsverity digest` time and computed tree size; `veritysetup format` time, hash file size, root hash and `veritysetup verify` time |
| `blocks.jsonl` | `blockverify` output: mode, verify flag, blocks, seconds, MiB/s, us per block, mismatches, leaf-table build time |
| `signing.jsonl` | sign/verify time per worker count and repetition; tamper and replay cases with the verification result and error |
| `inmemory.jsonl` | bit-flip detection by file and memory digests; memory rescan throughput for SHA-256, BLAKE2b and SHA-512 |
| `attest.jsonl` | software-TPM AK creation; per repetition PCR extend, quote and check times, return codes, evidence sizes, model-set digest; appraisal of a tampered digest |
| `environment.jsonl` | host, kernel, CPU, SHA-NI, memory, time (one line per measurement run) |

Each experiment was run once with three repetitions per configuration, except `attest` (30 repetitions). The
attestation experiment was run a second time after adding transient-object flushes between TPM commands; the
first run failed at every quote because the software TPM ran out of object slots, and its records were
discarded. No other runs were discarded.

Limitations: x86 virtual machine, user-space implementations of kernel mechanisms, software TPM, host-cached
storage; not robot hardware. License: MIT.
