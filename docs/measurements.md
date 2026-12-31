# Complete circuit measurements

The first three timing tables use revision 1 at commit `4f0f07e`, with equal heights, the pinned Plonky3 revision and native CPU instructions. Each workload ran twice in separate processes. The generator follows [design §16](design.md#16-measurements-commands-and-environment) and creates a balanced stream for the specified old-tree size. Each proof verified.

Times are milliseconds. Peak GB is peak resident memory in decimal gigabytes. Check + rows includes the native check and witness preparation. Fill covers the trace matrices. Prove measures the batch prover. Verify includes proof decoding and a fresh setup in this series. The current benchmark reports the prover's own verification separately as `self_verify_ms`, using the setup already prepared for proving. Serialization and workload generation are outside the timed phases.

## Commands

From the workspace root, build the release binary and run the complete series for each rate. The default rate is 1/4. The optional pair of arguments selects one workload, with the old-tree size in millions.

```sh
RUSTFLAGS="-Ctarget-cpu=native" cargo build --locked --release --bin bench
RAYON_NUM_THREADS=18 target/release/bench --rate 1/4
RAYON_NUM_THREADS=12 target/release/bench --rate 1/4
RAYON_NUM_THREADS=12 target/release/bench --rate 1/2
target/release/bench --rate 1/8 250 1
```

The first series used the Mac, and the next two used the Ryzen. The last command illustrates the third supported rate. Peak memory comes from the system time utility, with Linux procfs or the macOS Python resource counter as a fallback.

## Shapes

| New / old | log₂ height | Hash instances | Committed cells |
|---|---:|---:|---:|
| 250 / 1 M | 16 | 4 | 153,485,312 |
| 250 / 100 M | 17 | 3 | 239,337,472 |
| 1,000 / 1 M | 18 | 3 | 478,674,944 |
| 1,000 / 100 M | 19 | 3 | 957,349,888 |

## Mac M5 Pro, 18 threads, rate 1/4, native build

| New / old | log₂ height / Hash count | Run | Check + rows | Fill | Prove | Verify, first call | Proof bytes | Peak GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 16 / 4 | 1 | 50.674 | 78.564 | 574.742 | 47.258 | 1111786 | 3.179 |
| 250 / 1 M | 16 / 4 | 2 | 44.088 | 75.838 | 605.963 | 54.389 | 1111786 | 3.175 |
| 250 / 100 M | 17 / 3 | 1 | 26.583 | 121.460 | 793.538 | 38.081 | 926061 | 4.972 |
| 250 / 100 M | 17 / 3 | 2 | 31.883 | 118.975 | 842.134 | 77.718 | 926061 | 4.974 |
| 1000 / 1 M | 18 / 3 | 1 | 33.150 | 224.088 | 1689.831 | 38.828 | 953015 | 9.917 |
| 1000 / 1 M | 18 / 3 | 2 | 32.198 | 223.272 | 1649.269 | 41.504 | 953015 | 9.922 |
| 1000 / 100 M | 19 / 3 | 1 | 32.524 | 433.384 | 14584.335 | 39.205 | 976071 | 13.010 |
| 1000 / 100 M | 19 / 3 | 2 | 37.526 | 428.106 | 8889.235 | 41.660 | 976071 | 17.248 |

## Ryzen 5 3600, 12 threads, rate 1/4, native build

| New / old | log₂ height / Hash count | Run | Check + rows | Fill | Prove | Verify, first call | Proof bytes | Peak GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 16 / 4 | 1 | 88.662 | 255.055 | 2547.792 | 99.775 | 1111786 | 3.146 |
| 250 / 1 M | 16 / 4 | 2 | 80.966 | 261.932 | 2556.745 | 109.838 | 1111786 | 3.144 |
| 250 / 100 M | 17 / 3 | 1 | 69.045 | 447.646 | 3957.081 | 77.552 | 926061 | 4.931 |
| 250 / 100 M | 17 / 3 | 2 | 68.586 | 460.977 | 3949.963 | 82.512 | 926061 | 4.932 |
| 1000 / 1 M | 18 / 3 | 1 | 85.113 | 897.697 | 8370.749 | 76.670 | 953015 | 9.855 |
| 1000 / 1 M | 18 / 3 | 2 | 80.526 | 911.385 | 7877.857 | 76.126 | 953015 | 9.853 |
| 1000 / 100 M | 19 / 3 | 1 | 98.450 | 1958.827 | 17354.328 | 76.839 | 976071 | 19.690 |
| 1000 / 100 M | 19 / 3 | 2 | 97.069 | 2057.703 | 16712.904 | 80.688 | 976071 | 19.700 |

## Ryzen 5 3600, 12 threads, rate 1/2, native build

| New / old | log₂ height / Hash count | Run | Check + rows | Fill | Prove | Verify, first call | Proof bytes | Peak GB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 16 / 4 | 1 | 89.539 | 302.683 | 2149.772 | 103.364 | 2097882 | 1.877 |
| 250 / 1 M | 16 / 4 | 2 | 81.355 | 253.176 | 1941.150 | 102.836 | 2097882 | 1.876 |
| 250 / 100 M | 17 / 3 | 1 | 68.970 | 476.770 | 2968.640 | 79.329 | 1741671 | 2.927 |
| 250 / 100 M | 17 / 3 | 2 | 69.804 | 454.940 | 3026.807 | 79.197 | 1741671 | 2.932 |
| 1000 / 1 M | 18 / 3 | 1 | 80.133 | 866.816 | 5684.434 | 87.769 | 1784584 | 5.871 |
| 1000 / 1 M | 18 / 3 | 2 | 83.403 | 886.503 | 5733.242 | 79.743 | 1784584 | 5.861 |
| 1000 / 100 M | 19 / 3 | 1 | 98.917 | 1983.088 | 11513.210 | 80.080 | 1826376 | 11.705 |
| 1000 / 100 M | 19 / 3 | 2 | 97.703 | 1978.842 | 11481.294 | 79.426 | 1826376 | 11.709 |

## Recorded aggregator batches

The memory backend of ristik/aggregator-go at `e7a77c9` produced eight consecutive committed rounds for each batch size. A local Go test overlay used the backend's snapshot, consistency proof and reference verification helpers. Each series started with an empty tree and a seeded generator for 32-byte keys and transaction hashes. Reference time was 1,800,000,000 plus the round number. Each round was verified and committed before the next snapshot. No public network was involved.

On the M5 Pro, `prove-file` from this repository at `ac7f2d3` proved and self-verified all 16 envelopes at rate 1/4 using 18 workers. Selected rounds below show the actual old-leaf counts. The envelope is the plain proof. The STARK byte count includes the revision-1 header.

| Leaves | Round | Old leaves | Envelope bytes | log₂ height / Hash count | Check + rows ms | Fill ms | Prove ms | Self-verify ms | STARK bytes |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 | 2 | 250 | 28,683 | 14 / 3 | 27.148 | 18.496 | 126.329 | 11.256 | 861,779 |
| 250 | 8 | 1,750 | 48,663 | 15 / 3 | 26.415 | 33.459 | 229.003 | 10.953 | 883,805 |
| 1,000 | 1 | 0 | 69,002 | 15 / 3 | 42.160 | 39.860 | 218.473 | 10.587 | 887,261 |
| 1,000 | 8 | 7,000 | 193,926 | 17 / 3 | 28.466 | 117.804 | 813.890 | 10.872 | 924,845 |

```sh
RUSTFLAGS="-Ctarget-cpu=native" cargo build --locked --release --bin prove-file
RAYON_NUM_THREADS=18 target/release/prove-file record.json --rate 1/4
```

The JSON record has hexadecimal strings `envelope`, `old` and `new`, plus integer `tau` and `n`. For an absent old root use null or an empty string. The caller supplies the authenticated statement. The [stored vector](../testdata/integration.json) is also a valid input.

## Ryzen 5 3600, one thread, quarter-rate C interface

These are separate runs of the [ABI exercise](../crates/verifier-c/examples/exercise.rs) at `64aa57c` with Rust 1.99.1. Each process called `rsmt_warm_v1` once for all 56 setups and the known answers. It then proved the three workloads in order, 250 / 1 M, 250 / 100 M and 1,000 / 1 M. Cached times cover 50 calls to `rsmt_verify_v1` per shape, including decoding and public inputs. Prove time covers the batch prover only. The native build is a measurement variant. The release archive uses the baseline.

```sh
cargo +stable build --release --locked --offline -p verifier-c --example exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise
RUSTFLAGS="-Ctarget-cpu=native" cargo +stable build --release --locked --offline -p verifier-c --example exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise
```

| Build | Warm ms | Height / Hash count | Proof bytes | Prove ms | Cached verify ms, min / median / max |
|---|---:|---:|---:|---:|---:|
| Baseline | 2,815.807 | 2^16 / 4 | 1,111,786 | 37,386.224 | 28.187 / 28.425 / 34.684 |
| Baseline | 2,815.807 | 2^17 / 3 | 926,061 | 59,830.077 | 22.053 / 22.370 / 28.399 |
| Baseline | 2,815.807 | 2^18 / 3 | 953,015 | 123,777.400 | 22.126 / 22.696 / 28.791 |
| Native | 2,742.245 | 2^16 / 4 | 1,111,786 | 10,624.416 | 27.008 / 27.554 / 31.937 |
| Native | 2,742.245 | 2^17 / 3 | 926,061 | 17,035.511 | 20.910 / 21.310 / 28.423 |
| Native | 2,742.245 | 2^18 / 3 | 953,015 | 34,563.110 | 21.159 / 21.568 / 24.332 |

At 250 / 1 M, the native build reduced proving time from 37.39 to 10.62 seconds. Median verification fell from 28.43 to 27.55 ms. Peak RSS for the complete process was 9.85 GB for baseline and 9.84 GB for native.

## Unequal-height benchmarks

On the M5 Pro, preparing and proving 250 inserts at rate 1/4 took **461 ms** into 1 M old leaves and **665 ms** into 100 M with unequal heights. These times were 33% and 36% lower than the original revision-1 runs below. Of that improvement, faster trace filling alone brought the revision-1 totals down by 6% and 9%. The batch prover by itself took slightly longer on the revised equal-height runs. Only the mixed runs reduced the number of committed cells.

The faster fill applies to ordinary revision-1 proofs. It leaves the zero Tree prefix in the destination matrix, maps request IDs while copying each row, and fills the matrices concurrently. Hash workers expand each byte to eight field elements and process 32 whole families together. The preceding family's last four rows supply the delay state at each boundary.

**Unequal heights are for local measurement.** The pinned calculation in [design §5.3](design.md#53-scope-of-the-budget) covers equal heights. The feature uses the existing AIRs, rates and query counts with separate per-table heights and a distinct transcript tag. It proves and verifies an in-memory batch and reports its size. It emits no wire proof. Revision 1 remains the default with or without the feature.

```sh
RUSTFLAGS="-Ctarget-cpu=native" cargo build --locked --release -p prover --features mixed-height --bins
export RAYON_NUM_THREADS=18
target/release/bench --rate 1/4 250 1
target/release/bench --mixed --rate 1/4 250 1
target/release/bench --mixed=2 --rate 1/4 250 100
target/release/bench --mixed --rate 1/2 1000 100
target/release/prove-file testdata/integration.json --mixed --rate 1/4
```

### Table sizes

`--mixed` allows up to four Hash instances. `--mixed=N` sets a maximum from 1 to 4. The planner uses the smallest Tree that fits and selects the fewest committed cells among shapes that pack by first fit. It breaks ties by preferring fewer instances. The reported heights in the CLI are row counts. The table gives their base-two logarithms in batch order.

| New / old | log₂ Tree | log₂ Hash | Committed cells | Reduction from v1 |
|---|---:|---|---:|---:|
| 250 / 1 M | 13 | 17, 16, 13, 12 | 110,067,712 | 28.3% |
| 250 / 100 M | 14 | 18, 15, 14 | 165,183,488 | 31.0% |
| 1,000 / 1 M | 15 | 19, 17, 16 | 381,091,840 | 20.4% |
| 1,000 / 100 M | 16 | 20, 16, 12, 9 | 595,478,528 | 37.8% |

### Mac M5 Pro, 18 threads, native build

Old v1 is commit `4c79fbb`. New v1 and Mixed are the revised implementation, built with Rust 1.101.0 and the same locked dependencies and compiler flags. Each process generated one synthetic workload, proved it and self-verified. Each invocation of `bench` runs two such processes. The four-run comparisons used two invocations per configuration, with the original binary at the start and end of each series. The 1,000-leaf comparisons use rate 1/2 to limit memory use. The largest case has no new equal-height timing here. These are local measurements, with no extrapolation to Ryzen.

Times are medians in milliseconds. **Total** is the median of each run's check and row preparation, fill and batch proving times added together. Leaves/s uses that total. The individual medians need not sum to it. Workload generation, serialization and self-verification are outside Total. Verify includes wire decoding for v1 and checks the in-memory proof for Mixed. Body bytes exclude the 85-byte v1 header for comparison. Peak GB is the largest process RSS in decimal GB.

| New / old | Rate | Mode | Runs | Check + rows | Fill | Prove | Total | Verify | Leaves/s | Body bytes | Peak GB |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 250 / 1 M | 1/4 | Old v1 | 4 | 39.06 | 81.98 | 568.92 | 691.20 | 15.20 | 362 | 1,111,701 | 3.182 |
| 250 / 1 M | 1/4 | New v1 | 4 | 40.01 | 18.61 | 589.98 | 647.55 | 15.47 | 386 | 1,111,701 | 3.172 |
| 250 / 1 M | 1/4 | Mixed | 4 | 38.51 | 13.08 | 410.58 | 460.51 | 14.41 | 543 | 1,161,209 | 2.401 |
| 250 / 100 M | 1/4 | Old v1 | 4 | 32.68 | 137.00 | 870.52 | 1040.67 | 28.57 | 240 | 925,976 | 4.978 |
| 250 / 100 M | 1/4 | New v1 | 4 | 33.01 | 24.46 | 888.83 | 947.82 | 12.49 | 264 | 925,976 | 4.961 |
| 250 / 100 M | 1/4 | Mixed | 4 | 32.46 | 15.88 | 617.09 | 665.36 | 12.48 | 376 | 964,834 | 3.648 |
| 1,000 / 1 M | 1/2 | Old v1 | 2 | 38.00 | 256.92 | 1279.43 | 1574.35 | 15.00 | 635 | 1,784,499 | 5.915 |
| 1,000 / 1 M | 1/2 | New v1 | 2 | 40.28 | 34.07 | 1284.23 | 1358.57 | 15.41 | 736 | 1,784,499 | 5.881 |
| 1,000 / 1 M | 1/2 | Mixed | 2 | 36.39 | 32.72 | 1043.52 | 1112.63 | 13.61 | 899 | 1,900,501 | 4.948 |
| 1,000 / 100 M | 1/2 | Mixed | 2 | 49.61 | 48.06 | 1758.34 | 1856.01 | 18.42 | 539 | 2,325,480 | 7.852 |
| 250 / 1 M | 1/2 | Mixed | 2 | 39.12 | 13.52 | 314.88 | 367.52 | 16.26 | 680 | 2,186,535 | 1.431 |
| 250 / 100 M | 1/2 | Mixed | 2 | 32.31 | 20.28 | 451.53 | 504.11 | 13.34 | 496 | 1,809,267 | 2.167 |
| 1,000 / 1 M | 1/4 | Mixed | 2 | 36.52 | 34.39 | 1431.57 | 1502.47 | 12.80 | 666 | 1,021,174 | 8.325 |

### Cost of fewer Hash instances

At 250 inserts and rate 1/4, the minimum-cell mixed layouts produced bodies 4.2–4.5% larger than revision 1. Limiting the number of Hash tables brought both below the revision-1 sizes.

Each row here uses two processes with the indicated limit. Compared with unrestricted mixed shapes at 250 / 1 M and rate 1/4, capping at three reduced the body by 197,933 bytes for about 10 ms more preparation and proving time. At 250 / 100 M a cap of two saved 213,677 bytes for about 12 ms more. These small timing differences deserve a longer run before choosing a limit for a specific machine.

| New / old | Rate | Limit | log₂ Hash | Prove ms | Total ms | Leaves/s | Body bytes | Peak GB |
|---|---|---:|---|---:|---:|---:|---:|---:|
| 250 / 1 M | 1/4 | 2 | 18 | 507.94 | 543.58 | 460 | 538,616 | 3.083 |
| 250 / 1 M | 1/4 | 3 | 17, 16, 14 | 424.93 | 470.59 | 531 | 963,276 | 2.444 |
| 250 / 100 M | 1/4 | 2 | 18, 16 | 633.39 | 677.59 | 369 | 751,157 | 3.827 |
| 1,000 / 1 M | 1/2 | 2 | 19, 18 | 1083.46 | 1149.63 | 870 | 1,468,449 | 5.347 |
| 1,000 / 100 M | 1/2 | 2 | 20, 17 | 1830.94 | 1914.09 | 522 | 1,496,737 | 8.222 |
