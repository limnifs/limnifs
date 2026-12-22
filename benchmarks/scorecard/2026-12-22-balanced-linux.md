# LimniFS Benchmark Report

- **Date:** epoch:1797910150
- **Platform:** macos aarch64
- **Iterations per measurement:** 1

## Datasets

| Category | Dataset | Input (MB) |
|---|---|---:|
| Source Code | linux | 1328.6 |

## Results by Category

### Source Code

#### Create

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| linux | limnifs:balanced | 12.617 | 17.888 | 2871.2 | 105 | 342.50 | 25.78 |

#### Extract

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| linux | limnifs:balanced | 10.217 | 15.017 | 2871.2 | 130 | 1328.64 | 100.00 |

#### Verify

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| linux | limnifs:balanced | 0.004 | 0.000 | 0.0 | 358269 | 0.00 | 0.00 |

## Win/Loss Matrix

Winner per (dataset × operation) by **median time** (lower is better).

| Dataset | Operation | limnifs:balanced |
|---|---|:---: |
| linux | create | ✅ |
| linux | extract | ✅ |
| linux | verify | ✅ |

### Win Count

| Format | Wins (lowest median time) |
|---|---:|
| limnifs:balanced | 3 |
