# LimniFS Benchmark Report

- **Date:** epoch:1797910130
- **Platform:** macos aarch64
- **Iterations per measurement:** 1

## Datasets

| Category | Dataset | Input (MB) |
|---|---|---:|
| Source Code | php | 140.0 |
| Source Code | python | 95.2 |
| Source Code | taxi-csv | 359.3 |
| AI Models | gpt2 | 522.7 |

## Results by Category

### Source Code

#### Create

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| php | limnifs:balanced | 1.498 | 1.597 | 276.8 | 94 | 27.23 | 19.44 |
| python | limnifs:balanced | 2.024 | 1.845 | 835.0 | 47 | 33.92 | 35.63 |
| taxi-csv | limnifs:balanced | 7.648 | 7.607 | 2874.8 | 47 | 59.05 | 16.43 |

#### Extract

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| php | limnifs:balanced | 2.213 | 3.173 | 276.8 | 63 | 140.04 | 100.00 |
| python | limnifs:balanced | 0.537 | 0.867 | 835.0 | 177 | 95.20 | 100.00 |
| taxi-csv | limnifs:balanced | 0.292 | 0.486 | 2874.8 | 1230 | 359.32 | 100.00 |

#### Verify

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| php | limnifs:balanced | 0.005 | 0.000 | 0.0 | 28176 | 0.00 | 0.00 |
| python | limnifs:balanced | 0.026 | 0.000 | 0.0 | 3693 | 0.00 | 0.00 |
| taxi-csv | limnifs:balanced | 0.004 | 0.000 | 0.0 | 93893 | 0.00 | 0.00 |

### AI Models

#### Create

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| gpt2 | limnifs:balanced | 0.706 | 2.126 | 2588.4 | 740 | 475.89 | 91.04 |

#### Extract

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| gpt2 | limnifs:balanced | 0.398 | 0.199 | 2588.4 | 1313 | 522.71 | 100.00 |

#### Verify

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| gpt2 | limnifs:balanced | 0.007 | 0.000 | 0.0 | 75950 | 0.00 | 0.00 |

## Win/Loss Matrix

Winner per (dataset × operation) by **median time** (lower is better).

| Dataset | Operation | limnifs:balanced |
|---|---|:---: |
| php | create | ✅ |
| php | extract | ✅ |
| php | verify | ✅ |
| python | create | ✅ |
| python | extract | ✅ |
| python | verify | ✅ |
| taxi-csv | create | ✅ |
| taxi-csv | extract | ✅ |
| taxi-csv | verify | ✅ |
| gpt2 | create | ✅ |
| gpt2 | extract | ✅ |
| gpt2 | verify | ✅ |

### Win Count

| Format | Wins (lowest median time) |
|---|---:|
| limnifs:balanced | 12 |
