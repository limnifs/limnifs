# LimniFS Benchmark Report

- **Date:** epoch:1798097891
- **Platform:** macos aarch64
- **Iterations per measurement:** 1

## Datasets

| Category | Dataset | Input (MB) |
|---|---|---:|
| Benchmark Corpora | silesia | 202.1 |

## Results by Category

### Benchmark Corpora

#### Create

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| silesia | limnifs:balanced | 0.542 | 1.973 | 3065.8 | 373 | 88.85 | 43.96 |
| silesia | limnifs:max-ratio | 60.228 | 111.418 | 2581.1 | 3 | 47.21 | 23.36 |
| silesia | limnifs:max-ratio-seekable | 29.993 | 96.752 | 3065.8 | 7 | 48.88 | 24.18 |
| silesia | erofs | 1.028 | 4.097 | 876.2 | 197 | 85.95 | 42.53 |
| silesia | squashfs | 0.219 | 0.645 | 876.2 | 922 | 72.01 | 35.63 |
| silesia | tar+zstd | 0.324 | 0.706 | 876.2 | 623 | 69.91 | 34.59 |
| silesia | dwarfs | 28.436 | 115.896 | 2859.6 | 7 | 50.72 | 25.10 |
| silesia | squashfs-zstd15 | 6.942 | 29.301 | 2859.6 | 29 | 60.11 | 29.74 |
| silesia | tar+xz | 26.357 | 98.276 | 2859.6 | 8 | 47.21 | 23.36 |

#### Extract

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| silesia | limnifs:balanced | 0.195 | 0.475 | 3065.8 | 1037 | 202.12 | 100.00 |
| silesia | limnifs:max-ratio | 19.783 | 62.611 | 2581.1 | 10 | 202.12 | 100.00 |
| silesia | limnifs:max-ratio-seekable | 7.085 | 30.442 | 3065.8 | 29 | 202.12 | 100.00 |
| silesia | erofs | 0.281 | 0.172 | 876.2 | 719 | 202.12 | 100.00 |
| silesia | squashfs | 0.189 | 0.317 | 876.2 | 1068 | 202.12 | 100.00 |
| silesia | tar+zstd | 0.310 | 0.392 | 876.2 | 652 | 202.12 | 100.00 |
| silesia | dwarfs | 0.319 | 0.381 | 2859.6 | 634 | 202.12 | 100.00 |
| silesia | squashfs-zstd15 | 0.165 | 0.373 | 2859.6 | 1228 | 202.12 | 100.00 |
| silesia | tar+xz | 1.355 | 3.668 | 2859.6 | 149 | 202.12 | 100.00 |

#### Verify

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| silesia | limnifs:balanced | 0.004 | 0.000 | 0.0 | 45768 | 0.00 | 0.00 |
| silesia | limnifs:max-ratio | 0.251 | 0.000 | 0.0 | 805 | 0.00 | 0.00 |
| silesia | limnifs:max-ratio-seekable | 0.012 | 0.000 | 0.0 | 16202 | 0.00 | 0.00 |

#### Extract_one

| Dataset | Format | Median (s) | CPU user+sys (s) | Peak RSS (MiB) | Throughput (MB/s) | Output (MB) | Ratio (%) |
|---|---|---:|---:|---:|---:|---:|---:|
| silesia | erofs | 0.022 | 0.013 | 3065.8 | 0 | 0.00 | 0.00 |
| silesia | squashfs | 0.011 | 0.020 | 3065.8 | 0 | 0.00 | 0.00 |
| silesia | squashfs-zstd15 | 0.010 | 0.024 | 3065.8 | 0 | 0.00 | 0.00 |

## Win/Loss Matrix

Winner per (dataset × operation) by **median time** (lower is better).

| Dataset | Operation | limnifs:balanced | limnifs:max-ratio | limnifs:max-ratio-seekable | erofs | squashfs | tar+zstd | dwarfs | squashfs-zstd15 | tar+xz |
|---|---|:---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| silesia | create | 2.47× | 274.71× | 136.80× | 4.69× | ✅ | 1.48× | 129.70× | 31.66× | 120.22× |
| silesia | extract | 1.18× | 120.19× | 43.05× | 1.71× | 1.15× | 1.88× | 1.94× | ✅ | 8.23× |
| silesia | verify | ✅ | 56.86× | 2.82× | · | · | · | · | · | · |
| silesia | extract_one | · | · | · | 2.21× | 1.11× | · | · | ✅ | · |

### Win Count

| Format | Wins (lowest median time) |
|---|---:|
| limnifs:balanced | 1 |
| limnifs:max-ratio | 0 |
| limnifs:max-ratio-seekable | 0 |
| erofs | 0 |
| squashfs | 1 |
| tar+zstd | 0 |
| dwarfs | 0 |
| squashfs-zstd15 | 2 |
| tar+xz | 0 |
