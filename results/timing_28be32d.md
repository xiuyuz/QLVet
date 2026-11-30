# The swaps' evaluation cost at 28be32d

Uncontrolled first-analysis times: each analysis as the replay ran it, often the first on its database, so it can pay for library predicates later analyses find cached; ratios between slots come from the controlled runs in $LWT_DATA_ROOT/data/stage6-v3-diagnosis/timing. CodeQL eval is CodeQL's own evaluation time; wall runs from the compile's start to the analysis' end.

- First-round draws: 414 finished analyses; CodeQL eval median 2.7 s, p95 11.8 s, max 16.9 s; wall at most 27.0 s; over 5 min: 0
- Scale-check fits: 142 finished analyses; CodeQL eval median 4.7 s, p95 26.8 s, max 43.0 s; wall at most 52.0 s; over 5 min: 0

| Draw or fit | Database | Slot | Tag | Status | CodeQL eval | Wall (compile start to end) |
|---|---|---|---|---|---|---|
| CVE-2011-4367/fit1 | CVE-2011-4367/fit1 reference-fixed | scoped_union | 28be32d | done | 5.2 s | 14.0 s |
| CVE-2011-4367/fit1 | CVE-2011-4367/fit1 reference-vulnerable | scoped_union | 28be32d | done | 6.6 s | 16.0 s |
| CVE-2011-4367/fit2 | CVE-2011-4367/fit1 reference-fixed | scoped_union | 28be32d | done | 5.1 s | 15.0 s |
| CVE-2011-4367/fit2 | CVE-2011-4367/fit1 reference-vulnerable | scoped_union | 28be32d | done | 5.2 s | 15.0 s |
| CVE-2014-7816/fit1 | CVE-2014-7816/fit1 reference-fixed | scoped_union | 28be32d | done | 4.3 s | 14.0 s |
| CVE-2014-7816/fit1 | CVE-2014-7816/fit1 reference-vulnerable | scoped_union | 28be32d | done | 4.1 s | 13.0 s |
| CVE-2014-7816/fit2 | CVE-2014-7816/fit1 reference-fixed | scoped_union | 28be32d | done | 4.6 s | 14.0 s |
| CVE-2014-7816/fit2 | CVE-2014-7816/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 3.9 s | 14.0 s |
| CVE-2014-7816/fit2 | CVE-2014-7816/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.8 s | 13.0 s |
| CVE-2014-7816/fit2 | CVE-2014-7816/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 3.8 s | 14.0 s |
| CVE-2016-9177/fit1 | CVE-2016-9177/fit1 reference-fixed | scoped_union | 28be32d | done | 2.4 s | 12.0 s |
| CVE-2016-9177/fit1 | CVE-2016-9177/fit1 reference-vulnerable | scoped_union | 28be32d | done | 2.5 s | 12.0 s |
| CVE-2016-9177/fit2 | CVE-2016-9177/fit1 reference-fixed | scoped_union | 28be32d | done | 2.2 s | 12.0 s |
| CVE-2016-9177/fit2 | CVE-2016-9177/fit1 reference-vulnerable | scoped_union | 28be32d | done | 2.4 s | 12.0 s |
| CVE-2018-1000850/fit1 | CVE-2018-1000850/fit1 reference-fixed | scoped_union | 28be32d | done | 6.2 s | 15.0 s |
| CVE-2018-1000850/fit1 | CVE-2018-1000850/fit1 reference-vulnerable | scoped_union | 28be32d | done | 6.6 s | 16.0 s |
| CVE-2018-1000850/fit2 | CVE-2018-1000850/fit1 reference-fixed | scoped_union | 28be32d | done | 6.5 s | 16.0 s |
| CVE-2018-1000850/fit2 | CVE-2018-1000850/fit1 reference-vulnerable | scoped_union | 28be32d | done | 6.2 s | 15.0 s |
| CVE-2018-1047/fit1 | CVE-2018-1047/fit1 reference-fixed | scoped_union | 28be32d | done | 7.3 s | 18.0 s |
| CVE-2018-1047/fit1 | CVE-2018-1047/fit1 reference-vulnerable | scoped_union | 28be32d | done | 10.8 s | 21.0 s |
| CVE-2018-1047/fit2 | CVE-2018-1047/fit1 reference-fixed | scoped_union | 28be32d | done | 6.4 s | 17.0 s |
| CVE-2018-1047/fit2 | CVE-2018-1047/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 6.2 s | 21.0 s |
| CVE-2018-1047/fit2 | CVE-2018-1047/fit1 reference-vulnerable | scoped_union | 28be32d | done | 9.9 s | 21.0 s |
| CVE-2018-1047/fit2 | CVE-2018-1047/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 9.2 s | 24.0 s |
| CVE-2018-12542/fit1 | CVE-2018-12542/fit1 reference-fixed | scoped_union | 28be32d | done | 3.3 s | 13.0 s |
| CVE-2018-12542/fit1 | CVE-2018-12542/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| CVE-2018-12542/fit2 | CVE-2018-12542/fit1 reference-fixed | scoped_union | 28be32d | done | 3.2 s | 12.0 s |
| CVE-2018-12542/fit2 | CVE-2018-12542/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.2 s | 12.0 s |
| CVE-2018-17297/fit1 | CVE-2018-17297/fit1 reference-fixed | scoped_union | 28be32d | done | 2.2 s | 13.0 s |
| CVE-2018-17297/fit1 | CVE-2018-17297/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.1 s | 12.0 s |
| CVE-2018-17297/fit2 | CVE-2018-17297/fit1 reference-fixed | scoped_union | 28be32d | done | 2.3 s | 12.0 s |
| CVE-2018-17297/fit2 | CVE-2018-17297/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 2.1 s | 11.0 s |
| CVE-2018-17297/fit2 | CVE-2018-17297/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.2 s | 15.0 s |
| CVE-2018-17297/fit2 | CVE-2018-17297/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 2.9 s | 12.0 s |
| CVE-2018-9159/fit1 | CVE-2018-9159/fit1 reference-fixed | scoped_union | 28be32d | done | 1.2 s | 11.0 s |
| CVE-2018-9159/fit1 | CVE-2018-9159/fit1 reference-vulnerable | scoped_union | 28be32d | done | 2.3 s | 11.0 s |
| CVE-2018-9159/fit2 | CVE-2018-9159/fit1 reference-fixed | scoped_union | 28be32d | done | 1.2 s | 10.0 s |
| CVE-2018-9159/fit2 | CVE-2018-9159/fit1 reference-vulnerable | scoped_union | 28be32d | done | 2.1 s | 11.0 s |
| CVE-2019-0225/fit1 | CVE-2019-0225/fit1 reference-fixed | scoped_union | 28be32d | done | 2.6 s | 12.0 s |
| CVE-2019-0225/fit1 | CVE-2019-0225/fit1 reference-vulnerable | scoped_union | 28be32d | done | 2.8 s | 15.0 s |
| CVE-2019-0225/fit2 | CVE-2019-0225/fit1 reference-fixed | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| CVE-2019-0225/fit2 | CVE-2019-0225/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 2.8 s | 12.0 s |
| CVE-2019-0225/fit2 | CVE-2019-0225/fit1 reference-vulnerable | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| CVE-2019-0225/fit2 | CVE-2019-0225/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| CVE-2019-17572/fit1 | CVE-2019-17572/fit1 reference-fixed | scoped_union | 28be32d | done | 3.2 s | 12.0 s |
| CVE-2019-17572/fit1 | CVE-2019-17572/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.7 s | 13.0 s |
| CVE-2019-17572/fit2 | CVE-2019-17572/fit1 reference-fixed | scoped_union | 28be32d | done | 3.5 s | 12.0 s |
| CVE-2019-17572/fit2 | CVE-2019-17572/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 3.3 s | 13.0 s |
| CVE-2019-17572/fit2 | CVE-2019-17572/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.5 s | 13.0 s |
| CVE-2019-17572/fit2 | CVE-2019-17572/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 3.6 s | 13.0 s |
| CVE-2019-17640/fit1 | CVE-2019-17640/fit1 reference-fixed | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| CVE-2019-17640/fit1 | CVE-2019-17640/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| CVE-2019-17640/fit2 | CVE-2019-17640/fit1 reference-fixed | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| CVE-2019-17640/fit2 | CVE-2019-17640/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 2.9 s | 12.0 s |
| CVE-2019-17640/fit2 | CVE-2019-17640/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.2 s | 13.0 s |
| CVE-2019-17640/fit2 | CVE-2019-17640/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 3.0 s | 12.0 s |
| CVE-2020-17519/fit1 | CVE-2020-17519/fit1 reference-fixed | scoped_union | 28be32d | done | 35.0 s | 46.0 s |
| CVE-2020-17519/fit1 | CVE-2020-17519/fit1 reference-vulnerable | scoped_union | 28be32d | done | 32.6 s | 46.0 s |
| CVE-2020-17519/fit2 | CVE-2020-17519/fit1 reference-fixed | scoped_union | 28be32d | done | 25.8 s | 37.0 s |
| CVE-2020-17519/fit2 | CVE-2020-17519/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 26.0 s | 37.0 s |
| CVE-2020-17519/fit2 | CVE-2020-17519/fit1 reference-vulnerable | scoped_union | 28be32d | done | 30.5 s | 41.0 s |
| CVE-2020-17519/fit2 | CVE-2020-17519/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 34.3 s | 45.0 s |
| CVE-2020-5405/fit1 | CVE-2020-5405/fit1 reference-fixed | scoped_union | 28be32d | done | 2.3 s | 11.0 s |
| CVE-2020-5405/fit1 | CVE-2020-5405/fit1 reference-vulnerable | scoped_union | 28be32d | done | 2.6 s | 12.0 s |
| CVE-2020-5405/fit2 | CVE-2020-5405/fit1 reference-fixed | scoped_union | 28be32d | done | 1.9 s | 11.0 s |
| CVE-2020-5405/fit2 | CVE-2020-5405/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 2.0 s | 10.0 s |
| CVE-2020-5405/fit2 | CVE-2020-5405/fit1 reference-vulnerable | scoped_union | 28be32d | done | 2.6 s | 11.0 s |
| CVE-2020-5405/fit2 | CVE-2020-5405/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 2.3 s | 11.0 s |
| CVE-2020-8570/fit1 | CVE-2020-8570/fit1 reference-fixed | scoped_union | 28be32d | done | 11.6 s | 23.0 s |
| CVE-2020-8570/fit1 | CVE-2020-8570/fit1 reference-vulnerable | scoped_union | 28be32d | done | 10.6 s | 22.0 s |
| CVE-2020-8570/fit2 | CVE-2020-8570/fit1 reference-fixed | scoped_union | 28be32d | done | 8.5 s | 19.0 s |
| CVE-2020-8570/fit2 | CVE-2020-8570/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 8.7 s | 19.0 s |
| CVE-2020-8570/fit2 | CVE-2020-8570/fit1 reference-vulnerable | scoped_union | 28be32d | done | 8.4 s | 20.0 s |
| CVE-2020-8570/fit2 | CVE-2020-8570/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 9.7 s | 20.0 s |
| CVE-2022-23082/fit1 | CVE-2022-23082/fit1 reference-fixed | scoped_union | 28be32d | done | 0.5 s | 10.0 s |
| CVE-2022-23082/fit1 | CVE-2022-23082/fit1 reference-vulnerable | scoped_union | 28be32d | done | 1.5 s | 10.0 s |
| CVE-2022-23082/fit2 | CVE-2022-23082/fit1 reference-fixed | scoped_union | 28be32d | done | 0.5 s | 9.0 s |
| CVE-2022-23082/fit2 | CVE-2022-23082/fit1 reference-vulnerable | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| CVE-2022-34662/fit1 | CVE-2022-34662/fit1 reference-fixed | scoped_union | 28be32d | done | 10.8 s | 20.0 s |
| CVE-2022-34662/fit1 | CVE-2022-34662/fit1 reference-vulnerable | scoped_union | 28be32d | done | 5.0 s | 14.0 s |
| CVE-2022-34662/fit2 | CVE-2022-34662/fit1 reference-fixed | scoped_union | 28be32d | done | 10.3 s | 20.0 s |
| CVE-2022-34662/fit2 | CVE-2022-34662/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 10.6 s | 20.0 s |
| CVE-2022-34662/fit2 | CVE-2022-34662/fit1 reference-vulnerable | scoped_union | 28be32d | done | 4.6 s | 14.0 s |
| CVE-2022-34662/fit2 | CVE-2022-34662/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 4.4 s | 14.0 s |
| CVE-2022-36007/fit1 | CVE-2022-36007/fit1 reference-fixed | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| CVE-2022-36007/fit1 | CVE-2022-36007/fit1 reference-vulnerable | scoped_union | 28be32d | done | 5.3 s | 14.0 s |
| CVE-2022-36007/fit2 | CVE-2022-36007/fit1 reference-fixed | scoped_union | 28be32d | done | 1.3 s | 11.0 s |
| CVE-2022-36007/fit2 | CVE-2022-36007/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 1.4 s | 11.0 s |
| CVE-2022-36007/fit2 | CVE-2022-36007/fit1 reference-vulnerable | scoped_union | 28be32d | done | 6.4 s | 17.0 s |
| CVE-2022-36007/fit2 | CVE-2022-36007/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 6.1 s | 15.0 s |
| CVE-2022-3782/fit1 | CVE-2022-3782/fit1 reference-fixed | scoped_union | 28be32d | done | 13.6 s | 25.0 s |
| CVE-2022-3782/fit1 | CVE-2022-3782/fit1 reference-vulnerable | scoped_union | 28be32d | done | 17.9 s | 29.0 s |
| CVE-2022-3782/fit2 | CVE-2022-3782/fit1 reference-fixed | scoped_union | 28be32d | done | 24.0 s | 35.0 s |
| CVE-2022-3782/fit2 | CVE-2022-3782/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 23.0 s | 33.0 s |
| CVE-2022-3782/fit2 | CVE-2022-3782/fit1 reference-vulnerable | scoped_union | 28be32d | done | 30.6 s | 42.0 s |
| CVE-2022-3782/fit2 | CVE-2022-3782/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 26.8 s | 38.0 s |
| CVE-2023-34478/fit1 | CVE-2023-34478/fit1 reference-fixed | scoped_union | 28be32d | done | 4.5 s | 14.0 s |
| CVE-2023-34478/fit1 | CVE-2023-34478/fit1 reference-vulnerable | scoped_union | 28be32d | done | 4.1 s | 15.0 s |
| CVE-2023-34478/fit2 | CVE-2023-34478/fit1 reference-fixed | scoped_union | 28be32d | done | 2.8 s | 12.0 s |
| CVE-2023-34478/fit2 | CVE-2023-34478/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.1 s | 13.0 s |
| CVE-2023-35887/fit1 | CVE-2023-35887/fit1 reference-fixed | scoped_union | 28be32d | done | 3.9 s | 14.0 s |
| CVE-2023-35887/fit1 | CVE-2023-35887/fit1 reference-vulnerable | scoped_union | 28be32d | done | 5.1 s | 15.0 s |
| CVE-2023-35887/fit2 | CVE-2023-35887/fit1 reference-fixed | scoped_union | 28be32d | done | 3.5 s | 12.0 s |
| CVE-2023-35887/fit2 | CVE-2023-35887/fit1 reference-vulnerable | scoped_union | 28be32d | done | 5.0 s | 15.0 s |
| CVE-2023-41044/fit1 | CVE-2023-41044/fit1 reference-fixed | scoped_union | 28be32d | done | 13.4 s | 24.0 s |
| CVE-2023-41044/fit1 | CVE-2023-41044/fit1 reference-vulnerable | scoped_union | 28be32d | done | 14.0 s | 24.0 s |
| CVE-2023-41044/fit2 | CVE-2023-41044/fit1 reference-fixed | scoped_union | 28be32d | done | 11.6 s | 21.0 s |
| CVE-2023-41044/fit2 | CVE-2023-41044/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 11.9 s | 22.0 s |
| CVE-2023-41044/fit2 | CVE-2023-41044/fit1 reference-vulnerable | scoped_union | 28be32d | done | 12.2 s | 23.0 s |
| CVE-2023-41044/fit2 | CVE-2023-41044/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 11.5 s | 21.0 s |
| CVE-2023-45277/fit1 | CVE-2023-45278/fit1 reference-fixed | scoped_union | 28be32d | done | 6.1 s | 16.0 s |
| CVE-2023-45277/fit1 | CVE-2023-45278/fit1 reference-vulnerable | scoped_union | 28be32d | done | 6.0 s | 15.0 s |
| CVE-2023-45277/fit2 | CVE-2023-45278/fit1 reference-fixed | scoped_union | 28be32d | done | 9.4 s | 18.0 s |
| CVE-2023-45277/fit2 | CVE-2023-45278/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 9.1 s | 18.0 s |
| CVE-2023-45277/fit2 | CVE-2023-45278/fit1 reference-vulnerable | scoped_union | 28be32d | done | 9.6 s | 20.0 s |
| CVE-2023-45277/fit2 | CVE-2023-45278/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 9.2 s | 19.0 s |
| CVE-2023-45278/fit1 | CVE-2023-45278/fit1 reference-fixed | scoped_union | 28be32d | done | 4.7 s | 18.0 s |
| CVE-2023-45278/fit1 | CVE-2023-45278/fit1 reference-vulnerable | scoped_union | 28be32d | done | 6.2 s | 23.0 s |
| CVE-2023-45278/fit2 | CVE-2023-45278/fit1 reference-fixed | scoped_union | 28be32d | done | 8.2 s | 22.0 s |
| CVE-2023-45278/fit2 | CVE-2023-45278/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 8.0 s | 22.0 s |
| CVE-2023-45278/fit2 | CVE-2023-45278/fit1 reference-vulnerable | scoped_union | 28be32d | done | 9.2 s | 34.0 s |
| CVE-2023-45278/fit2 | CVE-2023-45278/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 9.2 s | 31.0 s |
| CVE-2023-46749/fit1 | CVE-2023-46749/fit1 reference-fixed | scoped_union | 28be32d | done | 1.0 s | 11.0 s |
| CVE-2023-46749/fit1 | CVE-2023-46749/fit1 reference-vulnerable | scoped_union | 28be32d | done | 3.7 s | 13.0 s |
| CVE-2023-46749/fit2 | CVE-2023-46749/fit1 reference-fixed | scoped_union | 28be32d | done | 0.7 s | 9.0 s |
| CVE-2023-46749/fit2 | CVE-2023-46749/fit1 reference-vulnerable | scoped_union | 28be32d | done | 2.4 s | 12.0 s |
| CVE-2024-23673/fit1 | CVE-2024-23673/fit1 reference-fixed | scoped_union | 28be32d | done | 1.2 s | 11.0 s |
| CVE-2024-23673/fit1 | CVE-2024-23673/fit1 reference-vulnerable | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| CVE-2024-23673/fit2 | CVE-2024-23673/fit1 reference-fixed | scoped_union | 28be32d | done | 1.1 s | 10.0 s |
| CVE-2024-23673/fit2 | CVE-2024-23673/fit1 reference-vulnerable | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| CVE-2025-46096/fit1 | CVE-2025-46096/fit1 reference-fixed | scoped_union | 28be32d | done | 4.8 s | 15.0 s |
| CVE-2025-46096/fit1 | CVE-2025-46096/fit1 reference-vulnerable | scoped_union | 28be32d | done | 5.1 s | 15.0 s |
| CVE-2025-46096/fit2 | CVE-2025-46096/fit1 reference-fixed | scoped_union | 28be32d | done | 5.0 s | 14.0 s |
| CVE-2025-46096/fit2 | CVE-2025-46096/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 5.0 s | 13.0 s |
| CVE-2025-46096/fit2 | CVE-2025-46096/fit1 reference-vulnerable | scoped_union | 28be32d | done | 5.0 s | 14.0 s |
| CVE-2025-46096/fit2 | CVE-2025-46096/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 4.9 s | 13.0 s |
| CVE-2025-53622/fit1 | CVE-2025-53622/fit1 reference-fixed | scoped_union | 28be32d | done | 43.0 s | 52.0 s |
| CVE-2025-53622/fit1 | CVE-2025-53622/fit1 reference-vulnerable | scoped_union | 28be32d | done | 42.6 s | 52.0 s |
| CVE-2025-53622/fit2 | CVE-2025-53622/fit1 reference-fixed | scoped_union | 28be32d | done | 13.6 s | 23.0 s |
| CVE-2025-53622/fit2 | CVE-2025-53622/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 13.7 s | 23.0 s |
| CVE-2025-53622/fit2 | CVE-2025-53622/fit1 reference-vulnerable | scoped_union | 28be32d | done | 10.8 s | 26.0 s |
| CVE-2025-53622/fit2 | CVE-2025-53622/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 10.5 s | 20.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 0009be450df4 | scoped_union | 28be32d | done | 11.5 s | 26.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 04c9bbcd30e4 | scoped_union | 28be32d | done | 11.3 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 08a0c25f7a2a | scoped_union | 28be32d | done | 12.2 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 0b4c2452cb61 | scoped_union | 28be32d | done | 10.9 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 129c41e937e9 | scoped_union | 28be32d | done | 11.9 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 17614832c744 | scoped_union | 28be32d | done | 10.7 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 1f72fa7405d7 | scoped_union | 28be32d | done | 11.4 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 3a9a7f753c59 | scoped_union | 28be32d | done | 11.8 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 44dec62a3f7c | scoped_union | 28be32d | done | 11.6 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 4d481a22c4ad | scoped_union | 28be32d | done | 15.3 s | 25.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 67f7cf9049f1 | scoped_union | 28be32d | done | 11.2 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 68b3085bf046 | scoped_union | 28be32d | done | 12.5 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 89dce3080dd8 | scoped_union | 28be32d | done | 11.1 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 8b153a6444a0 | scoped_union | 28be32d | done | 12.3 s | 23.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | 94e2e0b9a154 | scoped_union | 28be32d | done | 11.0 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | CVE-2020-8570/fit1 reference-fixed | scoped_union | 28be32d | done | 11.8 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | CVE-2020-8570/fit1 reference-vulnerable | scoped_union | 28be32d | done | 10.8 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | a2c578968d64 | scoped_union | 28be32d | done | 11.4 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | a413ca7c18f1 | scoped_union | 28be32d | done | 11.3 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | a6813053a890 | scoped_union | 28be32d | done | 10.5 s | 20.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | adfc5fa65882 | scoped_union | 28be32d | done | 11.8 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | bc1430bc322b | scoped_union | 28be32d | done | 11.6 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | bf56ece93dff | scoped_union | 28be32d | done | 10.5 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | eee6dd666008 | scoped_union | 28be32d | done | 11.7 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | f0eb23deec61 | scoped_union | 28be32d | done | 11.6 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | f583af4dbb9b | scoped_union | 28be32d | done | 10.9 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d1 | f592e45e9ffd | scoped_union | 28be32d | done | 10.8 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 0009be450df4 | scoped_union | 28be32d | done | 16.5 s | 27.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 0009be450df4 | scoped_union_top1 | 28be32d | done | 16.2 s | 27.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 04c9bbcd30e4 | scoped_union | 28be32d | done | 9.2 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 04c9bbcd30e4 | scoped_union_top1 | 28be32d | done | 9.1 s | 20.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 08a0c25f7a2a | scoped_union | 28be32d | done | 15.9 s | 26.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 08a0c25f7a2a | scoped_union_top1 | 28be32d | done | 16.8 s | 27.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 0b4c2452cb61 | scoped_union | 28be32d | done | 8.7 s | 18.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 0b4c2452cb61 | scoped_union_top1 | 28be32d | done | 8.6 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 129c41e937e9 | scoped_union | 28be32d | done | 9.0 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 129c41e937e9 | scoped_union_top1 | 28be32d | done | 8.6 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 17614832c744 | scoped_union | 28be32d | done | 8.9 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 17614832c744 | scoped_union_top1 | 28be32d | done | 9.0 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 1f72fa7405d7 | scoped_union | 28be32d | done | 9.0 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 1f72fa7405d7 | scoped_union_top1 | 28be32d | done | 8.6 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 3a9a7f753c59 | scoped_union | 28be32d | done | 16.1 s | 26.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 3a9a7f753c59 | scoped_union_top1 | 28be32d | done | 16.3 s | 26.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 44dec62a3f7c | scoped_union | 28be32d | done | 8.5 s | 18.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 44dec62a3f7c | scoped_union_top1 | 28be32d | done | 8.6 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 4d481a22c4ad | scoped_union | 28be32d | done | 9.3 s | 20.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 4d481a22c4ad | scoped_union_top1 | 28be32d | done | 9.1 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 67f7cf9049f1 | scoped_union | 28be32d | done | 16.2 s | 26.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 67f7cf9049f1 | scoped_union_top1 | 28be32d | done | 16.6 s | 27.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 68b3085bf046 | scoped_union | 28be32d | done | 8.8 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 68b3085bf046 | scoped_union_top1 | 28be32d | done | 8.9 s | 20.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 89dce3080dd8 | scoped_union | 28be32d | done | 8.7 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 89dce3080dd8 | scoped_union_top1 | 28be32d | done | 8.3 s | 21.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 8b153a6444a0 | scoped_union | 28be32d | done | 9.0 s | 20.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 8b153a6444a0 | scoped_union_top1 | 28be32d | done | 8.2 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 94e2e0b9a154 | scoped_union | 28be32d | done | 9.0 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | 94e2e0b9a154 | scoped_union_top1 | 28be32d | done | 9.5 s | 20.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | CVE-2020-8570/fit1 reference-fixed | scoped_union | 28be32d | done | 9.0 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | CVE-2020-8570/fit1 reference-fixed | scoped_union_top1 | 28be32d | done | 9.1 s | 20.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | CVE-2020-8570/fit1 reference-vulnerable | scoped_union | 28be32d | done | 12.0 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | CVE-2020-8570/fit1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 8.4 s | 25.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | a2c578968d64 | scoped_union | 28be32d | done | 8.6 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | a2c578968d64 | scoped_union_top1 | 28be32d | done | 8.6 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | a413ca7c18f1 | scoped_union | 28be32d | done | 8.6 s | 18.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | a413ca7c18f1 | scoped_union_top1 | 28be32d | done | 8.4 s | 18.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | a6813053a890 | scoped_union | 28be32d | done | 8.8 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | a6813053a890 | scoped_union_top1 | 28be32d | done | 8.7 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | adfc5fa65882 | scoped_union | 28be32d | done | 8.8 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | adfc5fa65882 | scoped_union_top1 | 28be32d | done | 8.7 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | bc1430bc322b | scoped_union | 28be32d | done | 9.1 s | 19.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | bc1430bc322b | scoped_union_top1 | 28be32d | done | 8.7 s | 22.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | bf56ece93dff | scoped_union | 28be32d | done | 8.4 s | 18.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | bf56ece93dff | scoped_union_top1 | 28be32d | done | 8.4 s | 18.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | eee6dd666008 | scoped_union | 28be32d | done | 15.7 s | 26.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | eee6dd666008 | scoped_union_top1 | 28be32d | done | 15.7 s | 26.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | f0eb23deec61 | scoped_union | 28be32d | done | 9.6 s | 20.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | f0eb23deec61 | scoped_union_top1 | 28be32d | done | 9.4 s | 23.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | f583af4dbb9b | scoped_union | 28be32d | done | 15.2 s | 25.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | f583af4dbb9b | scoped_union_top1 | 28be32d | done | 15.8 s | 26.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | f592e45e9ffd | scoped_union | 28be32d | done | 16.9 s | 27.0 s |
| stage6-extra-kubernetes/CVE-2020-8570-d2 | f592e45e9ffd | scoped_union_top1 | 28be32d | done | 15.9 s | 26.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 009903382d14 | scoped_union | 28be32d | done | 4.0 s | 14.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 1e0b4d31dade | scoped_union | 28be32d | done | 2.8 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 347527e40db6 | scoped_union | 28be32d | done | 2.8 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 3f8e86aff69b | scoped_union | 28be32d | done | 3.5 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 41eddee8765b | scoped_union | 28be32d | done | 3.7 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 4408169764df | scoped_union | 28be32d | done | 2.8 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 50645252daa3 | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 5ba2615b76fb | scoped_union | 28be32d | done | 3.6 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 5d340a51f05e | scoped_union | 28be32d | done | 3.7 s | 14.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 68bd29c4036c | scoped_union | 28be32d | done | 3.0 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 6e59bb77786d | scoped_union | 28be32d | done | 3.5 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 752ba3a37b25 | scoped_union | 28be32d | done | 2.8 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 7b4c1ed79013 | scoped_union | 28be32d | done | 2.8 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 8072460ca8e6 | scoped_union | 28be32d | done | 3.9 s | 14.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 8cf25b3f93ee | scoped_union | 28be32d | done | 3.7 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | 90642c061bdd | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | a38f01519963 | scoped_union | 28be32d | done | 3.5 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | b22b5c468f0d | scoped_union | 28be32d | done | 3.5 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | bcf226b4a555 | scoped_union | 28be32d | done | 3.7 s | 14.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | bff2fe00ba19 | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | ea2663bd40ba | scoped_union | 28be32d | done | 3.9 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | f4e78409a365 | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | fadf7f01e7da | scoped_union | 28be32d | done | 3.6 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | stage6-extra-openrefine-untar/CVE-2023-37476-d1 reference-fixed | scoped_union | 28be32d | done | 3.0 s | 16.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d1 | stage6-extra-openrefine-untar/CVE-2023-37476-d1 reference-vulnerable | scoped_union | 28be32d | done | 3.4 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 009903382d14 | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 009903382d14 | scoped_union_top1 | 28be32d | done | 3.2 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 1e0b4d31dade | scoped_union | 28be32d | done | 2.5 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 1e0b4d31dade | scoped_union_top1 | 28be32d | done | 2.5 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 347527e40db6 | scoped_union | 28be32d | done | 2.3 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 347527e40db6 | scoped_union_top1 | 28be32d | done | 2.3 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 3f8e86aff69b | scoped_union | 28be32d | done | 3.1 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 3f8e86aff69b | scoped_union_top1 | 28be32d | done | 3.3 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 41eddee8765b | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 41eddee8765b | scoped_union_top1 | 28be32d | done | 3.3 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 4408169764df | scoped_union | 28be32d | done | 3.2 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 4408169764df | scoped_union_top1 | 28be32d | done | 2.6 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 50645252daa3 | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 50645252daa3 | scoped_union_top1 | 28be32d | done | 2.4 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 5ba2615b76fb | scoped_union | 28be32d | done | 3.5 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 5ba2615b76fb | scoped_union_top1 | 28be32d | done | 3.4 s | 14.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 5d340a51f05e | scoped_union | 28be32d | done | 3.4 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 5d340a51f05e | scoped_union_top1 | 28be32d | done | 3.1 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 68bd29c4036c | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 68bd29c4036c | scoped_union_top1 | 28be32d | done | 2.6 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 6e59bb77786d | scoped_union | 28be32d | done | 3.1 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 6e59bb77786d | scoped_union_top1 | 28be32d | done | 3.0 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 752ba3a37b25 | scoped_union | 28be32d | done | 2.9 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 752ba3a37b25 | scoped_union_top1 | 28be32d | done | 2.2 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 7b4c1ed79013 | scoped_union | 28be32d | done | 2.4 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 7b4c1ed79013 | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 8072460ca8e6 | scoped_union | 28be32d | done | 3.2 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 8072460ca8e6 | scoped_union_top1 | 28be32d | done | 3.2 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 8cf25b3f93ee | scoped_union | 28be32d | done | 3.1 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 8cf25b3f93ee | scoped_union_top1 | 28be32d | done | 3.0 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 90642c061bdd | scoped_union | 28be32d | done | 2.5 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | 90642c061bdd | scoped_union_top1 | 28be32d | done | 2.5 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | a38f01519963 | scoped_union | 28be32d | done | 3.1 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | a38f01519963 | scoped_union_top1 | 28be32d | done | 3.3 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | b22b5c468f0d | scoped_union | 28be32d | done | 3.5 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | b22b5c468f0d | scoped_union_top1 | 28be32d | done | 3.1 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | bcf226b4a555 | scoped_union | 28be32d | done | 3.5 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | bcf226b4a555 | scoped_union_top1 | 28be32d | done | 3.0 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | bff2fe00ba19 | scoped_union | 28be32d | done | 2.5 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | bff2fe00ba19 | scoped_union_top1 | 28be32d | done | 2.6 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | ea2663bd40ba | scoped_union | 28be32d | done | 3.2 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | ea2663bd40ba | scoped_union_top1 | 28be32d | done | 3.2 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | f4e78409a365 | scoped_union | 28be32d | done | 2.6 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | f4e78409a365 | scoped_union_top1 | 28be32d | done | 2.4 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | fadf7f01e7da | scoped_union | 28be32d | done | 3.3 s | 13.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | fadf7f01e7da | scoped_union_top1 | 28be32d | done | 3.1 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | stage6-extra-openrefine-untar/CVE-2023-37476-d1 reference-fixed | scoped_union | 28be32d | done | 2.6 s | 12.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | stage6-extra-openrefine-untar/CVE-2023-37476-d1 reference-fixed | scoped_union_top1 | 28be32d | done | 2.2 s | 17.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | stage6-extra-openrefine-untar/CVE-2023-37476-d1 reference-vulnerable | scoped_union | 28be32d | done | 3.4 s | 15.0 s |
| stage6-extra-openrefine-untar/CVE-2023-37476-d2 | stage6-extra-openrefine-untar/CVE-2023-37476-d1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 3.3 s | 14.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 05920994b2c0 | scoped_union | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 078d7814931f | scoped_union | 28be32d | done | 1.2 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 0deb2fd81372 | scoped_union | 28be32d | done | 1.2 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 10245c0c7ce4 | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 14a66a9ecb3a | scoped_union | 28be32d | done | 1.5 s | 10.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 1795b504c2ba | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 2dbdbc5ac997 | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 301202be8924 | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 30af143ca10c | scoped_union | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 38670527a03c | scoped_union | 28be32d | done | 1.2 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 478488271eb5 | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 5079aa3e1e1f | scoped_union | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 69c90bd8057d | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 786cf2e10bfe | scoped_union | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 955389cc4cdc | scoped_union | 28be32d | done | 1.5 s | 10.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | 96f0540c7ecc | scoped_union | 28be32d | done | 1.5 s | 10.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | a90634d4b713 | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | c7a05b54e891 | scoped_union | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | d7e86d5d1ef0 | scoped_union | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | de05c7611167 | scoped_union | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | e1c5c6f9cdb8 | scoped_union | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | ff7af38445f5 | scoped_union | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | stage6-extra-pf4j/CVE-2023-40828-d1 reference-fixed | scoped_union | 28be32d | done | 1.1 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d1 | stage6-extra-pf4j/CVE-2023-40828-d1 reference-vulnerable | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 05920994b2c0 | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 05920994b2c0 | scoped_union_top1 | 28be32d | done | 1.8 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 078d7814931f | scoped_union | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 078d7814931f | scoped_union_top1 | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 0deb2fd81372 | scoped_union | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 0deb2fd81372 | scoped_union_top1 | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 10245c0c7ce4 | scoped_union | 28be32d | done | 1.8 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 10245c0c7ce4 | scoped_union_top1 | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 14a66a9ecb3a | scoped_union | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 14a66a9ecb3a | scoped_union_top1 | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 1795b504c2ba | scoped_union | 28be32d | done | 1.8 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 1795b504c2ba | scoped_union_top1 | 28be32d | done | 1.5 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 2dbdbc5ac997 | scoped_union | 28be32d | done | 1.7 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 2dbdbc5ac997 | scoped_union_top1 | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 301202be8924 | scoped_union | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 301202be8924 | scoped_union_top1 | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 30af143ca10c | scoped_union | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 30af143ca10c | scoped_union_top1 | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 334e0db02d3f | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 334e0db02d3f | scoped_union_top1 | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 38670527a03c | scoped_union | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 38670527a03c | scoped_union_top1 | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 478488271eb5 | scoped_union | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 478488271eb5 | scoped_union_top1 | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 5079aa3e1e1f | scoped_union | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 5079aa3e1e1f | scoped_union_top1 | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 524dcdf8dd1a | scoped_union | 28be32d | done | 1.8 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 524dcdf8dd1a | scoped_union_top1 | 28be32d | done | 1.6 s | 14.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 69c90bd8057d | scoped_union | 28be32d | done | 1.8 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 69c90bd8057d | scoped_union_top1 | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 786cf2e10bfe | scoped_union | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 786cf2e10bfe | scoped_union_top1 | 28be32d | done | 1.4 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 955389cc4cdc | scoped_union | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 955389cc4cdc | scoped_union_top1 | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 96f0540c7ecc | scoped_union | 28be32d | done | 1.8 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | 96f0540c7ecc | scoped_union_top1 | 28be32d | done | 1.6 s | 14.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | a90634d4b713 | scoped_union | 28be32d | done | 1.8 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | a90634d4b713 | scoped_union_top1 | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | c7a05b54e891 | scoped_union | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | c7a05b54e891 | scoped_union_top1 | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | d7e86d5d1ef0 | scoped_union | 28be32d | done | 1.8 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | d7e86d5d1ef0 | scoped_union_top1 | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | de05c7611167 | scoped_union | 28be32d | done | 1.8 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | de05c7611167 | scoped_union_top1 | 28be32d | done | 1.4 s | 14.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | e1c5c6f9cdb8 | scoped_union | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | e1c5c6f9cdb8 | scoped_union_top1 | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | e23324b81120 | scoped_union | 28be32d | done | 1.4 s | 12.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | e23324b81120 | scoped_union_top1 | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | ff7af38445f5 | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | ff7af38445f5 | scoped_union_top1 | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | stage6-extra-pf4j/CVE-2023-40828-d1 reference-fixed | scoped_union | 28be32d | done | 1.1 s | 15.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | stage6-extra-pf4j/CVE-2023-40828-d1 reference-fixed | scoped_union_top1 | 28be32d | done | 1.1 s | 10.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | stage6-extra-pf4j/CVE-2023-40828-d1 reference-vulnerable | scoped_union | 28be32d | done | 1.4 s | 11.0 s |
| stage6-extra-pf4j/CVE-2023-40828-d2 | stage6-extra-pf4j/CVE-2023-40828-d1 reference-vulnerable | scoped_union_top1 | 28be32d | done | 1.4 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 044d0f473386 | scoped_union | 28be32d | done | 1.6 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 05a6ec9a8aa9 | scoped_union | 28be32d | done | 1.7 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 09cd1561e00f | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 2a454a026abc | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 33f524c1b94a | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 3efb4b0cb457 | scoped_union | 28be32d | done | 1.6 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 46259b30921a | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 4cdc02d7628f | scoped_union | 28be32d | done | 1.4 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 5b5358bd5246 | scoped_union | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 7a4a426d9f49 | scoped_union | 28be32d | done | 1.7 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 7c034ee45fae | scoped_union | 28be32d | done | 1.2 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 8a417952f88a | scoped_union | 28be32d | done | 1.5 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 8c6ba8fd4cba | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 8f8e3eb1ac34 | scoped_union | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | 9afacf13a43c | scoped_union | 28be32d | done | 1.2 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | a5d8c6ca0d1f | scoped_union | 28be32d | done | 1.2 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | bb8b33779128 | scoped_union | 28be32d | done | 1.6 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | c13edeac177f | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | c4e6bf4131c5 | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | df9eb13203ba | scoped_union | 28be32d | done | 1.6 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | e2fed6555861 | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | e30ac0d5218f | scoped_union | 28be32d | done | 1.2 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | f43a87ac900a | scoped_union | 28be32d | done | 1.8 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | f6308a96b370 | scoped_union | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | fd0230d1db98 | scoped_union | 28be32d | done | 1.6 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | stage6-extra-widoco/CVE-2022-4772-d2 reference-fixed | scoped_union | 28be32d | done | 1.3 s | 16.0 s |
| stage6-extra-widoco/CVE-2022-4772-d1 | stage6-extra-widoco/CVE-2022-4772-d2 reference-vulnerable | scoped_union | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 09cd1561e00f | scoped_union | 28be32d | done | 1.4 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 09cd1561e00f | scoped_union_top1 | 28be32d | done | 1.2 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 2a454a026abc | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 2a454a026abc | scoped_union_top1 | 28be32d | done | 1.3 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 33f524c1b94a | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 33f524c1b94a | scoped_union_top1 | 28be32d | done | 1.2 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 3efb4b0cb457 | scoped_union | 28be32d | done | 1.9 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 3efb4b0cb457 | scoped_union_top1 | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 46259b30921a | scoped_union | 28be32d | done | 1.9 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 46259b30921a | scoped_union_top1 | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 4cdc02d7628f | scoped_union | 28be32d | done | 1.3 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 4cdc02d7628f | scoped_union_top1 | 28be32d | done | 1.2 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 5b5358bd5246 | scoped_union | 28be32d | done | 1.9 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 5b5358bd5246 | scoped_union_top1 | 28be32d | done | 1.6 s | 12.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 7a4a426d9f49 | scoped_union | 28be32d | done | 2.0 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 7a4a426d9f49 | scoped_union_top1 | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 7c034ee45fae | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 7c034ee45fae | scoped_union_top1 | 28be32d | done | 1.3 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 8a417952f88a | scoped_union | 28be32d | done | 1.9 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 8a417952f88a | scoped_union_top1 | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 8c6ba8fd4cba | scoped_union | 28be32d | done | 1.9 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 8c6ba8fd4cba | scoped_union_top1 | 28be32d | done | 1.8 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 9afacf13a43c | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | 9afacf13a43c | scoped_union_top1 | 28be32d | done | 1.2 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | a5d8c6ca0d1f | scoped_union | 28be32d | done | 1.4 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | a5d8c6ca0d1f | scoped_union_top1 | 28be32d | done | 1.2 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | bb8b33779128 | scoped_union | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | bb8b33779128 | scoped_union_top1 | 28be32d | done | 1.6 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | c13edeac177f | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | c13edeac177f | scoped_union_top1 | 28be32d | done | 1.2 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | c4e6bf4131c5 | scoped_union | 28be32d | done | 2.0 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | c4e6bf4131c5 | scoped_union_top1 | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | df9eb13203ba | scoped_union | 28be32d | done | 1.9 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | df9eb13203ba | scoped_union_top1 | 28be32d | done | 1.6 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | e2fed6555861 | scoped_union | 28be32d | done | 1.5 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | e2fed6555861 | scoped_union_top1 | 28be32d | done | 1.7 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | e30ac0d5218f | scoped_union | 28be32d | done | 1.5 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | e30ac0d5218f | scoped_union_top1 | 28be32d | done | 1.2 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | f43a87ac900a | scoped_union | 28be32d | done | 1.9 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | f43a87ac900a | scoped_union_top1 | 28be32d | done | 1.6 s | 15.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | f6308a96b370 | scoped_union | 28be32d | done | 1.8 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | f6308a96b370 | scoped_union_top1 | 28be32d | done | 1.5 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | fd0230d1db98 | scoped_union | 28be32d | done | 1.8 s | 11.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | fd0230d1db98 | scoped_union_top1 | 28be32d | done | 1.5 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | stage6-extra-widoco/CVE-2022-4772-d2 reference-fixed | scoped_union | 28be32d | done | 1.1 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | stage6-extra-widoco/CVE-2022-4772-d2 reference-fixed | scoped_union_top1 | 28be32d | done | 1.2 s | 10.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | stage6-extra-widoco/CVE-2022-4772-d2 reference-vulnerable | scoped_union | 28be32d | done | 1.7 s | 12.0 s |
| stage6-extra-widoco/CVE-2022-4772-d2 | stage6-extra-widoco/CVE-2022-4772-d2 reference-vulnerable | scoped_union_top1 | 28be32d | done | 1.6 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 0d55ed272f87 | scoped_union | 28be32d | done | 2.3 s | 11.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 0f9fd32a6fd5 | scoped_union | 28be32d | done | 3.8 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 194a4a8f9c94 | scoped_union | 28be32d | done | 2.4 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 226c4647597f | scoped_union | 28be32d | done | 4.4 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 23e5d843c43c | scoped_union | 28be32d | done | 4.7 s | 14.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 2ab24ddb3a54 | scoped_union | 28be32d | done | 4.7 s | 14.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 34d1bcadaef6 | scoped_union | 28be32d | done | 2.3 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 455167a3f594 | scoped_union | 28be32d | done | 5.9 s | 15.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 511544beeaa2 | scoped_union | 28be32d | done | 3.8 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 56d1debb5eb0 | scoped_union | 28be32d | done | 2.4 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 595230fd42b0 | scoped_union | 28be32d | done | 4.6 s | 14.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 5d8518d9cef8 | scoped_union | 28be32d | done | 2.5 s | 11.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 655c9460f13c | scoped_union | 28be32d | done | 2.2 s | 11.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 6f6439a830e9 | scoped_union | 28be32d | done | 3.1 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 81843dcd2478 | scoped_union | 28be32d | done | 4.6 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 949e0b483a3e | scoped_union | 28be32d | done | 3.7 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 9643f3091591 | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d1 | 96882cbc2794 | scoped_union | 28be32d | done | 2.4 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d1 | bdc6ef5f1295 | scoped_union | 28be32d | done | 3.9 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d1 | bfaca97694f0 | scoped_union | 28be32d | done | 4.7 s | 14.0 s |
| stage6-goomph/CVE-2022-26049-d1 | e4819684e931 | scoped_union | 28be32d | done | 3.1 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d1 | f7b79d3bf721 | scoped_union | 28be32d | done | 4.8 s | 14.0 s |
| stage6-goomph/CVE-2022-26049-d1 | stage6-goomph/CVE-2022-26049-d2 reference-fixed | scoped_union | 28be32d | done | 6.6 s | 17.0 s |
| stage6-goomph/CVE-2022-26049-d1 | stage6-goomph/CVE-2022-26049-d2 reference-vulnerable | scoped_union | 28be32d | done | 4.7 s | 14.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 0d55ed272f87 | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 0d55ed272f87 | scoped_union_top1 | 28be32d | done | 2.6 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 0f9fd32a6fd5 | scoped_union | 28be32d | done | 2.6 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 0f9fd32a6fd5 | scoped_union_top1 | 28be32d | done | 2.5 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 194a4a8f9c94 | scoped_union | 28be32d | done | 2.7 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 194a4a8f9c94 | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 226c4647597f | scoped_union | 28be32d | done | 2.8 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 226c4647597f | scoped_union_top1 | 28be32d | done | 2.6 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 23e5d843c43c | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 23e5d843c43c | scoped_union_top1 | 28be32d | done | 2.6 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 2ab24ddb3a54 | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 2ab24ddb3a54 | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 34d1bcadaef6 | scoped_union | 28be32d | done | 11.6 s | 22.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 34d1bcadaef6 | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 455167a3f594 | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 455167a3f594 | scoped_union_top1 | 28be32d | done | 2.6 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 511544beeaa2 | scoped_union | 28be32d | done | 2.8 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 511544beeaa2 | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 56d1debb5eb0 | scoped_union | 28be32d | done | 3.3 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 56d1debb5eb0 | scoped_union_top1 | 28be32d | done | 2.6 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 595230fd42b0 | scoped_union | 28be32d | done | 3.0 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 595230fd42b0 | scoped_union_top1 | 28be32d | done | 2.7 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 5d8518d9cef8 | scoped_union | 28be32d | done | 2.5 s | 11.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 5d8518d9cef8 | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 655c9460f13c | scoped_union | 28be32d | done | 2.5 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 655c9460f13c | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 6ec7102b12fb | scoped_union | 28be32d | done | 3.2 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 6ec7102b12fb | scoped_union_top1 | 28be32d | done | 2.8 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 6f6439a830e9 | scoped_union | 28be32d | done | 6.5 s | 16.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 6f6439a830e9 | scoped_union_top1 | 28be32d | done | 2.5 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 81843dcd2478 | scoped_union | 28be32d | done | 7.2 s | 16.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 81843dcd2478 | scoped_union_top1 | 28be32d | done | 2.6 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 8cca01eec3af | scoped_union | 28be32d | done | 3.2 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 8cca01eec3af | scoped_union_top1 | 28be32d | done | 2.7 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 949e0b483a3e | scoped_union | 28be32d | done | 2.7 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 949e0b483a3e | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 9643f3091591 | scoped_union | 28be32d | done | 5.9 s | 15.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 9643f3091591 | scoped_union_top1 | 28be32d | done | 2.5 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 96882cbc2794 | scoped_union | 28be32d | done | 2.6 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 96882cbc2794 | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 9a27958877b1 | scoped_union | 28be32d | done | 4.6 s | 14.0 s |
| stage6-goomph/CVE-2022-26049-d2 | 9a27958877b1 | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | bdc6ef5f1295 | scoped_union | 28be32d | done | 11.7 s | 22.0 s |
| stage6-goomph/CVE-2022-26049-d2 | bdc6ef5f1295 | scoped_union_top1 | 28be32d | done | 2.6 s | 13.0 s |
| stage6-goomph/CVE-2022-26049-d2 | bfaca97694f0 | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | bfaca97694f0 | scoped_union_top1 | 28be32d | done | 2.5 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | e4819684e931 | scoped_union | 28be32d | done | 2.9 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | e4819684e931 | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | f7b79d3bf721 | scoped_union | 28be32d | done | 2.9 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | f7b79d3bf721 | scoped_union_top1 | 28be32d | done | 2.6 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | stage6-goomph/CVE-2022-26049-d2 reference-fixed | scoped_union | 28be32d | done | 5.1 s | 15.0 s |
| stage6-goomph/CVE-2022-26049-d2 | stage6-goomph/CVE-2022-26049-d2 reference-fixed | scoped_union_top1 | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | stage6-goomph/CVE-2022-26049-d2 reference-vulnerable | scoped_union | 28be32d | done | 2.7 s | 12.0 s |
| stage6-goomph/CVE-2022-26049-d2 | stage6-goomph/CVE-2022-26049-d2 reference-vulnerable | scoped_union_top1 | 28be32d | done | 2.7 s | 11.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 04373d6a4481 | scoped_union | 28be32d | done | 3.9 s | 13.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 157b0de2a634 | scoped_union | 28be32d | done | 4.3 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 16b275a57bee | scoped_union | 28be32d | done | 4.5 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 1bb47957092a | scoped_union | 28be32d | done | 4.3 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 1ecf16bc0b04 | scoped_union | 28be32d | done | 3.8 s | 13.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 2520ee18a530 | scoped_union | 28be32d | done | 4.2 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 363d66463afa | scoped_union | 28be32d | done | 4.3 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 3fe7cdabd087 | scoped_union | 28be32d | done | 4.4 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 40e299381cce | scoped_union | 28be32d | done | 4.0 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 411309e1b2b1 | scoped_union | 28be32d | done | 4.2 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 412bb67191b6 | scoped_union | 28be32d | done | 4.4 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 4ae1100aabff | scoped_union | 28be32d | done | 4.0 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 6bb984ffed5e | scoped_union | 28be32d | done | 4.2 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 6c4ab680b9f2 | scoped_union | 28be32d | done | 4.6 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 7f39ab32dec5 | scoped_union | 28be32d | done | 4.2 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 7fb5b5349400 | scoped_union | 28be32d | done | 4.1 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 8aab193dc278 | scoped_union | 28be32d | done | 4.1 s | 15.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 93b9f1725688 | scoped_union | 28be32d | done | 4.3 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 9ad882e88584 | scoped_union | 28be32d | done | 4.2 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | 9b2d304ca219 | scoped_union | 28be32d | done | 4.2 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | d714dc5d62ad | scoped_union | 28be32d | done | 4.5 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | deb8c7fcb0ff | scoped_union | 28be32d | done | 4.3 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | eee7df81f8d4 | scoped_union | 28be32d | done | 4.2 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | f08860cec169 | scoped_union | 28be32d | done | 4.2 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | f7e633e5ee0e | scoped_union | 28be32d | done | 4.5 s | 14.0 s |
| stage6-karaf/CVE-2022-22932-d1 | stage6-karaf/CVE-2022-22932-d1 reference-fixed | scoped_union | 28be32d | done | 4.1 s | 13.0 s |
| stage6-karaf/CVE-2022-22932-d1 | stage6-karaf/CVE-2022-22932-d1 reference-vulnerable | scoped_union | 28be32d | done | 3.9 s | 13.0 s |

At or over the 1800 s per-call limit: none.
