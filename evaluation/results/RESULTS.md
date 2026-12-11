# Evaluation results

Configuration A counts every advisory affecting an installed version, which is what a presence-based scanner reports. Configuration B keeps the same advisories and separates those whose package is actually used in the analysed code from those where no usage path was demonstrated.

## Alerts before and after reachability

| Project | Components | A: alerts by presence | B: still to look at | Deprioritised | Reduction |
|---|---|---|---|---|---|
| cleanproj | 1 | 4 | 4 | 0 | 0 % |
| dataproc | 5 | 176 | 22 | 154 | 88 % |
| webapp | 6 | 77 | 10 | 67 | 87 % |
| **total** | | **257** | **36** | **221** | **86 %** |

## Reachability detail

| Project | Reachable | Potentially used | Not demonstrated | Unknown | Status | Time |
|---|---|---|---|---|---|---|
| cleanproj | 0 | 4 | 0 | 0 | COMPLETED_PARTIAL | 2.2 s |
| dataproc | 0 | 22 | 154 | 0 | COMPLETED_PARTIAL | 47.0 s |
| webapp | 0 | 10 | 67 | 0 | COMPLETED_PARTIAL | 18.9 s |

## Risk priority after the rules

| Project | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN |
|---|---|---|---|---|---|
| cleanproj | 0 | 0 | 4 | 0 | 0 |
| dataproc | 0 | 4 | 25 | 75 | 72 |
| webapp | 1 | 3 | 1 | 45 | 27 |

## How to read this

- **Deprioritised is not dismissed.** A `NOT_DEMONSTRATED` advisory is still reported; it is ranked lower because no usage path was demonstrated in the analysed scope. Static analysis misses dynamic imports and plugins.
- **Unknown counts as work to do**, never as a win.
- One source only (OSV). NVD, GHSA, Grype, EPSS and KEV are not queried, so every run is `COMPLETED_PARTIAL` by the project's own rule.
- Reachability is at **package level**: no advisory is claimed `REACHABLE`, which would require showing the vulnerable function is called.
