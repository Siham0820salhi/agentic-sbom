# Evaluation results

Configuration A counts every advisory affecting an installed version, which is what a presence-based scanner reports. Configuration B keeps the same advisories and separates those whose package is actually used in the analysed code from those where no usage path was demonstrated.

## Alerts before and after reachability

| Project | Components | A: alerts by presence | B: still to look at | Deprioritised | Reduction |
|---|---|---|---|---|---|
| bigapp | 40 | 368 | 97 | 271 | 74 % |
| cleanproj | 5 | 20 | 20 | 0 | 0 % |
| dataproc | 10 | 204 | 50 | 154 | 75 % |
| webapp | 18 | 87 | 18 | 69 | 79 % |
| **total** | | **679** | **185** | **494** | **73 %** |

## Reachability detail

| Project | Reachable | Potentially used | Not demonstrated | Unknown | Status | Time |
|---|---|---|---|---|---|---|
| bigapp | 0 | 97 | 271 | 0 | COMPLETED_PARTIAL | 88.6 s |
| cleanproj | 0 | 20 | 0 | 0 | COMPLETED_PARTIAL | 5.0 s |
| dataproc | 0 | 50 | 154 | 0 | COMPLETED_PARTIAL | 51.8 s |
| webapp | 0 | 18 | 69 | 0 | COMPLETED_PARTIAL | 19.2 s |

## Direct against transitive dependencies

This is the question the project asks. A project described by a `requirements.txt` carries no dependency graph: its transitive count is an absence of data, not a result, and the Graph column says so.

| Project | Graph | Direct comp. | Transitive comp. | Max depth | Direct alerts | Transitive alerts | Direct still to look at | Transitive still to look at |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| bigapp | yes | 19 | 21 | 4 | 326 | 42 | 87 | 10 |
| cleanproj | yes | 1 | 4 | 2 | 4 | 16 | 4 | 16 |
| dataproc | yes | 5 | 5 | 2 | 176 | 28 | 22 | 28 |
| webapp | yes | 5 | 13 | 3 | 51 | 36 | 10 | 8 |
| **total** | | | | | **557** | **122** | **123** | **62** |

- **Direct**: 557 alerts, 123 still to look at, deprioritised 78 %.
- **Transitive**: 122 alerts, 62 still to look at, deprioritised 49 %.

## Advisory records against distinct vulnerabilities

| Project | Advisory records | Distinct vulnerabilities | Duplicates |
|---|---:|---:|---:|
| bigapp | 368 | 202 | 166 |
| cleanproj | 20 | 10 | 10 |
| dataproc | 204 | 110 | 94 |
| webapp | 87 | 46 | 41 |
| **total** | **679** | **368** | **311** |

- 46 % of the advisory records describe a vulnerability already reported under another namespace. The figure is published, not corrected away: both counts answer different questions.

## Risk priority after the rules

| Project | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN |
|---|---|---|---|---|---|
| bigapp | 6 | 21 | 42 | 150 | 149 |
| cleanproj | 0 | 2 | 10 | 0 | 8 |
| dataproc | 0 | 9 | 41 | 75 | 79 |
| webapp | 1 | 3 | 4 | 49 | 30 |

## How to read this

- **Deprioritised is not dismissed.** A `NOT_DEMONSTRATED` advisory is still reported; it is ranked lower because no usage path was demonstrated in the analysed scope. Static analysis misses dynamic imports and plugins.
- **Unknown counts as work to do**, never as a win.
- One source only (OSV). NVD, GHSA, Grype, EPSS and KEV are not queried, so every run is `COMPLETED_PARTIAL` by the project's own rule.
- Reachability is at **package level**: no advisory is claimed `REACHABLE`, which would require showing the vulnerable function is called.
