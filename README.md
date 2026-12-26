# Holmes: Evidence-Grounded Root Cause Diagnosis for BGP Anomalies

Holmes investigates a BGP incident given an IP prefix and a UTC time window. It compares AS paths before and during the incident, checks prefix ownership and AS relationships, and produces a root-cause report. When the report identifies a suitable source AS, Holmes also estimates how the route propagated to observing peers.

[![Holmes framework: routing data and an incident window feed preprocessing, evidence extraction, constrained hypothesis generation, replay verification, and final arbitration.](framework.png)](framework.png)

*Overview of the Holmes framework from the paper. Click the figure to view it at full resolution.*

This repository (BIRD) supports two workflows: **replay a bundled event** or **analyze your own routing data**. Run the commands below from the repository root with Python 3.10 or later. The setup examples use a Linux shell.

## Quick start: inspect a bundled event

Start with a dry run. It reads the bundled observations without a model API key, raw routing dumps, or a CAIDA topology download.

```bash
python agent.py --event-name 20241030_1316 --replay-only --dry-run
```

With the bundled inputs, expect **3 anomalous prefixes and 24 unique observed paths**. Inspect `replay_verify/outputs/reproduction/20241030_1316/resolved_event_inputs.json` for the resolved inputs. This check does not start BGPy or score a diagnosis.

Use both flags for this check. `--replay-only` skips root-cause analysis (RCA); `--dry-run` applies only to the replay drivers.

## Run a simulation

Create a virtual environment and install the bundled BGPy package:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ./replay_verify/02_reproduction_code
```

Place the event-date CAIDA AS-relationship snapshot in `replay_verify/01_24_anomaly_events/caida_cache/` using the name `CAIDAASGraphCollector_YYYY.MM.01.txt`. These snapshots are not bundled. If a snapshot is missing, BGPy may attempt a network download.

```bash
python agent.py --event-name 20241030_1316 --replay-only --replay
```

For this example, inspect `simulation_complete.json` and `similarity_vs_real_rib.json` in the same output directory as the dry run. Replay compares simulated routes with observations; agreement alone does not establish the real-world cause.

[The replay dispatcher](replay_verify/invoke.py) selects an event-specific `replay_<id>.py` driver. It uses the three routing CSVs in `data/events/<id>/` if all are present, otherwise it looks under `replay_verify/01_24_anomaly_events/events/<id>/`. A new event needs a matching driver or a supported alias.

To run a different analysis, replace `--replay` with one of these options:

- `--causal`: run paired case and counterfactual tracing.
- `--counterfactual`: run the counterfactual driver.
- `--verify`: evaluate incorrect attributions.

Each mode writes to its own subdirectory under `replay_verify/outputs/`. See the [replay guide](replay_verify/README.md) for driver options and output formats.

## Analyze your own incident

### Install dependencies

Use an active Python virtual environment. For raw MRT dumps, install the [BGPStream C library and development dependencies](https://bgpstream.caida.org/docs/install/pybgpstream) before installing `pybgpstream`.

```bash
python -m pip install -r requirements.txt
python -m pip install pybgpstream
```

Set `DASHSCOPE_API_KEY` in the environment or copy `.env.example` to `.env` and set it there. Keep `.env` private. The full [runner](agent.py) requests LLM finalization even when rule-based evidence is available. This sends a summary of the evidence to the configured provider. If the request fails, the report can be labeled `other`; check the report for a provider error before interpreting that label.

### Prepare inputs

Use the same event ID for the routing dumps, the embedding file, and `--event-name`. The example below uses `20080224_1800`. The raw dumps, lookup database, and trained embeddings are not part of the replay example.

1. **Routing observations.** Put RIB snapshots in `data/ribs/20080224_1800/rib/` and UPDATE files in `data/ribs/20080224_1800/updates/`. The extractor looks for snapshot timestamps in the interval `[start − 16 h, start − 8 h)`. For this example, `bview.20080224.0800` falls inside that window. Include UPDATEs from the six hours before the start through the end of the incident. Set `RCA_DUMP_ROOT` to use a different parent directory for the event folders.
2. **Ownership and relationships.** Put `*.pfx2as` files with `YYYYMMDD-HHMM` in their names in `data/pfx2as/` and dated CAIDA relationship files such as `YYYYMMDD.as-rel2.txt.bz2` in `data/rel/`. Run `python init_bgp_db.py` to build `data/bgp.db`. Check that the import reports both prefix and relationship tables.
3. **AS embeddings.** Use a headerless, pipe-delimited RIB text export with the AS path in the seventh field. Replace `rib.txt` below with your export, not a binary MRT snapshot. The trainer reuses an existing model at the specified path. Only load trusted pickle files.

```bash
mkdir -p data/embs
python bgp2vec.py --rib-path rib.txt --model-path data/embs/20080224_1800.pkl
```

### Run RCA

```bash
python agent.py \
  --event-name 20080224_1800 \
  --prefix 208.65.152.0/22 \
  --start-time "2008-02-24 18:00:00" \
  --end-time "2008-02-24 22:00:00"
```

The runner stores the active input in `event.json` at the repository root. Run one incident at a time per checkout. If you change the prefix or time window, use a new event ID to avoid reusing stale CSVs. `--force` deletes selected existing event outputs before rerunning extraction.

Use `--skip-propagation` for RCA alone. With a Chroma case index, `--retrieve` looks up a reference case before finalization and `--archive` indexes the resulting report. Run `python agent.py --help` for all options.

### Inspect the results

Start with `data/events/20080224_1800/root_cause_report.json`. Look for `anomaly_type`, `root_cause`, and `description`. The event directory also contains the evidence used to produce the report:

- [Data processing](skills/data-process/) extracts `history_rib.csv`, `rib_before_incident.csv`, and `rib_after_incident.csv`. The last file contains announcements **during** the event window, from the start time up to but excluding the end time.
- [Path matching](skills/detect-path-change/detect_change.py) writes `paths.json`. [Path scoring](skills/path-score/path_score.py) uses dynamic time warping over AS embeddings and writes ranked pairs to `score.json` when there are scorable paths.
- [Root-cause analysis](skills/root-cause-analysis/) writes `root_cause_evidence.json`, `relationship_validation.json`, and `ownership.json` before finalizing the report.
- [Propagation analysis](skills/propagation-analysis/propagation-analysis.py) writes edge probabilities and path rankings to `propagation_report.json` on success. If it is missing, check the propagation log and the source AS in the root-cause report. The runner can finish even if propagation fails.

The repository root also contains `stage_durations_report.json` and, after a full RCA run, `token_usage_report.json`.

## Explore an existing diagnosis

The following example runs without an API key or a topology download. It uses the bundled observation CSVs, `score.json` and `root_cause_report.json` for one incident. Use a fresh working directory so the example does not overwrite an RCA run.

```bash
python -m pip install numpy scipy
event=20151204_1930
work=$(mktemp -d)
mkdir -p "$work/data/events"
cp -R "replay_verify/01_24_anomaly_events/events/$event" "$work/data/events/"
python experiments/multi-vp-propagation/analyze.py --project-root "$work" --event-name "$event"
python -m replay_verify --project-root "$work" --event-name "$event" --dry-run
```

- [Multi-VP analysis](experiments/multi-vp-propagation/analyze.py) estimates edge probabilities and ranks observed paths. Inspect `$work/data/events/$event/multi_vp/propagation_probability_report.json`. The optional `collect.py` requires `pybgpstream` to collect additional observations.
- [Candidate arbitration](replay_verify/arbitration.py) reads the reported AS and ranked path changes. The dry run prepares five candidates for this example and writes `$work/data/events/$event/verification_report.dryrun.json`. It does not run simulations or produce a scored decision.

Candidate arbitration supports hijack and leak drivers. Recovery-only events can be replayed, but do not support candidate arbitration. For a scored run, install BGPy and prepare the CAIDA snapshot as described above. In the same shell, run:

```bash
python -m replay_verify --project-root "$work" --event-name "$event" --counterfactual
```

Read `verification_report.json` in the working event directory. Check the candidate scores, coverage, errors and decision reason. The [decision rules](replay_verify/scoring.py) use thresholds from `replay_verify/tau_table.json`. They can accept the report, recommend an override, fall back to the report, or abstain. The original report is unchanged unless you explicitly pass `--apply` and the verdict is `override`. The separate `agent.py --verify` option runs the misattribution experiment, not this command.

## Offline attribution experiments

The [attribution scripts](experiments/attribution/) evaluate classifiers using leave-one-event-out splits. They require separate labeled event, candidate, propagation-edge and path-difference CSV exports. Those training tables and fitted models are not included. Use a separate virtual environment for these experiments because their plotting dependencies differ from BGPy's.

```bash
python -m pip install -r experiments/attribution/requirements.txt
python experiments/attribution/train_feature_expansion.py --help
python experiments/attribution/train_accuracy_improvement.py --help
python experiments/attribution/run_hop_distance_replay_ablation.py --help
```

Use `attribution_candidates_extended.csv` from feature expansion as `--input` for the topology experiment. Its `attribution_candidates_relative_features.csv` is the ablation dataset; the extended CSV supplies `--labels`. Set `--feature-profile core` for the two- versus three-feature comparison. The figure script takes the ablation's `hop_distance_replay_ablation_metrics.json` via `--hop-metrics`.

## Tests

Run these suites from the repository root. The multi-VP tests require NumPy and SciPy. None of the suites needs a live model call or a full BGPy simulation.

```bash
python -m unittest discover -s skills/data-process/tests -p 'test_*.py'
python -m unittest discover -s skills/detect-path-change/tests -p 'test_*.py'
python -m unittest discover -s skills/root-cause-analysis/tests -p 'test_*.py'
python -m unittest discover -s tests -p 'test_*.py'
python -m unittest discover -s replay_verify/tests -p 'test_*.py'
python -m unittest discover -s experiments/multi-vp-propagation/tests -p 'test_*.py'
```

## License and data use

The project uses the [MIT License](LICENSE). The bundled BGPy runtime has its own [MIT license and attribution](replay_verify/02_reproduction_code/LICENSE.txt). Third-party routing data and CAIDA datasets remain subject to their providers' terms.
