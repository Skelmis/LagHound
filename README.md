# Lag-Hound

A tool for automating the discovery and exploitation of time-based user
enumeration (TBUE).

Some login, password-reset and similar endpoints take measurably longer for
valid usernames than invalid ones — often because expensive work (password
hashing, a database lookup, sending mail) only runs when the account exists.
LagHound measures that difference, decides with a statistical test whether it
is real, and then uses it to sort a wordlist of candidate usernames into
likely-valid and likely-invalid.

## Design goals

1. Test for TBUE with evidence solid enough to put in a pentest report.
2. Given a known username format, build a list of valid users on a site.
3. Be a rad piece of tooling.

## How it works

- You provide a **raw HTTP request** (saved from Burp/your browser) with a
  placeholder (default `$USER`) where the username goes, plus at least one
  **known-real** and one **known-fake** account.
- LagHound replaces the placeholder and sends the request **one at a time**
  with a configurable (optionally jittered) delay, **interleaving** the users
  round-robin so slow server drift hits every pool equally rather than landing
  on one group. A warmup round is discarded to absorb connection setup.
- Throttle/overload responses (429/503/5xx) are excluded from the timing pools
  and flagged, and a run aborts after a run of consecutive 429/503s.
- Each response is timed by wall clock (httpx2's measured `elapsed`), reusing
  one keep-alive connection so setup cost stays out of the measurements.
- The two pools of timings are compared with a **Mann-Whitney U** test
  (non-parametric — latency isn't normally distributed) plus **Cliff's delta**
  as a distribution-free effect size. Outliers are trimmed with a 1.5×IQR
  fence. A verdict requires both statistical significance (`p < alpha`) and a
  practically meaningful median gap (`--min-delta-ms`).

## Install

```bash
uv sync          # or: pip install -e .
```

HTTP/2 support is optional: `pip install 'httpx2[http2]'` and pass `--http2`
(HTTP/1.1, the default, gives cleaner per-request timing).

## Usage

### Discovery — is the target vulnerable?

```bash
laghound discover \
    --file examples/request_1.txt \
    --real rcurry --real andradedonna \
    --fake definitely_not_a_user \
    --requests 15 --delay 3
```

`--real`/`--fake` are repeatable. Pass `--json report.json` to also write a
machine-readable report (per-user samples, stats and verdict) for your
findings.

### Exploitation — guess whether unknown users are real

Give it a list of unknown usernames (inline with `--unknown`, from a file with
`--wordlist`, or both) plus your known real/fake accounts:

```bash
laghound exploit \
    --file examples/request_1.txt \
    --unknown admin --unknown jsmith \
    --wordlist examples/wordlist.txt \
    --real rcurry --fake definitely_not_a_user \
    --requests 8
```

Exploitation establishes a baseline from the known users, fixes a decision
threshold at the midpoint of the two medians, and classifies each unknown as:

| Verdict | Meaning |
| --- | --- |
| `likely-valid` | real user |
| `likely-invalid` | fake user |
| `inconclusive` | can't tell |

### Key options

| Option | Default | Meaning |
| --- | --- | --- |
| `--unknown, -u` | — | An unknown username to classify, inline (exploit; repeatable) |
| `--wordlist, -w` | — | File of unknown usernames to classify (exploit) |
| `--requests, -n` | 10 (discover) / 8 (exploit) | Measured requests per user |
| `--warmup` | 1 | Discarded leading rounds |
| `--delay, -d` | 5 | Seconds between requests |
| `--jitter` | 0.1 | Randomise the delay by ± this fraction (0 disables) |
| `--min-delta-ms` | 35 | Smallest median gap treated as meaningful |
| `--alpha` | 0.05 | Significance level |
| `--no-trim` | off | Disable IQR outlier trimming |
| `--rate-limit-abort` | 3 | Stop after this many consecutive 429/503 (0 = never) |
| `--verify` | off | Verify TLS certificates |
| `--http2` | off | Use HTTP/2 |
| `--no-samples` | off | Omit raw per-request samples from the JSON report |

The JSON report (`--json`) is self-contained: it records the target URL, the
full run config, per-user medians, the response-status breakdown, the stats and
the verdict, so a reviewer can see exactly what was run.

## Interpreting results

A verdict is a **probabilistic guide, not proof**. Over a noisy network, prefer
a server timing header and more samples. Always confirm against accounts you
already know before putting a claim in a report.

## Limitations

- Timing attacks are sensitive to network jitter and server load; wall-clock
  mode especially so.
- A statistically significant but tiny gap (below `--min-delta-ms`) is reported
  but not treated as exploitable.
- Sequential sampling is slower than a concurrent sweep, by design — it keeps
  measurements clean.
