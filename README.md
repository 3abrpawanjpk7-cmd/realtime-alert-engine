\# Realtime Alert Engine



A Python real-time log alerting engine that tails JSONL event streams and detects brute-force authentication attempts and blocklisted IPs with cooldown suppression.



\## Project Structure



\- `src/events.py` — Event dataclass and JSONL parsing

\- `src/detector.py` — `DetectionEngine` (sliding-window `BRUTE\_FORCE\_AUTH` and immediate `BLOCKLIST\_HIT` with cooldowns)

\- `src/tailer.py` — Incremental log file tailing

\- `src/alerts.py` — Alert formatting and output

\- `src/main.py` — Entry point

\- `tests/test\_detector.py` — Unit tests (`unittest`)



\## Usage



Run unit tests:



```cmd

python -m unittest discover -s tests -p "test\_\*.py" -v



