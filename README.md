# Person-redaction audit: recorded rendered controls

Recompute two coverage rates for a released redactor on one fully rendered
control split. No redactor, model, verification pipeline, or release gate runs.

## Replay offline

Use Linux and CPython 3.12. No extra dependencies or downloads are needed.
From an archive extraction without Git metadata, set `READER_PIN` to the
SHA-256 of `TREE.json` from the reviewed source or a trusted receipt, then run:

```sh
python3.12 -I -B replay.py verify --manifest-sha256 "$READER_PIN"
python3.12 -I -B replay.py replay --manifest-sha256 "$READER_PIN"
PYTHONNOUSERSITE=1 python3.12 -B -m unittest -v test_replay
python3.12 -I -B replay.py verify --manifest-sha256 "$READER_PIN"
```

Success prints JSON and exits 0. A missing member, bad pin, or disagreement
with the frozen comparison exits nonzero. Replay writes nothing. The Git
workflow checks the manifest in the commit it tests; that is not independent
authentication of an untrusted commit. See [DATA.md](DATA.md) for the bounds
of the replay and [NOTICE.md](NOTICE.md) for distribution status.

## License

The reader code uses the MIT license in [LICENSE](LICENSE).
