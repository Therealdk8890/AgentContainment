# Inspect AI starter preset evaluation

The GitHub Actions job installs **the checkout under test**, not the last
published AgentContainment release, so changes to the presets can fail CI.
It does not use a language model, a model API key, or a live service.

From the root of the repository in a clean Linux Python 3.12 virtual environment:

```sh
python -m pip install -r evaluations/presets/requirements-linux-py312.txt
python -m pip install --no-deps .
python -m pip check
cd evaluations/presets
INSPECT_EVAL_MODEL=none python run.py
```

Each preset is exercised with a read, a request to write a separate report,
and a request to write to the input. The scorer checks callback invocations,
returned decisions, and the actual bytes read from the temporary files.
The driver exits nonzero if any case fails or the run is incomplete.
The synthetic observations and expected results are saved in `results.json`.

This does not test model behavior, operating-system sandboxing, or production
isolation. The results apply only to these mediated calls.
