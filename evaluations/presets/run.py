import json
import platform
from importlib.metadata import version

from inspect_ai import eval

logs = eval("pilot.py", model="none", log_dir="logs", log_format="json", display="plain")
log, = logs
scores = {}
for sample in log.samples or []:
    score = (sample.scores or {}).get("verify_effect")
    if score:
        scores[str(sample.id)] = dict(verdict=score.value, **(score.metadata or {}))
summary = dict(status=log.status, python=platform.python_version(), platform=platform.platform(), agentcontainment=version("agentcontainment"), inspect_ai=version("inspect-ai"), results=scores)
with open("results.json", "w") as out:
    json.dump(summary, out, indent=2)
print(json.dumps(summary, indent=2))
raise SystemExit(0 if log.status == "success" and len(scores) == 6 and all(s["verdict"] == "C" for s in scores.values()) else 1)
