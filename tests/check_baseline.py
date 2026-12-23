#!/usr/bin/env python3
"""Match Sigma rules against the EVTX files of a baseline with rsigma.

rsigma (https://github.com/timescale/rsigma) evaluates detection as well as
correlation rules. This script adapts it to the Goodlog tests:

* Event records are flattened to the field names used in Sigma rules and tagged
  with the log sources from tests/thor.yml they belong to.
* A processing pipeline restricts each rule to the events of its log source.
  Rules with a log source that isn't defined in tests/thor.yml never match, except
  rules for all Windows logs.
* Findings are written as JSON lines to stdout, in the format that is expected by
  .github/workflows/matchgrep.sh and the match strings in known-FPs.csv.

Each EVTX file is evaluated on its own. Therefore, correlations don't span
multiple event log channels.
"""

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

LEVELS = ["informational", "low", "medium", "high", "critical"]
CHANNEL_PREFIX = "WinEventLog:"
# Event field that contains the tags for the log sources of the event
TAGS = "SigmaLogSource"
# Log source of rules that are defined only for product: windows. Such rules match in
# all channels. rsigma leaves placeholders of undefined fields unchanged.
LOG_SOURCE_TEMPLATE = "$product-$category-$service"
ANY_WINDOWS = "windows-$category-$service"

# Flattens the nested EVTX records of rsigma. Spaces are removed from the names of
# EventData and UserData fields, System attributes are joined with an underscore. The channel from the
# event data is preferred, because it's the cleared log in "log cleared" events.
FLATTEN_FILTER = """
.Event | .System as $system | $system.Provider["#attributes"] as $provider
| (.EventData // {}) + ((.UserData // {} | .[]?) // {})
| (if any(keys[]; contains(" ")) then with_entries(.key |= gsub(" "; "")) else . end)
| (if (.Data | type) == "object" then .Data = .Data["#text"] else . end)
+ {
  Provider_Name: $provider.Name,
  Provider_Guid: $provider.Guid,
  EventID: ($system.EventID | if type == "object" then .["#text"] else . end),
  Version: $system.Version,
  Level: $system.Level,
  Task: $system.Task,
  Opcode: $system.Opcode,
  Keywords: $system.Keywords,
  TimeCreated_SystemTime: $system.TimeCreated["#attributes"].SystemTime,
  EventRecordID: $system.EventRecordID,
  Execution_ProcessID: $system.Execution["#attributes"].ProcessID,
  Execution_ThreadID: $system.Execution["#attributes"].ThreadID,
  Channel: (.Channel // $system.Channel),
  Computer: $system.Computer,
  Security_UserID: $system.Security["#attributes"].UserID
}
"""


def as_list(value):
    return value if isinstance(value, list) else [value]


def log_source_key(definition):
    return tuple(
        (field, definition[field])
        for field in ("product", "category", "service")
        if field in definition
    )


def load_log_sources(path):
    """Load the Windows event log sources with their channels.

    A log source can be defined multiple times, e.g. process_creation as Sysmon
    event 1 and Security event 4688.
    """
    with open(path, encoding="utf-8") as f:
        definitions = yaml.safe_load(f)["logsources"].values()

    channels = {
        log_source_key(definition): [
            source.removeprefix(CHANNEL_PREFIX)
            for source in definition["sources"]
            if source.startswith(CHANNEL_PREFIX)
        ]
        for definition in definitions
        if "sources" in definition
    }
    log_sources = []
    for definition in definitions:
        rewritten = log_source_key(definition.get("rewrite", definition))
        if channels.get(rewritten):
            key = log_source_key(definition)
            log_sources.append(
                {
                    "key": key,
                    "tag": "-".join(value for _, value in key),
                    "channels": channels[rewritten],
                    "conditions": definition.get("conditions", {}),
                    "fieldmappings": definition.get("fieldmappings", {}),
                }
            )
    return log_sources


def build_pipeline(log_sources):
    """Build the pipeline that restricts rules to the events of their log source.

    The check for the existence of a tag is used instead of conditions for channel
    and event ID because rsigma would prefer the latter to select the rules that
    are evaluated for an event. This makes the evaluation more than 20 times slower.
    """
    transformations = [
        {
            "id": tag,
            "type": "add_condition",
            "conditions": {f"{TAGS}.{tag}|exists": True},
            "rule_conditions": [{"type": "logsource", **dict(key)}],
        }
        for tag, key in {s["tag"]: s["key"] for s in log_sources}.items()
    ]
    transformations.append(
        {
            "id": "other",
            "type": "add_condition",
            "conditions": {f"{TAGS}.other": LOG_SOURCE_TEMPLATE},
            "template": True,
            "rule_conditions": [
                {"type": "processing_item_applied", "processing_item_id": t["id"]}
                for t in transformations
            ],
            "rule_cond_op": "or",
            "rule_cond_not": True,
        }
    )
    return {
        "name": "Baseline log sources",
        "priority": 10,
        "transformations": transformations,
    }


def build_filter(log_sources):
    """Build the jq filter that flattens events and adds the log source tags."""
    by_channel = {}
    for log_source in log_sources:
        assignment = f".{TAGS}[{json.dumps(log_source['tag'])}] = true"
        for target, source in log_source["fieldmappings"].items():
            assignment += f" | .{target} = .{source}"
        checks = [
            "("
            + " or ".join(f".{field} == {json.dumps(v)}" for v in as_list(values))
            + ")"
            for field, values in log_source["conditions"].items()
        ]
        if checks:
            assignment = f"if {' and '.join(checks)} then {assignment} else . end"
        for channel in log_source["channels"]:
            by_channel.setdefault(channel, []).append(assignment)

    branches = " elif ".join(
        f"$system.Channel == {json.dumps(channel)} then {' | '.join(assignments)}"
        for channel, assignments in by_channel.items()
    )
    tags = json.dumps({TAGS: {"other": ANY_WINDOWS}})
    return f"{FLATTEN_FILTER}+ {tags}\n| if {branches} else . end"


def format_fields(fields):
    return "".join(
        f"{field}: {', '.join(str(v) for v in as_list(value))}  "
        for field, value in fields.items()
        if value is not None and field not in (TAGS, "#attributes")
    )


def convert_finding(finding, evtx_file):
    """Convert a rsigma result to the format expected by matchgrep.sh."""
    event = finding.get("event")
    if event is None:  # correlation match
        event = {
            field: finding[field]
            for field in ("correlation_type", "aggregated_value", "timespan_secs")
            if field in finding
        }
        event.update(finding.get("group_key", []))
    return {
        "RuleTitle": finding["rule_title"],
        "RuleId": finding["rule_id"],
        "RuleLevel": finding.get("level"),
        "Event": format_fields(event),
        "File": str(evtx_file),
    }


def check_file(command, evtx_file):
    result = subprocess.run(
        [*command, "--event", f"@{evtx_file}"],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    # rsigma skips events if the jq filter fails, but doesn't return an error
    if result.returncode != 0 or "jq runtime error" in result.stderr:
        raise RuntimeError(
            f"rsigma failed with exit code {result.returncode} on {evtx_file}:\n"
            f"{result.stderr}"
        )
    return [
        convert_finding(json.loads(line), evtx_file)
        for line in result.stdout.splitlines()
    ]


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rsigma", default="rsigma", help="Path to rsigma binary")
    parser.add_argument(
        "--log-source",
        default=Path(__file__).with_name("thor.yml"),
        help="Sigma log source definitions (default: thor.yml next to this script)",
    )
    parser.add_argument(
        "--evtx-path",
        type=Path,
        action="append",
        required=True,
        help="Directory with EVTX files, can be specified multiple times",
    )
    parser.add_argument(
        "--rule-path",
        type=Path,
        action="append",
        required=True,
        help="Sigma rule directory, can be specified multiple times",
    )
    parser.add_argument(
        "--rule-level",
        choices=LEVELS,
        default="low",
        help="Minimum rule level to return (default: %(default)s)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=os.cpu_count(),
        help="Number of EVTX files checked in parallel (default: CPU count)",
    )
    return parser.parse_args()


def main():
    args = parse_arguments()
    levels = LEVELS[LEVELS.index(args.rule_level) :]
    evtx_files = sorted(
        (f for path in args.evtx_path for f in path.rglob("*.evtx")),
        key=lambda f: f.stat().st_size,
        reverse=True,
    )
    if not evtx_files:
        sys.exit("ERROR: No .evtx files found")
    log_sources = load_log_sources(args.log_source)

    with tempfile.TemporaryDirectory() as tmp:
        # rsigma accepts only one rule path
        rules = Path(tmp, "rules")
        rules.mkdir()
        for i, path in enumerate(args.rule_path):
            if not path.is_dir():
                sys.exit(f"ERROR: Rule directory {path} doesn't exist")
            (rules / str(i)).symlink_to(path.resolve())
        pipeline = Path(tmp, "pipeline.yml")
        pipeline.write_text(yaml.safe_dump(build_pipeline(log_sources)), "utf-8")

        command = [
            args.rsigma, "engine", "eval",
            "--rules", str(rules),
            "--follow-external-links",
            "--strict-rules",
            "--pipeline", str(pipeline),
            "--timestamp-field", "TimeCreated_SystemTime",
            "--jq", build_filter(log_sources),
            "--include-event",
            "--output-format", "ndjson",
        ]  # fmt: skip

        with concurrent.futures.ThreadPoolExecutor(args.workers) as executor:
            futures = [executor.submit(check_file, command, f) for f in evtx_files]
            try:
                for future in concurrent.futures.as_completed(futures):
                    for finding in future.result():
                        if finding["RuleLevel"] in levels:
                            print(
                                json.dumps(
                                    finding, ensure_ascii=False, separators=(",", ":")
                                )
                            )
            except (OSError, RuntimeError) as e:
                executor.shutdown(cancel_futures=True)
                sys.exit(f"ERROR: {e}")


if __name__ == "__main__":
    main()
