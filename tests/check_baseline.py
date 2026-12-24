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
multiple event log channels. Large files are split and evaluated in parallel, except
for correlation rules and the rules they refer to, which need all events of a file.
"""

import argparse
import concurrent.futures
import json
import os
import re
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

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
# Each record in an EVTX file starts with this signature
EVTX_RECORD_SIGNATURE = b"\x2a\x2a\x00\x00"
# An EVTX file consists of a header and chunks that can be parsed independently
EVTX_HEADER_SIZE = 4096
EVTX_CHUNK_SIZE = 65536
# Size of the parts large EVTX files are split into. Smaller parts are distributed
# better, but rsigma has to load all rules for each part.
PART_SIZE = 1024 * EVTX_CHUNK_SIZE

# Flat names of the System fields and their paths in the EVTX records of rsigma
SYSTEM_FIELDS = {
    "Provider_Name": ("Provider", "#attributes", "Name"),
    "Provider_Guid": ("Provider", "#attributes", "Guid"),
    "EventID": ("EventID",),
    "Version": ("Version",),
    "Level": ("Level",),
    "Task": ("Task",),
    "Opcode": ("Opcode",),
    "Keywords": ("Keywords",),
    "TimeCreated_SystemTime": ("TimeCreated", "#attributes", "SystemTime"),
    "EventRecordID": ("EventRecordID",),
    "Execution_ProcessID": ("Execution", "#attributes", "ProcessID"),
    "Execution_ThreadID": ("Execution", "#attributes", "ThreadID"),
    "Channel": ("Channel",),
    "Computer": ("Computer",),
    "Security_UserID": ("Security", "#attributes", "UserID"),
}
# System fields that are set by the jq filter. The others are mapped by the pipeline,
# because each field that is added by the filter costs time for every event.
FILTER_FIELDS = (
    "Provider_Name",
    "EventID",
    "TimeCreated_SystemTime",
    "Channel",
    "Computer",
)

# Flattens the nested EVTX records of rsigma. Spaces are removed from the names of
# EventData and UserData fields, except for Sysmon, which has none. The channel from
# the event data is preferred, because it's the cleared log in "log cleared" events.
FLATTEN_FILTER = f"""
.Event | .System as $system | $system.Channel as $channel
| ($system.EventID | if type == "object" then .["#text"] else . end) as $id
| if .UserData then (.EventData // {{}}) + ((.UserData | .[]?) // {{}})
  else (.EventData // {{}}) end
| if $channel == {json.dumps(SYSMON_CHANNEL)} then .
  elif any(keys[]; contains(" ")) then with_entries(.key |= gsub(" "; ""))
  else . end
| if (.Data | type) == "object" then .Data = .Data["#text"] else . end
| . + {{
  Provider_Name: $system.Provider["#attributes"].Name,
  EventID: $id,
  TimeCreated_SystemTime: $system.TimeCreated["#attributes"].SystemTime,
  Channel: (.Channel // $channel),
  Computer: $system.Computer,
  System: $system
}}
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
    system_mapping = {
        "id": "system_fields",
        "type": "field_name_mapping",
        "mapping": {
            field: ".".join(("System", *path))
            for field, path in SYSTEM_FIELDS.items()
            if field not in FILTER_FIELDS
        },
    }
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
        "transformations": [*transformations, system_mapping],
    }


def build_tags_filter(log_sources):
    """Build the jq expression that adds the log source tags for events of a channel.

    All tags that depend only on the event ID are added at once as constant, because
    the filter is executed for every event and takes most of the evaluation time.
    """

    def tag(sources):
        tags = {"other": ANY_WINDOWS} | {s["tag"]: True for s in sources}
        expression = f". + {json.dumps({TAGS: tags})}"
        for source in sources:
            for target, field in source["fieldmappings"].items():
                expression += f" | .{target} = .{field}"
        return expression

    def matches_id(source, event_id):
        ids = source["conditions"].get("EventID")
        return ids is None or event_id in as_list(ids)

    def tag_conditional(sources):
        """Add tags of log sources with conditions for further fields."""
        expression = tag([s for s in sources if not set(s["conditions"]) - {"EventID"}])
        for source in sources:
            checks = [
                "(" + " or ".join(f".{f} == {json.dumps(v)}" for v in as_list(vs)) + ")"
                for f, vs in source["conditions"].items()
                if f != "EventID"
            ]
            if checks:
                assignments = [f".{TAGS}[{json.dumps(source['tag'])}] = true"] + [
                    f".{target} = .{field}"
                    for target, field in source["fieldmappings"].items()
                ]
                expression += (
                    f" | if {' and '.join(checks)} then {' | '.join(assignments)}"
                    " else . end"
                )
        return expression

    event_ids = sorted(
        {i for s in log_sources for i in as_list(s["conditions"].get("EventID", []))}
    )
    # Sources with conditions only for other fields apply to all event IDs
    default = tag_conditional([s for s in log_sources if matches_id(s, None)])
    branches = "".join(
        f"if $id == {i} then "
        f"{tag_conditional([s for s in log_sources if matches_id(s, i)])} else "
        for i in event_ids
    )
    return branches + default + " end" * len(event_ids)


def build_filter(log_sources):
    """Build the jq filter that flattens events and adds the log source tags."""
    by_channel = {}
    for log_source in log_sources:
        for channel in log_source["channels"]:
            by_channel.setdefault(channel, []).append(log_source)

    # Sysmon first, because it logs by far the most events
    channels = sorted(by_channel, key=lambda channel: channel != SYSMON_CHANNEL)
    branches = " elif ".join(
        f"$channel == {json.dumps(channel)} then {build_tags_filter(by_channel[channel])}"
        for channel in channels
    )
    return f"{FLATTEN_FILTER}| if {branches} else {build_tags_filter([])} end"


def get_system_field(system, path):
    for key in path:
        system = system.get(key) if isinstance(system, dict) else None
    return system


def flatten_system(event):
    """Replace the nested System fields by their flat names."""
    system = event.pop("System", None)
    if system is None:
        return event
    fields = {
        field: event.pop(field, None)
        if field in FILTER_FIELDS
        else get_system_field(system, path)
        for field, path in SYSTEM_FIELDS.items()
    }
    return {**event, **fields}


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
        "Event": format_fields(flatten_system(event)),
        "File": str(evtx_file),
    }


def has_events(evtx_file):
    """Check if an EVTX file contains records.

    Most files of the baselines are empty. Skipping them saves the time that rsigma
    needs to load all rules.
    """
    overlap = len(EVTX_RECORD_SIGNATURE) - 1
    tail = b""
    with open(evtx_file, "rb") as f:
        while block := f.read(1 << 16):
            if EVTX_RECORD_SIGNATURE in tail + block:
                return True
            tail = block[-overlap:]
    return False


def split_rules(rule_paths):
    """Separate correlation rules and the rules they refer to from all other rules.

    Returns two lists of tuples of a rule file and its path below the rule directory.
    """
    contents = {}
    for i, path in enumerate(rule_paths):
        for file in sorted(path.rglob("*.y*ml")):
            target = Path(str(i), file.relative_to(path))
            contents[file.resolve(), target] = file.read_text(encoding="utf-8")

    references = set()
    correlations = set()
    for rule, content in contents.items():
        if not re.search(r"^correlation:", content, re.MULTILINE):
            continue
        correlations.add(rule)
        try:
            for document in yaml.safe_load_all(content):
                references.update(as_list(document["correlation"]["rules"]))
        except (yaml.YAMLError, KeyError, TypeError):
            pass  # not a correlation or an invalid one, which is reported by rsigma

    if references:
        for rule, content in contents.items():
            names = re.findall(r"^(?:id|name):\s*(.+?)\s*$", content, re.MULTILINE)
            if references.intersection(name.strip("'\"") for name in names):
                correlations.add(rule)
    return [rule for rule in contents if rule not in correlations], list(correlations)


def link_rules(rules, directory):
    """Create a directory with the given rules, because rsigma accepts only one path."""
    for file, target in rules:
        link = directory / target
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(file)


def check_file(command, evtx_file, source=None):
    """Return the findings for an EVTX file, which can be a part of a source file."""
    result = subprocess.run(
        [*command, "--event", f"@{evtx_file}"],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    # rsigma skips events if the jq filter fails, but doesn't return an error
    if result.returncode != 0 or "jq runtime error" in result.stderr:
        raise RuntimeError(
            f"rsigma failed with exit code {result.returncode} on "
            f"{source or evtx_file}:\n{result.stderr}"
        )
    return [
        convert_finding(json.loads(line), source or evtx_file)
        for line in result.stdout.splitlines()
    ]


def check_part(command, evtx_file, offset):
    """Return the findings for the part of an EVTX file that starts at the offset."""
    with open(evtx_file, "rb") as f, tempfile.TemporaryDirectory() as tmp:
        part = Path(tmp, "part.evtx")
        header = f.read(EVTX_HEADER_SIZE)
        f.seek(offset)
        part.write_bytes(header + f.read(PART_SIZE))
        return check_file(command, part, evtx_file)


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
    evtx_files = [f for f in evtx_files if has_events(f)]
    for path in args.rule_path:
        if not path.is_dir():
            sys.exit(f"ERROR: Rule directory {path} doesn't exist")
    log_sources = load_log_sources(args.log_source)

    with tempfile.TemporaryDirectory() as tmp:
        pipeline = Path(tmp, "pipeline.yml")
        pipeline.write_text(yaml.safe_dump(build_pipeline(log_sources)), "utf-8")

        def get_command(name, rules):
            directory = Path(tmp, name)
            link_rules(rules, directory)
            return [
                args.rsigma, "engine", "eval",
                "--rules", str(directory),
                "--follow-external-links",
                "--strict-rules",
                "--pipeline", str(pipeline),
                "--timestamp-field", "TimeCreated_SystemTime",
                "--jq", build_filter(log_sources),
                "--include-event",
                "--output-format", "ndjson",
            ]  # fmt: skip

        detections, correlations = split_rules(args.rule_path)
        if not detections and not correlations:
            sys.exit("ERROR: No rules found")

        with concurrent.futures.ThreadPoolExecutor(args.workers) as executor:
            futures = []
            if correlations:
                command = get_command("correlations", correlations)
                futures += [executor.submit(check_file, command, f) for f in evtx_files]
            if detections:
                command = get_command("detections", detections)
                for f in evtx_files:
                    size = f.stat().st_size
                    if size <= EVTX_HEADER_SIZE + PART_SIZE:
                        futures.append(executor.submit(check_file, command, f))
                        continue
                    futures += [
                        executor.submit(check_part, command, f, offset)
                        for offset in range(EVTX_HEADER_SIZE, size, PART_SIZE)
                    ]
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
