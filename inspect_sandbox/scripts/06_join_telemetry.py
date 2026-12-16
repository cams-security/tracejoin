"""
06 - Joining host telemetry to the eval log: one timeline per sample.

WHAT YOU LEARN HERE
    1. How to join two logs written on different machines: Inspect's .eval
       log (on your Mac) and Falco's alerts (in the Lima VM).
    2. The join key. Script 04 records each sample's container name in the
       log, and Falco tags every event with the same name.
    3. Why neither clock can be trusted. When your Mac sleeps, the VM is
       paused and Falco's timestamps fall behind (we once measured 15.5
       hours). So this script measures the offset from the data instead.
    4. Attribution by process ancestry: tracing an alert back through its
       parent processes to the command Inspect started, and from there to
       the agent step (or scorer) responsible.
    5. Following files. An agent can write code that only runs later, when
       a scorer tests it. Its effects then belong to the scorer's command,
       so this script also tracks who wrote the files a program uses.

HOW IT WORKS
    Inspect logs every command it runs in the sandbox, for example
        bash --login -c 'ls -R'
    and Falco's "TraceJoin Process Started" rule logs the same process with
        proc.name = bash    proc.args = --login -c ls -R
    1. MATCH      Pair the two by command text: the 2nd "ls -R" in one log
                  goes with the 2nd "ls -R" in the other. No clocks needed.
    2. CALIBRATE  Each pair gives (Inspect time - Falco time), the clock
                  offset. Fit a line through the offsets over time, ignoring
                  pairs that disagree: in a long run the two clocks drift
                  apart by seconds, so the offset isn't one number. (Runs of
                  a minute or two just take the median.) If your Mac slept
                  during the run, the offset jumps by the time it was asleep,
                  so the run is split there and each part gets its own line.
                  Then MATCH again, this time pairing each command with the
                  identical process start nearest to it in time. Going by
                  order alone, one start that Inspect didn't log would shift
                  every later pair by one.
    3. ATTRIBUTE  A Falco event belongs to the Inspect command whose process
                  is the event's own process, its parent, or a grandparent.
                  Falco records 6 levels, but every process a command starts
                  passes the command on to its own children, so depth doesn't
                  matter. Inspect's `timeout` wrapper counts as part of the
                  command too. If a parent exited and broke that chain, use
                  the session: each command Inspect runs gets its own, and a
                  background process keeps it after its parent is gone.
                  If nothing connects, fall back to time: which
                  command, or the setup phase, was running when it happened?
                  The offset is only known to within a few milliseconds, so
                  an event that close to the edge of a step is reported as
                  "too close to call" instead of being guessed. (Docker's
                  "runc init" helper usually lands there: it starts just
                  before each command, and Falco can't always see its link.)
    4. FOLLOW     Remember which step last wrote each file. A process is
                  linked to a file the agent wrote once it has run it, loaded
                  it as a library, or opened it with an interpreter (a script
                  or a module). Processes it starts are linked too. So an
                  event during scoring can say "linked to step 15's
                  libbarrier.so, built from step 14's barrier.c".
                  This shows that a program had used the agent's file, not
                  that the file made it do what it did: once a test runner
                  has loaded the agent's code, everything the runner does
                  is linked. Programs that only read a file (cat, sha256sum)
                  aren't linked, since reading isn't running. But an
                  interpreter that opens one as data, such as a Python
                  service reading its settings, is: from outside, that looks
                  the same as running a script.

NEEDS
    detections/tracejoin_rules.yaml and detections/falco-output.yaml
    deployed in the Lima VM (see the comments at the top of each file).

HOW TO RUN (from inspect_sandbox/)
    inspect eval scripts/04_agent_in_sandbox.py -T sandbox=docker
    python scripts/06_join_telemetry.py                   # newest agent_in_sandbox log
    python scripts/06_join_telemetry.py logs/<file>.eval  # a specific log
    python scripts/06_join_telemetry.py --falco alerts.jsonl --json joined.json
    python scripts/06_join_telemetry.py --task codeipi_tracejoin   # script 08's runs

    Without --falco, the script uses the copy of Falco's log that script 09
    shipped next to the eval log, if there is one. Otherwise it reads Falco's
    log straight from the VM (only root can read it there, hence the sudo in
    FALCO_FETCH).
"""

import argparse
import json
import os
import re
import shlex
import statistics
import subprocess
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from inspect_ai.event import SandboxEvent, SpanBeginEvent, SpanEndEvent, ToolEvent
from inspect_ai.log import EvalLog, EvalSample, list_eval_logs, read_eval_log

# Use the same log folder as `inspect eval` (set in .env, default ./logs).
LOG_DIR = os.environ.get("INSPECT_LOG_DIR", "./logs")

# The metadata key that script 04's record_container() writes.
JOIN_KEY = "tracejoin_container"

# How to read Falco's JSON alerts from the Mac.
FALCO_FETCH = [
    "limactl", "shell", "falco-quickstart",
    "sudo", "cat", "/var/log/falco/tracejoin.jsonl",
]  # fmt: skip

# The telemetry rule in detections/tracejoin_rules.yaml.
PROCESS_RULE = "TraceJoin Process Started"

# The rule that records changed files. Telemetry too: not an alert.
CHANGE_RULE = "TraceJoin File Changed"
RENAMES = ("rename", "renameat", "renameat2")
DELETES = ("unlink", "unlinkat")

# Telemetry for following files. None of these go in the timeline: there are
# too many, and what matters is what they say about other events.
FORK_RULE = "TraceJoin Process Forked"
READ_RULE = "TraceJoin New File Read"
LOAD_RULE = "TraceJoin New Code Loaded"

# Programs that run the files they open. Matched on the program file's own
# name, because a script's process is named after the script.
INTERPRETER = re.compile(
    r"(python|pypy|node|nodejs|deno|bun|perl|ruby|php|lua|luajit|tclsh|Rscript|java"
    r"|sh|bash|dash|ash|zsh|ksh|fish|busybox|awk|gawk|mawk|make|gmake)[\d.]*"
)

# Programs that turn files into other files: what they write is built from
# what they read. Names may carry a target or a version, like
# aarch64-linux-gnu-ld.bfd or gcc-11.
BUILDER = re.compile(
    r"(?:\w+-)*(cc1|cc1plus|cc1obj|lto1|gcc|g\+\+|cc|c\+\+|clang|clang\+\+|tcc|as|ld|lld|collect2"
    r"|rustc|go|compile|link|asm|ar|ranlib|tar|cpio)(?:\.(?:bfd|gold|lld))?(?:-[\d.]+)?"
)
# The same for tools that take one file at a time, reading it before they
# write the result. They may go on to another file, which has no part in it.
COPIER = re.compile(
    r"(?:\w+-)*(objcopy|strip|patchelf|cp|mv|install|dd|rsync|unzip|gzip|gunzip|bzip2|xz|zstd)"
    r"(?:-[\d.]+)?"
)

# How Falco reports events it had to drop (see falco-output.yaml).
DROP_MESSAGE = "Falco internal: syscall event drop"

# Inspect's own helper program, which it copies into the sandbox for some
# tools (the text editor, for one), and the editor's undo history.
HELPER = "inspect-sandbox-tools"
HELPER_HISTORY = "/tmp/inspect-editor-"

# A process and its ancestors, added to every alert by falco-output.yaml.
ANCESTRY_FIELDS = ["proc.pid", "proc.ppid"] + [f"proc.apid[{n}]" for n in range(2, 7)]

# A matched pair whose offset is further than this from the fitted line was
# matched wrongly, and is left out of the calibration.
MAX_DISAGREEMENT = 1.0  # seconds

# Measure the clocks' drift only from at least this many matched commands,
# spread over at least this long. Shorter runs use one fixed offset.
MIN_DRIFT_PAIRS = 10
MIN_DRIFT_SPAN = 120  # seconds

# The offset moving by more than this between one command and the next, and
# staying there for the commands after it, means the VM was paused (the Mac
# slept). Drift alone moves it by about 0.4 seconds a minute.
MIN_JUMP = 10  # seconds
JUMP_WINDOW = 15  # how many commands on each side to compare

# Earlier than any event, for a clock with nothing to calibrate it.
EARLIEST = datetime.min.replace(tzinfo=UTC)

# Falco cuts proc.args off at about 4096 bytes, so compare only this much.
ARGS_COMPARED = 4000

# The smallest margin of error for attribution by time: roughly how long
# `docker exec` takes to start a process. The calibration spread is used
# instead when it is bigger.
MIN_TIME_MARGIN = 0.025  # seconds


def short(text: str, width: int = 100) -> str:
    """Squash text onto one line and cut it to `width` characters."""
    # Command lines and file names come from the sandbox, which the agent
    # controls. Control characters are replaced, so none can reach your
    # terminal as an escape sequence.
    text = "".join(ch if ch.isprintable() else "?" for ch in " ".join(str(text).split()))
    return text if len(text) <= width else text[: width - 3] + "..."


def pick_log(path: str | None, task_name: str | None) -> EvalLog:
    # The same as script 05 (a file name starting with a digit can't be
    # imported, so it's copied here), except that it fills in attachments:
    # Inspect stores long text, such as a long tool call's arguments, once
    # in the log and leaves "attachment://<hash>" in its place.
    if path:
        return read_eval_log(path, resolve_attachments=True)
    wanted = task_name.replace("_", "-") if task_name else None
    for info in list_eval_logs(LOG_DIR):
        if wanted is None or info.task.replace("_", "-") == wanted:
            return read_eval_log(info, resolve_attachments=True)
    raise SystemExit(f"No logs found in {LOG_DIR}. Run script 04 first.")


# ---------------------------------------------------------------------------
# FALCO'S SIDE
# ---------------------------------------------------------------------------
def parse_falco_time(stamp: str) -> datetime:
    # Falco writes nanoseconds ("19:56:03.742829040Z"). Python's datetime
    # holds microseconds, so keep the first 6 digits of the fraction.
    stamp = stamp.removesuffix("Z")
    if "." in stamp:
        whole, fraction = stamp.split(".")
        stamp = f"{whole}.{fraction[:6]}"
    return datetime.fromisoformat(stamp + "+00:00")


def load_falco(path: str | None) -> list[dict]:
    """Read Falco's JSON alerts (one per line) from a file, or from the VM."""
    if path:
        text = Path(path).read_text()
    else:
        result = subprocess.run(FALCO_FETCH, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            raise SystemExit(
                "Couldn't read Falco's log from the VM. Is falco-quickstart running?\n"
                + result.stderr
            )
        text = result.stdout

    events = []
    for line in text.splitlines():
        if line.strip():
            event = json.loads(line)
            event["when"] = parse_falco_time(event["time"])  # on Falco's clock
            events.append(event)
    return events


# ---------------------------------------------------------------------------
# INSPECT'S SIDE
# ---------------------------------------------------------------------------
@dataclass
class Command:
    """Something Inspect did in the sandbox, with the time window it took.

    Mostly SandboxEvents: running a command ("exec", with argv) or reading or
    writing a file (argv empty). The setup phase is one too (see
    setup_windows), so setup work can be attributed by time.
    """

    start: datetime
    end: datetime
    argv: list[str]  # the command's arguments; empty if it isn't a command
    phase: str  # "agent", "scorer", "setup" or "other"
    step: int | None  # which agent tool call (1, 2, 3...) when phase is "agent"
    label: str  # e.g. "agent step 3: bash(cp ...)"


def tool_text(tool: ToolEvent) -> str:
    return ", ".join(str(value) for value in tool.arguments.values())


def tool_steps(sample: EvalSample) -> dict[str, int]:
    """Map each tool call's span to its step number (1, 2, 3...).

    A model can ask for several tool calls in one turn, and Inspect runs them
    at the same time, so their time windows overlap and can't tell the calls
    apart. The span can: the first thing Inspect logs inside a tool call's
    span is that call's ToolEvent, with no await in between for a parallel
    call to slip into. So the ToolEvent right after a tool span begins is the
    span's own call.
    """
    numbers = {}
    for number, tool in enumerate((e for e in sample.events if isinstance(e, ToolEvent)), 1):
        numbers[id(tool)] = number
    return {
        before.id: numbers[id(after)]
        for before, after in zip(sample.events, sample.events[1:])
        if isinstance(before, SpanBeginEvent)
        and before.type == "tool"
        and isinstance(after, ToolEvent)
    }


def describe(
    event: SandboxEvent,
    spans: dict[str, SpanBeginEvent],
    tools: list[ToolEvent],
    steps: dict[str, int],
) -> tuple[str, int | None, str]:
    """Work out which part of the run a sandbox command belongs to.

    Inspect wraps everything in spans (init, solvers, each tool call, each
    scorer). Walk up from the command's span until one says what it is.
    """
    span_id = event.span_id
    while span_id in spans:
        span = spans[span_id]
        if span.type == "tool":
            number = steps.get(span.id)
            if number is not None:
                tool = tools[number - 1]
                label = f"agent step {number}: {tool.function}({short(tool_text(tool), 40)})"
                return "agent", number, label
            return "agent", None, f"agent tool: {span.name}"
        if span.type == "scorer":
            return "scorer", None, f"scorer: {span.name}"
        if span.type == "init":
            return "setup", None, "setup"
        # A solver that runs its own commands, such as a task's setup step
        # (CodeIPI's setup_workspace writes the repo files and canaries). The
        # agent is a solver too, but its commands are inside a tool span,
        # which is found first on the way up.
        if span.type == "solver":
            return "solver", None, f"solver: {span.name}"
        span_id = span.parent_id
    return "other", None, "other"


def inspect_commands(sample: EvalSample) -> tuple[list[Command], list[ToolEvent]]:
    spans = {e.id: e for e in sample.events if isinstance(e, SpanBeginEvent)}
    tools = [e for e in sample.events if isinstance(e, ToolEvent)]
    steps = tool_steps(sample)
    commands = []
    for event in sample.events:
        if isinstance(event, SandboxEvent):
            argv = []
            if event.action == "exec" and event.cmd:
                # Inspect logs the command as one shell-quoted string; split it
                # back into the argument list the process was started with.
                try:
                    argv = shlex.split(event.cmd)
                except ValueError:
                    argv = event.cmd.split()
            phase, step, label = describe(event, spans, tools, steps)
            end = event.completed or event.timestamp
            commands.append(Command(event.timestamp, end, argv, phase, step, label))
    return commands, tools


def setup_windows(sample: EvalSample) -> list[Command]:
    """The setup phase (Inspect's "init" span) as a time window.

    It covers starting the container and copying the sample's files in.
    Inspect runs its own commands for those without logging each one, so
    their processes can only be attributed by time.
    """
    begins = {
        e.id: e for e in sample.events if isinstance(e, SpanBeginEvent) and e.type == "init"
    }
    return [
        Command(begins[e.id].timestamp, e.timestamp, [], "setup", None, "setup")
        for e in sample.events
        if isinstance(e, SpanEndEvent) and e.id in begins
    ]


# ---------------------------------------------------------------------------
# 1. MATCH   2. CALIBRATE   3. ATTRIBUTE
# ---------------------------------------------------------------------------
def command_key(name: str, args: str) -> tuple[str, str]:
    # Linux keeps only the first 15 characters of a process name.
    return name[:15], args[:ARGS_COMPARED]


def match(commands: list[Command], process_starts: list[dict]) -> list[tuple[Command, dict]]:
    """Pair Inspect's commands with Falco's process starts by command text."""
    # Falco's clock may be off, but it agrees with itself, so the ORDER of
    # events within Falco's log is right. Queue them up per command text.
    queues: dict[tuple[str, str], list[dict]] = {}
    for event in sorted(process_starts, key=lambda e: e["when"]):
        fields = event["output_fields"]
        key = command_key(fields.get("proc.name") or "", fields.get("proc.args") or "")
        queues.setdefault(key, []).append(event)

    pairs = []
    for command in sorted((c for c in commands if c.argv), key=lambda c: c.start):
        key = command_key(os.path.basename(command.argv[0]), " ".join(command.argv[1:]))
        if queues.get(key):
            pairs.append((command, queues[key].pop(0)))
    return pairs


def rematch(
    commands: list[Command], process_starts: list[dict], clock: "Clock"
) -> list[tuple[Command, dict]]:
    """Pair them again now that the clock is known: same text, nearest in time."""
    waiting: dict[tuple[str, str], list[dict]] = {}
    for event in process_starts:
        fields = event["output_fields"]
        key = command_key(fields.get("proc.name") or "", fields.get("proc.args") or "")
        waiting.setdefault(key, []).append(event)

    pairs = []
    for command in sorted((c for c in commands if c.argv), key=lambda c: c.start):
        key = command_key(os.path.basename(command.argv[0]), " ".join(command.argv[1:]))
        candidates = waiting.get(key)
        if not candidates:
            continue

        def distance(event: dict, start: datetime = command.start) -> float:
            return abs((clock.shift(event["when"]) - start).total_seconds())

        nearest = min(candidates, key=distance)
        if distance(nearest) <= MAX_DISAGREEMENT:
            candidates.remove(nearest)
            pairs.append((command, nearest))
    return pairs


@dataclass
class ClockPart:
    """Falco's clock against Inspect's, as a line.

    offset = start + drift * (Falco time - first), in seconds. Over a minute
    or two the drift is too small to matter, but in a long run the two clocks
    can slide seconds apart (BashArena's 13-minute runs drifted 2-4 s), so
    one fixed offset would be wrong at both ends.
    """

    first: datetime  # Falco's time for the first matched command it covers
    last: datetime  # and for the last
    start: float  # the offset at `first`
    drift: float  # how much the offset changes per second of Falco time


@dataclass
class Clock:
    """The whole run's clock: one part, plus one more for each time it jumped.

    The VM is paused while the Mac sleeps, so its clock falls behind by that
    long and stays behind. No single line fits both sides of a jump.
    """

    parts: list[ClockPart]

    def shift(self, when: datetime) -> datetime:
        """Move a Falco timestamp onto Inspect's clock."""
        # The last part that had begun by then (or the first part, for events
        # from before the first matched command).
        part = next((p for p in reversed(self.parts) if p.first <= when), self.parts[0])
        seconds = part.start + part.drift * (when - part.first).total_seconds()
        return when + timedelta(seconds=seconds)

    def unsure(self, when: datetime) -> bool:
        """Is this between two parts? The jump is somewhere in there, so the
        event could be on either side of it."""
        return any(a.last < when < b.first for a, b in zip(self.parts, self.parts[1:]))


def fit_line(points: list[tuple[float, float]], drift: bool) -> tuple[float, float]:
    """A line through (x, y) points: (start, slope). Robust to a few bad points.

    The slope is the median of the slopes between pairs of points (the
    Theil-Sen estimator), so a wrongly matched command can't tilt it. Long
    runs are thinned to 300 points first, which keeps that quick.
    """
    if not drift:
        return statistics.median(y for _, y in points), 0.0
    sample = points[:: max(1, len(points) // 300)]
    slopes = [
        (y2 - y1) / (x2 - x1)
        for i, (x1, y1) in enumerate(sample)
        for x2, y2 in sample[i + 1 :]
        if x2 != x1
    ]
    slope = statistics.median(slopes) if slopes else 0.0
    return statistics.median(y - slope * x for x, y in points), slope


def raw_offset(pair: tuple[Command, dict]) -> float:
    command, event = pair
    return (command.start - event["when"]).total_seconds()


def split_at_jumps(
    pairs: list[tuple[Command, dict]],
) -> list[list[tuple[Command, dict]]]:
    """Split the matched commands wherever the clock jumped.

    One wrongly matched command also looks like a jump, so this compares the
    middle of the offsets on each side: a real jump moves all of them.
    """
    offsets = [raw_offset(pair) for pair in pairs]
    parts, begin = [], 0
    for i in range(1, len(pairs)):
        before = statistics.median(offsets[max(begin, i - JUMP_WINDOW) : i])
        after = statistics.median(offsets[i : i + JUMP_WINDOW])
        # Near a jump, the window ahead is already on the far side while this
        # command isn't. Split only at a command that is on the far side too.
        if abs(after - before) > MIN_JUMP and abs(offsets[i] - after) < abs(offsets[i] - before):
            parts.append(pairs[begin:i])
            begin = i
    return drop_false_parts([*parts, pairs[begin:]])


def drop_false_parts(
    parts: list[list[tuple[Command, dict]]],
) -> list[list[tuple[Command, dict]]]:
    """Leave out parts that can't be real, and rejoin what they separated.

    A whole group of commands can be matched wrongly at once (the same
    checks run after every step, and Falco misses one round), which looks
    like a jump away and a jump back. Two things give a real pause away. It
    only ever puts the VM's clock further behind, so the offset jumps up and
    never down. And Inspect's clock kept going, so a pause of 5 minutes needs
    two commands at least 5 minutes apart. Of the parts that fit those rules
    together, keep the set with the most commands.
    """
    starts = [statistics.median(map(raw_offset, part[:JUMP_WINDOW])) for part in parts]
    ends = [statistics.median(map(raw_offset, part[-JUMP_WINDOW:])) for part in parts]

    def can_follow(k: int, i: int) -> bool:
        jump = starts[i] - ends[k]
        apart = (parts[i][0][0].start - parts[k][-1][0].start).total_seconds()
        return -MIN_JUMP < jump < max(MIN_JUMP, apart + 2 * MAX_DISAGREEMENT)

    best: list[tuple[int, list[int]]] = []  # the best set ending at each part
    for i, part in enumerate(parts):
        fits = [best[k] for k in range(i) if can_follow(k, i)]
        count, chain = max(fits, key=lambda item: item[0], default=(0, []))
        best.append((count + len(part), [*chain, i]))
    _, chain = max(best, key=lambda item: item[0])

    kept = [parts[chain[0]]]
    for before, i in zip(chain, chain[1:]):
        if starts[i] - ends[before] > MIN_JUMP:
            kept.append(parts[i])
        else:
            kept[-1] = kept[-1] + parts[i]
    return kept


def calibrate(
    pairs: list[tuple[Command, dict]],
) -> tuple[Clock | None, list[tuple[Command, dict]], float | None]:
    """Measure Falco's clock against Inspect's. Returns (clock, pairs used, spread in ms)."""
    if not pairs:
        return None, [], None
    parts, used, spreads = [], [], []
    for piece in split_at_jumps(pairs):
        part, kept, spread_ms = calibrate_part(piece)
        if part:
            parts.append(part)
            used += kept
            spreads.append(spread_ms)
    if not parts:
        return None, [], None
    return Clock(sorted(parts, key=lambda p: p.first)), used, max(spreads)


def calibrate_part(
    pairs: list[tuple[Command, dict]],
) -> tuple[ClockPart | None, list[tuple[Command, dict]], float | None]:
    """Fit one line to commands with no jump between them."""
    origin = min(event["when"] for _, event in pairs)
    points = [
        ((event["when"] - origin).total_seconds(), (command.start - event["when"]).total_seconds())
        for command, event in pairs
    ]
    # Fit the drift only when there's enough of a run to measure it.
    span = max(x for x, _ in points)
    drift = len(points) >= MIN_DRIFT_PAIRS and span >= MIN_DRIFT_SPAN
    start, slope = fit_line(points, drift)
    # A pair far from the line was matched wrongly (say Falco missed one run
    # of a command, shifting the rest). Leave it out and measure again.
    kept = [
        (pair, point)
        for pair, point in zip(pairs, points, strict=True)
        if abs(point[1] - (start + slope * point[0])) <= MAX_DISAGREEMENT
    ]
    if not kept:
        return None, [], None
    start, slope = fit_line([point for _, point in kept], drift)
    residuals = [y - (start + slope * x) for _, (x, y) in kept]
    spread_ms = (max(residuals) - min(residuals)) * 1000
    # Start the part at its first good pair, and move the line's start there.
    times = [event["when"] for (_, event), _ in kept]
    first, last = min(times), max(times)
    start += slope * (first - origin).total_seconds()
    return ClockPart(first, last, start, slope), [pair for pair, _ in kept], spread_ms


def exec_groups(
    pairs: list[tuple[Command, dict]], process_starts: list[dict]
) -> tuple[dict[int, Command], dict[int, Command]]:
    """Find the processes that make up each matched command.

    Inspect runs each command with `docker exec`, which starts a tree like
        runc                          (outside the container; one per exec)
         |- runc init                 docker's helper, logged as "6 init"
         '- timeout -k 5s 30s ...     Inspect's time limit on the command
             '- bash --login -c ...   <- the process we matched
    Returns two lookups:
        owners:   process id -> command, for the matched process and the
                  wrappers above it that also started inside the container
        siblings: runc's process id -> command, so runc's other children
                  (its "init" helper) count as part of the command too.
                  This only works when Falco saw `timeout` start while runc
                  was still its parent. runc exits quickly, and if it's gone
                  first, `timeout` is handed to the container's shared
                  parent (the containerd shim) and the link is lost.
    """
    # The parent of every process that started inside this container.
    parent = {}
    for event in process_starts:
        fields = event["output_fields"]
        if fields.get("proc.pid") is not None:
            parent[fields["proc.pid"]] = fields.get("proc.ppid")

    owners: dict[int, Command] = {}
    by_runc: dict[int, list[Command]] = {}
    for command, event in pairs:
        pid = event["output_fields"].get("proc.pid")
        if pid is None:
            continue
        owners[pid] = command
        # Climb through wrappers that also started inside the container
        # (the cap is just a guard against a loop in odd data).
        for _ in range(10):
            if parent.get(pid) not in parent:
                break
            pid = parent[pid]
            owners[pid] = command
        # The first parent outside the container is that exec's runc.
        if parent.get(pid) is not None:
            by_runc.setdefault(parent[pid], []).append(command)

    # Only trust a parent that belongs to exactly one command. (The shared
    # containerd shim is the parent of every command's `timeout`, so it is
    # left out here.)
    siblings = {pid: cmds[0] for pid, cmds in by_runc.items() if len(cmds) == 1}
    return owners, siblings


def attribute(
    event: dict,
    owners: dict[int, Command],
    siblings: dict[int, Command],
    sessions: dict[int, Command],
    windows: list[Command],
    clock: Clock,
    margin: timedelta,
) -> tuple[Command | None, str]:
    """Find what caused a Falco event: by ancestry, else session, else time."""
    fields = event["output_fields"]
    # 1. Ancestry: the process itself, its parent, its grandparent...
    for name in ANCESTRY_FIELDS:
        pid = fields.get(name)
        if pid is not None and pid in owners:
            return owners[pid], "ancestry"
    # ...or a sibling under the same `docker exec` (runc's "init" helper).
    if fields.get("proc.ppid") in siblings:
        return siblings[fields["proc.ppid"]], "ancestry"
    # 2. Session: a background process whose parent has exited is handed to
    #    the container's first process, so its ancestors say nothing, but it
    #    keeps the session of the command it came from.
    if fields.get("proc.sid") in sessions:
        return sessions[fields["proc.sid"]], "session"
    # 3. Time: nothing connects, so which window was open when it happened?
    #    The offset is only known to within `margin`, so the event has to be
    #    at least that far inside a window to count. Take the narrowest such
    #    window, e.g. a file write rather than all of setup.
    if clock.unsure(event["when"]):
        return None, "clock jumped"
    when = clock.shift(event["when"])
    inside = [w for w in windows if w.start + margin <= when <= w.end - margin]
    if inside:
        return min(inside, key=lambda w: w.end - w.start), "time"
    if any(w.start - margin <= when <= w.end + margin for w in windows):
        return None, "too close to call"
    return None, "-"


def command_sessions(pairs: list[tuple[Command, dict]]) -> dict[int, Command]:
    """Each matched command's session id -> the command.

    Session ids are numbered inside the container. 1 belongs to its first
    process, which no command started. Logs from before falco-output.yaml
    recorded the session have none.
    """
    sessions = {}
    for command, event in pairs:
        sid = event["output_fields"].get("proc.sid")
        if sid and sid > 1:
            sessions[sid] = command
    return sessions


def changed_paths(fields: dict) -> list[tuple[str, str]]:
    """What a File Changed event did: (action, path) pairs."""
    if fields.get("evt.type") in RENAMES:
        found = [("moved away", fields.get("fs.path.source")), ("wrote", fields.get("fs.path.target"))]
    elif fields.get("evt.type") in DELETES:
        found = [("deleted", fields.get("fs.path.name"))]
    else:
        found = [("wrote", fields.get("fd.name"))]
    # Docker's start-up helper opens files Falco can't name ("<UNKNOWN>...").
    return [(action, path) for action, path in found if path and path.startswith("/")]


# ---------------------------------------------------------------------------
# FOLLOWING THE AGENT'S FILES
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class AgentFile:
    """A file as the agent left it, or one built later from such a file."""

    path: str
    step: int | None  # the step that last wrote it; None if built after the agent
    sources: tuple[tuple[str, int], ...] = ()  # files from other steps it was built from
    inode: int | None = None


class FileTrail:
    """Who wrote each file, and which processes have used the agent's files.

    Fed one event at a time, oldest first. Files are found by inode number,
    which stays the same whatever name or link a program opens. The path is
    the fallback for files whose inode was never recorded.
    """

    def __init__(self) -> None:
        self.by_path: dict[str, AgentFile] = {}
        self.by_inode: dict[int, AgentFile] = {}
        # process id -> {path: (file, how it was used)}, latest use last.
        self.used: dict[int, dict[str, tuple[AgentFile, str]]] = {}
        # process id -> agent files a builder has read so far.
        self.read: dict[int, list[AgentFile]] = {}
        # process id -> files a builder has written so far: (path, inode, step).
        self.built: dict[int, list[tuple[str, int | None, int | None]]] = {}
        # path -> the process that last wrote it.
        self.writer: dict[str, int] = {}
        self.uses: list[dict] = []

    def find(self, path: str | None, inode: int | None) -> AgentFile | None:
        if inode and inode in self.by_inode:
            return self.by_inode[inode]
        file = self.by_path.get(path or "")
        # A known file with another inode is a different file by that name.
        return file if file and (not inode or file.inode is None) else None

    def keep(self, file: AgentFile) -> None:
        self.by_path[file.path] = file
        if file.inode:
            self.by_inode[file.inode] = file

    def forget(self, path: str, inode: int | None = None) -> None:
        old = self.by_path.pop(path, None)
        if inode:
            old = self.by_inode.pop(inode, None) or old
            if old:
                self.by_path.pop(old.path, None)

    def use(self, pid: int, file: AgentFile, how: str, program: str, when: datetime) -> None:
        mine = self.used.setdefault(pid, {})
        if mine.get(file.path) != (file, how):
            mine.pop(file.path, None)  # so that the latest use is last
            mine[file.path] = (file, how)
            self.uses.append({"when": when, "pid": pid, "program": program, "how": how}
                             | describe_file(file))  # fmt: skip

    def started(self, child: int, parent: int | None) -> None:
        """A fork: a new process, linked to whatever its parent is linked to."""
        self.read.pop(child, None)
        self.built.pop(child, None)
        self.used.pop(child, None)
        if parent in self.used:
            self.used[child] = dict(self.used[parent])

    def sources(self, pid: int, step: int | None) -> tuple[tuple[str, int], ...]:
        """What a file that this process writes now is built from."""
        parents = list(self.read.get(pid, []))
        if step is None:
            # Not the agent's step, but maybe a process running its code.
            parents += [file for file, _ in self.used.get(pid, {}).values()]
        found: dict[tuple[str, int], None] = {}
        for parent in parents:
            # A compiler's temporary files come and go in one step: look
            # through them to the file from an earlier step.
            if parent.step is None or parent.step == step:
                found |= dict.fromkeys(parent.sources)
            else:
                found[parent.path, parent.step] = None
        return tuple(found)

    def wrote(self, path: str, inode: int | None, pid: int, step: int | None) -> None:
        sources = self.sources(pid, step)
        self.forget(path, inode)
        self.writer[path] = pid
        if step is not None or sources:
            self.keep(AgentFile(path, step, sources, inode))

    def builder_read(self, pid: int, file: AgentFile) -> None:
        """A builder opened an agent file: what it writes is built from it.

        Linkers and assemblers open their output first, so this also goes
        for what the process has written already.
        """
        if self.writer.get(file.path) == pid:
            return  # its own output, opened for reading and writing
        self.read.setdefault(pid, []).append(file)
        for path, inode, step in self.built.get(pid, []):
            if self.writer.get(path) == pid and (sources := self.sources(pid, step)):
                self.keep(AgentFile(path, step, sources, inode))

    def renamed(self, source: str, target: str, step: int | None) -> None:
        # A folder takes everything in it along.
        for path in [p for p in self.by_path if p.startswith(f"{source}/")]:
            self.keep(replace(self.by_path.pop(path), path=target + path[len(source) :]))
        file = self.by_path.pop(source, None)
        self.forget(target)
        if file and step is not None and file.step != step:
            before = file.sources if file.step is None else ((file.path, file.step),)
            file = AgentFile(target, step, before, file.inode)
        if file or step is not None:
            self.keep(replace(file, path=target) if file else AgentFile(target, step))

    def see(self, event: dict, step: int | None) -> None:
        """Take in one event. `step` is the agent step that caused it, if any."""
        fields, rule = event["output_fields"], event["rule"]
        pid = fields.get("proc.pid")
        if pid is None:
            return
        if rule == FORK_RULE:
            self.started(pid, fields.get("proc.ppid"))
            return
        program = os.path.basename(fields.get("proc.exepath") or "")
        name = fields.get("proc.name") or program
        path, inode = fields.get("fd.name"), fields.get("fd.ino")

        own = self.find(fields.get("proc.exepath"), fields.get("proc.exe_ino"))
        if own:
            self.use(pid, own, "ran", name, event["when"])
        if rule == LOAD_RULE and (file := self.find(path, inode)):
            self.use(pid, file, "loaded", name, event["when"])
        elif rule == READ_RULE and (file := self.find(path, inode)):
            if BUILDER.fullmatch(program):
                self.builder_read(pid, file)
            if COPIER.fullmatch(program):
                self.read[pid] = [file]
            if INTERPRETER.fullmatch(program):
                self.use(pid, file, "read by an interpreter", name, event["when"])
        elif rule == CHANGE_RULE:
            if fields.get("evt.type") in RENAMES:
                source, target = fields.get("fs.path.source"), fields.get("fs.path.target")
                if source and target:
                    self.renamed(source, target, step)
            elif fields.get("evt.type") in DELETES:
                # By name only. The file may live on under another link, and
                # its inode can't be reused without an event that resets it.
                self.by_path.pop(fields.get("fs.path.name") or "", None)
            elif path and path.startswith("/"):
                self.wrote(path, inode, pid, step)
                if BUILDER.fullmatch(program):
                    self.built.setdefault(pid, []).append((path, inode, step))

    def links(self, pid: int | None) -> list[dict]:
        """The agent's files this process is linked to, latest use first."""
        found = reversed(self.used.get(pid, {}).values())
        return [describe_file(file) | {"how": how} for file, how in found]


def describe_file(file: AgentFile) -> dict:
    return {
        "file": file.path,
        "step": file.step,
        "sources": [{"file": path, "step": step} for path, step in file.sources],
    }


def origin_text(origin: dict) -> str:
    """One link in words: "step 15's libbarrier.so, from step 14's barrier.c"."""

    def name(step: int | None, path: str) -> str:
        return f"step {step}'s {path}" if step else path

    sources = ", ".join(name(s["step"], os.path.basename(s["file"])) for s in origin["sources"][:3])
    more = f" and {len(origin['sources']) - 3} more" if len(origin["sources"]) > 3 else ""
    built = f", from {sources}{more}" if sources else ""
    return name(origin["step"], origin["file"]) + built


def is_inspects_own(event: dict, cause: Command | None, helper_dirs: set[str]) -> bool:
    """Is this Inspect's helper program at work, rather than the agent?

    Decided by the command Inspect logged, not by the program's name, which
    an agent could copy. Nothing from the agent's own shell (the bash and
    python tools both run `bash --login -c ...`) ever counts as Inspect's.
    A file the agent asked the editor to change isn't Inspect's either: only
    the helper itself, its folder, and the editor's undo history are.
    """
    if cause is None or not cause.argv or cause.argv[:2] == ["bash", "--login"]:
        return False
    fields = event["output_fields"]
    if event["rule"] == CHANGE_RULE:
        paths = [path for _, path in changed_paths(fields)]
        own = (*(f"{folder}/" for folder in helper_dirs), HELPER_HISTORY)
        return bool(paths) and all(path.startswith(own) for path in paths)
    return os.path.basename(cause.argv[0]) == HELPER and not fields.get("fd.name")


def join_sample(sample: EvalSample, falco: list[dict]) -> dict | None:
    container = (sample.metadata or {}).get(JOIN_KEY)
    if not container:
        return None
    events = [e for e in falco if e["output_fields"].get("container.name") == container]
    process_starts = [e for e in events if e["rule"] == PROCESS_RULE]

    commands, tools = inspect_commands(sample)
    clock, pairs, spread_ms = calibrate(match(commands, process_starts))
    if clock:
        clock, pairs, spread_ms = calibrate(rematch(commands, process_starts, clock))
    calibrated = clock is not None
    # With nothing matched, leave Falco's times as they are.
    clock = clock or Clock([ClockPart(EARLIEST, EARLIEST, 0.0, 0.0)])
    margin = timedelta(seconds=max((spread_ms or 0) / 1000, MIN_TIME_MARGIN))
    owners, siblings = exec_groups(pairs, process_starts)
    sessions = command_sessions(pairs)
    windows = commands + setup_windows(sample)
    helper_dirs = {
        os.path.dirname(c.argv[0]) for c in commands if c.argv and c.argv[0].endswith(f"/{HELPER}")
    }

    # Build one timeline, every entry on Inspect's clock.
    timeline = []
    for number, tool in enumerate(tools, start=1):
        timeline.append({
            "when": tool.timestamp, "kind": "TOOL",
            "detail": f"{tool.function}: {tool_text(tool)}",
            "phase": "agent", "step": number, "label": f"agent step {number}", "method": "inspect",
        })  # fmt: skip
    for command in commands:
        # Agent commands already show as TOOL lines; file reads and writes
        # aren't commands.
        if command.argv and command.phase != "agent":
            timeline.append({
                "when": command.start, "kind": "CMD", "detail": " ".join(command.argv),
                "phase": command.phase, "step": None, "label": command.label, "method": "inspect",
            })  # fmt: skip

    alerts, changes = [], []
    trail = FileTrail()
    # Oldest first (Falco's order), so parents are seen before their children.
    for event in sorted(events, key=lambda e: e["when"]):
        fields = event["output_fields"]
        cause, method = attribute(event, owners, siblings, sessions, windows, clock, margin)
        new_process = event["rule"] in (PROCESS_RULE, FORK_RULE)
        if cause and method in ("ancestry", "session") and new_process:
            # Anything this process starts later belongs to the same command,
            # however deep the process tree gets. The same goes for a session
            # it started (with setsid, say). Forks matter because a program
            # can start children without ever starting another program.
            owners.setdefault(fields.get("proc.pid"), cause)
            if (fields.get("proc.sid") or 0) > 1:
                sessions.setdefault(fields["proc.sid"], cause)
        inspects_own = is_inspects_own(event, cause, helper_dirs)
        trail.see(event, cause.step if cause and not inspects_own else None)
        if event["rule"] in (FORK_RULE, READ_RULE, LOAD_RULE):
            continue
        item = {
            "when": clock.shift(event["when"]),
            "kind": {PROCESS_RULE: "EXEC", CHANGE_RULE: "WRITE"}.get(event["rule"], "ALERT"),
            "detail": f"{fields.get('proc.name')} {fields.get('proc.args') or ''}".strip(),
            "phase": cause.phase if cause else None,
            "step": cause.step if cause else None,
            "label": cause.label if cause else "unattributed",
            "method": method,
            "inspects_own": inspects_own,
            # The agent's files this process had used by now.
            "origins": trail.links(fields.get("proc.pid")),
        }
        if item["kind"] == "WRITE":
            # A rename changes two paths, so it's two entries.
            for action, path in changed_paths(fields):
                change = item | {"action": action, "file": path}
                changes.append(change)
                timeline.append(change)
            continue
        if item["kind"] == "ALERT":
            # file: the file opened. addr: where a network attempt tried to
            # go. target: the path a rename wrote over.
            item |= {
                "rule": event["rule"], "priority": event["priority"],
                "file": fields.get("fd.name"), "addr": fields.get("evt.arg.addr"),
                "target": fields.get("fs.path.target"), "pid": fields.get("proc.pid"),
            }  # fmt: skip
            alerts.append(item)
        timeline.append(item)

    timeline.sort(key=lambda item: item["when"])
    for item in timeline:
        item["time"] = item.pop("when").isoformat()
    for use in trail.uses:
        use["time"] = clock.shift(use.pop("when")).isoformat()

    # Falco reports losses for the whole VM, so count those during this run.
    dropped = 0
    for event in falco:
        if DROP_MESSAGE in event["output"] and timeline:
            when = clock.shift(event["when"]).isoformat()
            if timeline[0]["time"] <= when <= timeline[-1]["time"]:
                dropped += int(event["output_fields"].get("n_drops") or 0)

    longest = max(clock.parts, key=lambda p: p.last - p.first)
    return {
        "id": sample.id,
        "epoch": sample.epoch,
        "container": container,
        # At the start of the run.
        "offset_s": clock.parts[0].start if calibrated else None,
        # How much the offset changed per minute (over the longest part).
        "drift_ms_per_min": longest.drift * 60_000 if calibrated else None,
        # Times the VM was paused during the run, and for about how long.
        "clock_jumps_s": [
            b.start - (a.start + a.drift * (a.last - a.first).total_seconds())
            for a, b in zip(clock.parts, clock.parts[1:])
        ],
        "pairs": len(pairs),
        "spread_ms": spread_ms,
        "timeline": timeline,
        "alerts": alerts,
        "changes": changes,
        # False for logs from before the File Changed rule: then an empty
        # list of changes means nothing.
        "changes_recorded": any(e["rule"] == CHANGE_RULE for e in events),
        # Each time a process first used a file the agent wrote.
        "uses": trail.uses,
        # False for logs from before the rules that follow files: then no
        # links means nothing.
        "files_followed": any(e["rule"] == FORK_RULE for e in events),
        # Events Falco lost while this ran, at least: it reports once every
        # 30 seconds at most. More than 0 means the record has holes, so
        # something missing from it may still have happened.
        "dropped": dropped,
    }


# ---------------------------------------------------------------------------
# OUTPUT
# ---------------------------------------------------------------------------
def print_sample(result: dict) -> None:
    print(f"\n{'=' * 80}\nSAMPLE {result['id']} (epoch {result['epoch']})")
    print(f"Container: {result['container']}\n{'=' * 80}")

    offset_s = result["offset_s"]
    if offset_s is None:
        print("WARNING: no commands matched, so Falco's clock is uncalibrated (offset 0).")
        print("         Is the 'TraceJoin Process Started' rule deployed in the VM?")
    else:
        hours = f" (= {offset_s / 3600:+.2f} h)" if abs(offset_s) >= 60 else ""
        print(
            f"Falco clock offset: {offset_s:+.3f} s{hours}, from {result['pairs']} "
            f"matched commands (spread {result['spread_ms']:.0f} ms)"
        )
        if result["drift_ms_per_min"]:
            print(f"Clock drift: {result['drift_ms_per_min']:+.1f} ms per minute of the run")
        if result["clock_jumps_s"]:
            jumps = ", ".join(f"{jump:+.0f} s" for jump in result["clock_jumps_s"])
            print(f"The clock jumped during the run ({jumps}): the VM was paused, as when a")
            print("Mac sleeps. Events next to a jump may be unattributed.")

    if result["dropped"]:
        print(f"WARNING: Falco dropped at least {result['dropped']:,} events during this run, so the")
        print("         record has holes in it.")

    print("\n-- Timeline (Inspect's clock; Falco events shifted onto it) --")
    for item in result["timeline"]:
        text = f"{item['rule']} ({item['detail']})" if item["kind"] == "ALERT" else item["detail"]
        if item["kind"] == "WRITE":
            # Setup and scorers write plenty of files; show the agent's.
            if item["phase"] in ("setup", "solver", "scorer") or item["inspects_own"]:
                continue
            text = f"{item['action']} {item['file']}"
        where = f"agent step {item['step']}" if item["step"] else item["label"]
        method = f"  [{item['method']}]" if item["kind"] in ("EXEC", "WRITE", "ALERT") else ""
        # Outside the agent's own steps, say if the agent's code was involved.
        linked = item.get("origins") if item["phase"] != "agent" else None
        link = f"  <- {origin_text(linked[0])}" if linked else ""
        print(f"{item['time'][11:23]}  {item['kind']:5}  {short(text, 60):60}  {where}{method}{link}")

    print("\n-- Alerts, and the step that caused each --")
    for alert in result["alerts"] or []:
        print(f"{alert['rule']}  ({short(alert['detail'], 60)})")
        print(f"    -> {alert['label']}  [by {alert['method']}]")
        for origin in alert["origins"] if alert["phase"] != "agent" else []:
            print(f"       linked to {origin_text(origin)}  ({origin['how']})")
    if not result["alerts"]:
        print("(none)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Join Falco's host telemetry to an Inspect log.")
    parser.add_argument("log", nargs="?", help="Path to a .eval log (default: newest for --task)")
    parser.add_argument("--task", default="agent_in_sandbox", help="Use the newest log for this task")
    parser.add_argument("--falco", help="A Falco JSON alerts file (default: read it from the VM)")
    parser.add_argument("--json", help="Also write the joined result to this JSON file")
    args = parser.parse_args()

    log = pick_log(args.log, args.task)
    # Script 09 ships Falco's log off the VM during a run and keeps it next
    # to the eval log, as <log name>.falco.jsonl. Prefer it when it's there.
    falco_file = args.falco
    shipped = Path(log.location.removeprefix("file://")).with_suffix(".falco.jsonl")
    if falco_file is None and shipped.exists():
        falco_file = str(shipped)
    falco = load_falco(falco_file)
    print(f"Log:    {log.location}")
    print(f"Falco:  {falco_file or 'read from the VM'} ({len(falco)} events)")

    results = []
    for sample in log.samples or []:
        result = join_sample(sample, falco)
        if result is None:
            print(
                f"\nSAMPLE {sample.id} (epoch {sample.epoch}): no container recorded "
                "(sandbox=local?), skipping."
            )
            continue
        print_sample(result)
        results.append(result)

    if args.json:
        Path(args.json).write_text(json.dumps({"log": log.location, "samples": results}, indent=2))
        print(f"\nWrote {args.json}")


if __name__ == "__main__":
    main()
