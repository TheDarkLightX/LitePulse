#!/usr/bin/env python3
"""Bounded interleavings for the per-user launchd controller; no system calls.

Use the real Mac lifecycle replay for timing and process evidence. The model
treats an interrupted file replacement as requiring a subsequent install.
A handled replacement error rolls back. Neither event models a power loss.
"""

import argparse
from collections import Counter, deque
from dataclasses import dataclass, replace
from enum import Enum
import json


class Job(Enum):
    ABSENT = "absent"
    LOADED = "loaded"
    STARTING = "starting"
    READY = "ready"
    STOPPING = "stopping"
    FAILED = "failed"


class Child(Enum):
    ABSENT = "absent"
    STARTING = "starting"
    SYNCED = "synced"
    EXITED = "exited"


@dataclass(frozen=True)
class Settings:
    ports: tuple = (8545, 8551, 5052, 13000)
    relay: bool = False


@dataclass(frozen=True)
class Install:
    settings: Settings
    revision: int = 0


@dataclass(frozen=True)
class Operation:
    name: str
    step: str
    previous: tuple


@dataclass(frozen=True)
class State:
    rpc: Job = Job.ABSENT
    launcher: Job = Job.ABSENT
    child: Child = Child.ABSENT
    verified: bool = False
    installed: Install | None = None
    data: bool = False
    payload: str = "absent"
    operation: Operation | None = None

    def ready(self):
        return (self.rpc is Job.READY and self.launcher is Job.READY
                and self.child is Child.SYNCED and self.verified)

    def both_registered(self):
        return all(job not in (Job.ABSENT, Job.STOPPING) for job in (self.rpc, self.launcher))


ACTIONS = ("restart", "stop", "start", "upgrade", "upgrade-enable-relay", "uninstall", "purge",
           "controller", "rpc-step", "launcher-step", "child-sync", "child-exit", "child-respawn",
           "rpc-crash", "probe", "lose-probe", "status-wait", "unload-timeout",
           "write-fails", "interrupt")


def register(state, names=("rpc", "launcher")):
    # One launchd registration per label. A terminating old job still occupies
    # its label; trying to treat that registration as the new job is the race.
    new = {name: Job.LOADED for name in names if getattr(state, name) is Job.ABSENT}
    return replace(state, **new)


def choose(state, name, step):
    return replace(state, operation=Operation(name, step, (state.rpc is not Job.ABSENT,
                                                           state.launcher is not Job.ABSENT)))


def control_step(state, fixed):
    op = state.operation
    if op.step in ("bootout-launcher", "bootout-rpc"):
        name = op.step.removeprefix("bootout-")
        next_step = "bootout-rpc" if name == "launcher" else "finish"
        if getattr(state, name) is Job.ABSENT:
            return replace(state, operation=replace(op, step=next_step)), "already-absent"
        step = f"await-{name}" if fixed else next_step
        stopping = {name: Job.STOPPING}
        return replace(state, **stopping, verified=False, operation=replace(op, step=step)), "bootout-accepted"
    if op.step.startswith("await-"):
        name = op.step.removeprefix("await-")
        if getattr(state, name) is not Job.ABSENT:
            return state, "waiting-for-exit"
        step = "bootout-rpc" if name == "launcher" else "finish"
        return replace(state, operation=replace(op, step=step)), "removed"
    if op.step == "files-staged":
        # Only one file from the staged replacement has been published so far.
        return replace(state, payload="mixed", operation=replace(op, step="files-partial")), "rename-one"
    if op.step == "files-partial":
        settings = state.installed.settings if state.installed is not None else Settings()
        if op.name == "upgrade-enable-relay":
            settings = replace(settings, relay=True)
        candidate = Install(settings, 1)
        return register(replace(state, installed=candidate, payload="complete", data=True,
                                operation=None)), "upgrade-registered"

    finished = replace(state, operation=None)
    if op.name in ("start", "restart"):
        if fixed and Job.STOPPING in (state.rpc, state.launcher):
            return state, "waiting-for-exit"
        return register(finished), f"{op.name}-registered"
    if op.name == "stop":
        return finished, "stopped"
    if op.name.startswith("upgrade"):
        return replace(state, operation=replace(op, step="files-staged")), "staged"
    if op.name == "purge":
        return replace(finished, installed=None, payload="absent", data=False), "purged"
    return replace(finished, payload="absent"), "uninstalled"


def transition(state, action, fixed):
    op = state.operation
    if action == "start" and not op and state.payload == "complete":
        if fixed and Job.STOPPING in (state.rpc, state.launcher):
            return choose(state, "start", "finish"), "waiting-for-exit"
        return register(state), "start-registered"
    if action in ("restart", "stop") and not op and state.payload == "complete":
        return choose(state, action, "bootout-launcher"), "command-accepted"
    if action in ("upgrade", "upgrade-enable-relay", "uninstall", "purge") and not op:
        return choose(state, action, "bootout-launcher"), "command-accepted"
    if action == "controller" and op:
        return control_step(state, fixed)
    if action == "unload-timeout" and op:
        if op.step.startswith("await-") and getattr(state, op.step.removeprefix("await-")) is Job.STOPPING:
            return replace(state, operation=None), "unload-timed-out"
        if op.name == "start" and Job.STOPPING in (state.rpc, state.launcher):
            return replace(state, operation=None), "unload-timed-out"
    if action == "interrupt" and op and op.name.startswith("upgrade"):
        return replace(state, operation=None), "install-interrupted"
    if action == "write-fails" and op and op.step == "files-partial":
        previous = "complete" if state.installed else "absent"
        old_jobs = tuple(name for name, loaded in zip(("rpc", "launcher"), op.previous) if loaded)
        return register(replace(state, payload=previous, operation=None), old_jobs), "rolled-back"
    if action in ("rpc-step", "launcher-step"):
        name = action.removesuffix("-step")
        job = getattr(state, name)
        next_job = {Job.LOADED: Job.STARTING, Job.STARTING: Job.READY, Job.STOPPING: Job.ABSENT,
                    Job.FAILED: Job.STARTING}.get(job)
        if next_job is None:
            return None
        updates = {name: next_job}
        if name == "launcher" and next_job in (Job.READY, Job.ABSENT):
            updates["child"] = Child.STARTING if next_job is Job.READY else Child.ABSENT
        return replace(state, **updates), "launchd-event"
    if action == "rpc-crash" and state.rpc is Job.READY:
        return replace(state, rpc=Job.FAILED, verified=False), "launchd-crash"
    if action == "child-sync" and state.launcher is Job.READY and state.child is Child.STARTING:
        return replace(state, child=Child.SYNCED), "synced"
    if action == "child-exit" and state.launcher is Job.READY and state.child in (Child.STARTING, Child.SYNCED):
        return replace(state, child=Child.EXITED, verified=False), "child-exit"
    if action == "child-respawn" and state.launcher is Job.READY and state.child is Child.EXITED:
        return replace(state, child=Child.STARTING), "child-respawn"
    if (action == "probe" and state.rpc is Job.READY and state.launcher is Job.READY
            and state.child is Child.SYNCED and state.payload == "complete"):
        return replace(state, verified=True), "verified"
    if action == "lose-probe" and state.verified:
        return replace(state, verified=False), "unavailable"
    if action == "status-wait":
        return state, "ready" if state.ready() else "readiness-timed-out"
    return None


def violations(before, after, outcome):
    if outcome in ("restart-registered", "start-registered", "upgrade-registered") and not after.both_registered():
        yield f"{outcome} while an old label is stopping or absent"
    if outcome in ("stopped", "purged", "uninstalled") and any(
        job is not Job.ABSENT for job in (after.rpc, after.launcher)
    ):
        yield f"{outcome} before both labels were removed"
    if outcome == "ready" and not after.ready():
        yield "said ready without a running RPC, synced child and verified state"
    if outcome == "readiness-timed-out" and after.ready():
        yield "reported a timeout while already verified"
    if outcome == "unload-timed-out" and Job.STOPPING not in (after.launcher, after.rpc):
        yield "reported a timeout after the job was removed"
    if before.data and not after.data and outcome != "purged":
        yield "discarded data without an explicit purge"
    if before.installed and after.installed:
        old, new = before.installed.settings, after.installed.settings
        if old.ports != new.ports:
            yield "changed saved ports during an ordinary retry"
        if old.relay != new.relay and not (
            before.operation and before.operation.name == "upgrade-enable-relay"
            and outcome == "upgrade-registered" and new.relay
        ):
            yield "changed the saved relay switch without explicit opt-in"
    if outcome in ("child-exit", "child-respawn") and (
        after.launcher is not before.launcher or after.installed != before.installed or after.data != before.data
    ):
        yield "child recovery changed its launcher or installation"
    if after.payload == "mixed" and any(job is not Job.ABSENT for job in (after.rpc, after.launcher)):
        yield "started a job before the staged replacement completed"


def healthy(relay=False):
    return State(Job.READY, Job.READY, Child.SYNCED, True, Install(Settings(relay=relay)), True, "complete")


def check(depth, fixed):
    """Breadth-first search from the start states. The state space is finite and each state is
    expanded once, so with no depth bound the search ends when every reachable state is explored."""
    starts = (healthy(), healthy(True), State())
    visited = set(starts)
    queue = deque((initial, ()) for initial in starts)
    states, outcomes, edges, failures = set(), Counter(), set(), {}
    cut = False
    reached = 0
    while queue:
        before, trace = queue.popleft()
        states.update((before.rpc.value, before.launcher.value))
        reached = max(reached, len(trace))
        if depth is not None and len(trace) >= depth:
            cut = True
            continue
        for action in ACTIONS:
            result = transition(before, action, fixed)
            if result is None:
                continue
            after, outcome = result
            next_trace = (*trace, action)
            edge = (before, action, after, outcome)
            if edge not in edges:
                outcomes[outcome] += 1
                edges.add(edge)
            for violation in violations(before, after, outcome):
                failures.setdefault(violation, next_trace)
            if after not in visited:
                visited.add(after)
                queue.append((after, next_trace))
    return {"states": len(visited), "edges": len(edges), "closed": not cut, "depth_reached": reached,
            "job_states": sorted(states),
            "outcomes": dict(sorted(outcomes.items())), "violations": failures}


def replay(events, fixed):
    state = healthy()
    rows = []
    for event in events:
        before = state
        state, result = transition(state, event, fixed)
        rows.append({"event": event, "outcome": result, "rpc": state.rpc.value, "launcher": state.launcher.value,
                     "violations": list(violations(before, state, result))})
    return rows


def representative_traces():
    stop_steps = ("controller", "launcher-step", "controller",
                  "controller", "rpc-step", "controller")
    restart = ("restart", *stop_steps, "controller")
    ready_steps = ("rpc-step", "rpc-step", "launcher-step", "launcher-step", "child-sync", "probe")
    ready = replay((*restart, *ready_steps, "status-wait"), True)
    assert ready[-1]["outcome"] == "ready"
    child = replay(("child-exit", "status-wait", "child-respawn", "child-sync", "probe", "status-wait"), True)
    assert child[1]["outcome"] == "readiness-timed-out" and child[-1]["outcome"] == "ready"
    stages = ("upgrade-enable-relay", *stop_steps, "controller", "controller")
    rollback = replay((*stages, "write-fails"), True)
    assert rollback[-1]["outcome"] == "rolled-back"
    retry = replay((*stages, "interrupt", "upgrade-enable-relay", "controller", "controller",
                    "controller", "controller", "controller", *ready_steps, "status-wait"), True)
    assert retry[-1]["outcome"] == "ready"
    return dict(restart=ready, inner_child=child, rollback=rollback, interrupted_retry=retry)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--depth", type=int,
                        help="bound the trace length; by default explore every reachable state")
    args = parser.parse_args()
    if args.depth is not None and args.depth < 1:
        parser.error("--depth needs a positive number of steps")
    old = check(args.depth, False)
    new = check(args.depth, True)
    diagnostic = "restart-registered while an old label is stopping or absent"
    if diagnostic not in old["violations"]:
        parser.error(f"--depth {args.depth} is too small to reach the legacy restart trace; raise or omit it")
    shortest = old["violations"][diagnostic]
    old_replay, fixed_replay = replay(shortest, False), replay(shortest, True)
    assert old_replay[-1]["violations"] == [diagnostic]
    assert fixed_replay[-1]["outcome"] == "waiting-for-exit"
    assert not new["violations"], new["violations"]
    assert set(new["job_states"]) == {job.value for job in Job}
    print(json.dumps({"depth": args.depth, "old": old, "patched": new, "shortest_restart_trace": shortest,
                      "old_replay": old_replay, "patched_replay": fixed_replay,
                      "representative_replays": representative_traces()}, indent=2))


if __name__ == "__main__":
    main()
