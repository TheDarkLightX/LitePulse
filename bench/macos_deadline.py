"""Stop a qualification command at the shared cutoff before native cleanup."""

import argparse
import os
import signal
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deadline", type=int, help="cutoff in Unix seconds")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.command:
        parser.error("a command is required")
    remaining = args.deadline - time.time()
    if remaining > 0:
        deadline = time.monotonic() + remaining
        child = subprocess.Popen(args.command, start_new_session=True)
        try:
            status = child.wait(timeout=max(0, deadline - time.monotonic()))
            return status if status >= 0 else 128 - status
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.poll()
    print("BLOCKED: qualification deadline reached", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
