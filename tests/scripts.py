"""Runs the skill's scripts for the harness without starting Python again for each call.

Usage: python3 -E scripts.py SCRIPTS_FOLDER

Each line of the input is a request, { "name", "args", "cwd", "env" }, and is answered with one line,
{ "status", "stdout", "stderr" }. The scripts are loaded once; every request runs in a process
of its own, forked from here, so that no request can see what another one left behind.
"""
import importlib
import json
import os
import sys
import tempfile


def main():
    sys.path[0] = sys.argv[1]
    scripts = {name: importlib.import_module(name) for name in ("assessment", "inventory", "report", "review", "toolchain")}
    for line in sys.stdin:
        request = json.loads(line)
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            child = os.fork()
            if not child:
                nothing = os.open(os.devnull, os.O_RDONLY)
                for source, target in ((nothing, 0), (out.fileno(), 1), (err.fileno(), 2)):
                    os.dup2(source, target)
                os.chdir(request["cwd"])
                os.environ.update(request["env"])
                sys.argv = [f"{request['name']}.py", *request["args"]]
                # Its result or exception ends this process like that of an ordinary script.
                return scripts[request["name"]].main()
            status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
            texts = []
            for file in (out, err):
                file.seek(0)
                texts.append(file.read().decode())
        print(json.dumps({"status": status, "stdout": texts[0], "stderr": texts[1]}), flush=True)


if __name__ == "__main__":
    main()
