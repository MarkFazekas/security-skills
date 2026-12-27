"""Finds and runs programs that are installed on this machine, and copies files of the assessed repo for them.

The assessed repo must not choose what runs: a program inside it is never started, a program
gets few environment variables, a folder of its own and a time limit, and it works on a copy.
"""
import functools
import os
import shutil
import signal
import subprocess
import tempfile
from collections import namedtuple
from pathlib import Path

import inventory

MAX_FILES = 50_000
MAX_TOTAL_BYTES = 500_000_000
MAX_OUTPUT = 50_000_000
# What a program needs to find its files and the network. Tokens and settings of other tools stay out.
PASSED_ON = ("HOME", "LANG", "LC_ALL", "TMPDIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
             "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR")

Outcome = namedtuple("Outcome", "code stdout stderr problem")


@functools.lru_cache()
def _folders(repo):
    """The folders of PATH that the assessed repo has no hand in."""
    return [folder for folder in dict.fromkeys(os.environ.get("PATH", "").split(os.pathsep))
            if os.path.isabs(folder) and not Path(folder).resolve().is_relative_to(repo)]


@functools.lru_cache()
def find_all(name, repo):
    """The paths of an installed program, in the order of PATH. One that lies in the assessed repo does not count."""
    paths = [shutil.which(name, path=folder) for folder in _folders(repo)]
    return [path for path in paths if path and not Path(path).resolve().is_relative_to(repo)]


def find(name, repo):
    """The first of them, or None."""
    return next(iter(find_all(name, repo)), None)


def environment(repo, **more):
    return {"PATH": os.pathsep.join(_folders(repo)), **{name: os.environ[name] for name in PASSED_ON if name in os.environ}, **more}


def run(command, cwd, env, seconds, pass_fds=()):
    """Runs a program without input. `problem` says why there is no usable result, or is None."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        problem = None
        try:
            process = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       start_new_session=True, pass_fds=pass_fds)
        except OSError as error:
            return Outcome(None, b"", "", f"could not be started ({type(error).__name__})")
        try:
            process.wait(seconds)
        except subprocess.TimeoutExpired:
            problem = f"stopped after {seconds} seconds"
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)  # also what it left running
            except (ProcessLookupError, PermissionError):
                pass
            process.wait()
        out.seek(0)
        err.seek(0)
        stdout = out.read(MAX_OUTPUT + 1)
        if len(stdout) > MAX_OUTPUT:
            problem = problem or f"wrote more than {MAX_OUTPUT // 1_000_000} MB"
        return Outcome(process.returncode, stdout[:MAX_OUTPUT], err.read(20_000).decode("utf-8", "replace"), problem)


def files_of(repo, excluded=()):
    """The files that an assessment looks at, by their path in the repo: not third-party code, build output or links."""
    files = []
    for folder, subfolders, names in os.walk(repo):
        folder = Path(folder)
        subfolders[:] = sorted(
            name for name in subfolders if name != ".git" and not inventory.skip_reason(folder / name)
            and (folder / name).relative_to(repo).as_posix() != inventory.ASSESSMENTS)
        for name in sorted(names):
            path = folder / name
            if path.is_file() and not path.is_symlink():
                files.append(path.relative_to(repo).as_posix())
    return [file for file in files if not any(file == path or file.startswith(path + "/") for path in excluded)]


def copy(repo, files, target, max_bytes):
    """Copies files and returns those that are too large or too many."""
    left_out, total = [], 0
    for number, file in enumerate(files):
        source, place = Path(repo, file), Path(target, file)
        try:
            size = source.stat().st_size
            if size > max_bytes or total + size > MAX_TOTAL_BYTES or number >= MAX_FILES:
                left_out.append(file)
                continue
            place.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, place, follow_symlinks=False)
            total += size
        except OSError:
            left_out.append(file)
    return left_out
