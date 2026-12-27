# Python

Read the pinned versions first: several defaults below changed.

| Weak pattern | Sound control | No control |
|---|---|---|
| `subprocess.run(f"... {x}", shell=True)`, `os.system` | A list of arguments without a shell; `--` before a value that could start with `-` | `shlex.quote` on Windows; a filter for `;` |
| `execute(f"... {x}")`, `.format`, `%`, SQLAlchemy `text(f"...")`, `literal_column(x)` | Bound parameters; for names of columns and sort orders, a dictionary from input to fixed names | An ORM as such: raw text inside it is raw |
| `Path(base) / name`, `os.path.join(base, name)`: an absolute `name` replaces `base` | `p = (base / name).resolve()`, then `p.is_relative_to(base.resolve())` | `is_relative_to` before `resolve()`: it compares text and lets `..` pass; `startswith` without a trailing separator |
| `pickle`, `marshal`, `shelve`, `joblib`, `dill`, `yaml.load(x, Loader=yaml.Loader)` or `yaml.unsafe_load` | JSON; `yaml.safe_load` | A check after loading: the code has already run |
| `eval`, `exec`, `getattr(module, x)()` | A dictionary of allowed functions; `ast.literal_eval` for short literals | `eval(x, {"__builtins__": {}})` |
| `requests.get(user_url)` | An allowlist of hosts; or check every resolved address with `ipaddress` (`is_global`), connect to that address, and check again for each redirect | A check of the host name alone; `urllib` also opens `file:` |
| `random`, `uuid1`, time for tokens | `secrets` | |
| `token == expected` | `hmac.compare_digest` | |
| `tempfile.mktemp` | `NamedTemporaryFile`, `mkstemp` | |
| `assert user.is_admin` | `if` and `raise`: `python -O` removes asserts | |
| `except Exception: pass` around a check | Fail closed | A log line |
| `verify=False`, `ssl._create_unverified_context()` | The default, or an own CA | |

## JWT with PyJWT

`decode` has to get the key and a fixed `algorithms` list. `options={"verify_signature": False}` or `get_unverified_header` is a finding when a decision follows from it. `aud` and `iss` count only when `audience=` and `issuer=` are passed; `options={"require": ["exp"]}` refuses tokens without an end.

## Limits

- `requests` and `urllib` have no timeout unless one is given. `httpx` has 5 seconds.
- `re` has no timeout. An `async` handler that runs a slow regex, a parser or a blocking call stops all requests of that worker.
- `zipfile`, `tarfile`, `gzip`, Pillow: the size after unpacking needs a limit of its own.

## Depends on the version

- **tarfile**: `extractall` leaves the folder through `..`, links and absolute names until 3.13, unless `filter="data"` is given. From 3.14 on that filter is the default; `filter="fully_trusted"` turns it off.
- **PyYAML**: from 6.0 on, `yaml.load(x)` without a `Loader` is an error. Before, it only warned.
- **XML**: the parsers of the standard library load no external entities. Entity bombs depend on Expat: 2.7.2 and later limits them (`pyexpat.EXPAT_VERSION`). `lxml` resolves external entities by default before 5.0, and in `iterparse` before 6.1.0; `resolve_entities=False` and `no_network=True` settle it.
- **Regex**: possessive quantifiers and atomic groups exist from 3.11 on.

## Typical false alarms

- `subprocess.run([...])` with a fixed program and input as a separate argument that cannot be read as an option
- `random` for jitter, samples or tests; MD5 with `usedforsecurity=False` or for a cache key
- `zipfile.extractall`: it removes `..` and absolute paths itself. Size and overwriting are still questions
- `text("... :id")` with bound values; f-strings that insert only constants of the code
- `pickle` of data that only the same process writes and that nobody else can change. Redis or a queue is not that

Sources: Python 3.14 documentation (subprocess, tarfile, zipfile, pathlib, xml), PyYAML 6.0 source, lxml changelog, PyJWT 2.15 usage guide (all read December 2026).
