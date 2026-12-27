# FastAPI and Starlette

## Who may call it

- A route is protected only by what its own chain holds: `Depends` or `Security` in the signature, `dependencies=[...]` at the route, the `APIRouter`, `include_router(...)` or `FastAPI(...)`. Follow the route up through every router. A new route without the dependency of its neighbours is the finding.
- Dependencies of the app do **not** reach mounted apps (`app.mount(...)`, `StaticFiles`) or `/docs`, `/redoc` and `/openapi.json`.
- `HTTPBearer(auto_error=False)`, `OAuth2PasswordBearer(auto_error=False)` and `Optional[User]` give `None` to an anonymous caller. Look for the line that refuses `None`.
- `OAuth2PasswordBearer` only takes the token out of the header. It checks nothing.
- A dependency that returns `False` or an error object lets the request through; it has to raise.
- `Security(..., scopes=[...])` works only when the dependency compares `SecurityScopes`.
- The first matching route wins: `/users/{id}` before `/users/me` takes both.
- WebSockets: `CORSMiddleware` does not cover them, and browsers send cookies along. With cookie login, check `Origin`.

## What goes in and out

- **Mass assignment**: `Model(**body.model_dump())`, or a loop with `setattr`, when the body model holds `role`, `owner_id` or `price`. Sound: a separate input model, and the owner from the session. Extra fields are ignored by default, so they only matter with `extra="allow"` or a `dict` body.
- **Too much data out**: `response_model` or the return type filters the answer. Returning a `Response` or `JSONResponse` directly skips that, and so does a type such as `dict` or `Any`.
- `HTMLResponse(f"...")` escapes nothing. `Jinja2Templates` escapes in files that end in `.html`, `.htm` and `.xml`, and not in others.
- `FileResponse(path)` checks nothing: see the path rules in [python.md](python.md).
- `request.base_url` and `request.url_for` follow the `Host` header. For links in e-mails, use a fixed address or `TrustedHostMiddleware`.

## Browsers

- `allow_origins=["*"]` with `allow_credentials=True`: the documentation says that this is not possible, and the code answers with the origin of the caller, so every site may read answers with cookies. A wide `allow_origin_regex` does the same.
- Cookie login has no protection against cross-site requests of its own. `SameSite=Lax` covers `POST` from other sites, not from other subdomains.

## Limits

- There is no limit on the size of a body unless something sets one. `RequestBodyLimitMiddleware` (Starlette 1.6 and later) or a proxy does. `UploadFile` goes to disk without a limit of its own; form fields are limited to 1 MB and 1,000 parts.
- `async def` with a blocking call (`requests`, a synchronous driver, a slow regex) stops the whole worker. `def` handlers share a pool of about 40 threads.
- `limit: int = 100` needs `Query(le=...)`.
- `BackgroundTasks` run after the answer in the same process: a failure is only a log line, and a restart loses the work.

## Depends on the version

- **0.132.0** (February 2026): a JSON body needs a JSON `Content-Type`, unless `strict_content_type=False`. Before, any site could send JSON to a service on `localhost` without a preflight.
- **Uvicorn** trusts `X-Forwarded-For` only from `127.0.0.1` and `::1`. With `--forwarded-allow-ips '*'`, the caller chooses `request.client.host`, and with it the key of a rate limit.

## Typical false alarms

- "No check in the handler", when the router or `include_router` holds it
- "Path parameter not validated", when its type is `int`, `UUID` or an `Enum`
- Public documentation of an API that is public anyway. For an internal API it is at most low
- Missing CSRF tokens in an API that takes only an `Authorization` header

Sources: FastAPI 0.169 documentation and release notes, Starlette 1.11 documentation and source (CORS, templating, body limit), Uvicorn settings (all read December 2026).
