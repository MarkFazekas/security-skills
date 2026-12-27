# Flask

## Who may call it

- `@app.route` has to stand on top. A decorator above it, such as `@login_required` before `@app.route`, protects a function that the router never calls.
- `@blueprint.before_request` covers only that blueprint. A hook blocks only when it returns a response or aborts; one that sets `g.user = None` and returns nothing lets everybody pass.
- Flask has no login, permissions or CSRF protection. Find the extension, and where it is set up: `CSRFProtect(app)` that is never called does nothing. `@csrf.exempt` on a view with a session is a finding.
- Extensions bring routes: administration, debug toolbars, API documentation.

## Session

The session cookie is signed and not encrypted: users can read it. No secrets, codes or answers belong in there. With a known `SECRET_KEY` anyone makes a session for any user, so a key in the code or a fallback such as `os.getenv("SECRET_KEY", "dev")` is serious. There is no way to end a single session on the server. `SESSION_COOKIE_SECURE` is off and `SESSION_COOKIE_SAMESITE` is not set unless the application does it.

## What goes in and out

- **Templates**: `render_template_string(f"...{x}")` and `Template(x)` run what is in `x` on the server. With `render_template_string("{{ x }}", x=x)` it is only a value.
- **HTML**: files that end in `.html`, `.htm`, `.xml`, `.xhtml` or `.svg` are escaped, others such as `.txt` or `.j2` are not. `Markup(x)`, `|safe` and a view that returns `f"<p>{x}"` escape nothing. Attributes need quotes.
- **Files**: `send_from_directory(folder, name)` stays in the folder. `send_file(path)` and `open(path)` with input do not. `secure_filename` cleans a name; it does not decide whose file it is.
- **Uploads**: serve them as an attachment or from another domain.
- `request.get_json(force=True)` accepts any `Content-Type`, so another site can send it without a preflight.
- `redirect(request.args["next"])` goes anywhere.

## Settings

- `app.run(debug=True)` or `FLASK_DEBUG=1` in production gives a console that runs code. Look at what the container really starts.
- Flask-CORS with `supports_credentials=True` and the default origins answers every origin with credentials.
- `ProxyFix(app, x_for=n)`: with more than the real number of proxies, the caller chooses `remote_addr`. Reading `X-Forwarded-For` by hand has the same effect.

## Limits

`MAX_CONTENT_LENGTH` is not set by default, so the size of a body is not limited by Flask. Rate limits need an extension or a proxy; with the storage in memory, each worker counts for itself.

## Depends on the version

- **3.1** (November 2024): `MAX_FORM_MEMORY_SIZE` (500 kB for a field) and `MAX_FORM_PARTS` (1,000), `SECRET_KEY_FALLBACKS`, and `TRUSTED_HOSTS`. From then on, `SERVER_NAME` no longer restricts the host of a request, so links made with `url_for(..., _external=True)` can follow a forged `Host` header.

## Typical false alarms

- `debug=True` below `if __name__ == "__main__":` when production starts Gunicorn or another server
- `render_template_string` with a constant template
- Missing `Secure` cookies when a proxy setting or a production configuration sets them

Sources: Flask 3.1 documentation (security, configuration, templating) and changelog, Werkzeug 3.1 changelog and source, Flask-CORS source (all read December 2026).
