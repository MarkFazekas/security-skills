# Django and Django REST framework

## Who may call it

- Django: every view is public unless something says otherwise. Look for `@login_required`, `@permission_required`, a mixin, or `LoginRequiredMiddleware`.
- `LoginRequiredMixin` and `UserPassesTestMixin` work only to the left of the view class: `class A(LoginRequiredMixin, UpdateView)`.
- REST framework: `DEFAULT_PERMISSION_CLASSES` is `AllowAny` when it is not set. `permission_classes` at a view or `@action` **replaces** the default list.
- `LoginRequiredMiddleware` (Django 5.1 and later) skips REST framework views; they have only their own permissions.
- `has_object_permission` runs only through `get_object()` or `check_object_permissions()`. It does not run for lists, for `create`, or after an own `Order.objects.get(pk=pk)`.
- Ownership belongs into the query: `get_queryset()` that filters by `request.user`, or `get_object_or_404(Order, pk=pk, user=request.user)`.
- `is_authenticated` is a property; the same name without a check of its value proves nothing. `is_staff` opens the administration, it is no role for the application.

## What goes in and out

- **SQL**: `raw`, `extra`, `RawSQL` and `cursor.execute` with text that was put together. Querysets with values are safe.
- **Input as lookup**: `filter(**request.GET.dict())` or `order_by(request.GET["sort"])` lets the caller ask for `user__password__startswith` and read fields one letter at a time. Sound: a fixed list of names.
- **Mass assignment**: `fields = "__all__"` or `exclude` in a `ModelForm` or serializer. `read_only_fields` does nothing for a field that the class declares itself. The owner is set in `perform_create`.
- **HTML**: `mark_safe`, `|safe`, `{% autoescape off %}`, `format_html(f"...")` (the text is already put together). Values in `<script>` need `json_script`; attributes need quotes.
- **Redirects**: `redirect(request.GET["next"])` needs `url_has_allowed_host_and_scheme`.
- **Uploads**: `ImageField` checks the header of a file, and HTML can follow it. Serve uploads from another domain, or as an attachment.

## Requests from other sites

`@csrf_exempt` on a view that uses the session is a finding. For a webhook it is right when the signature is checked. REST framework views are always exempt, and `SessionAuthentication` checks the token itself for logged in users. An own authentication class that reads a cookie does not.

## Settings for production

`DEBUG = True`, a `SECRET_KEY` in the code or as a fallback, `ALLOWED_HOSTS = ["*"]`, `SESSION_COOKIE_SECURE` and `CSRF_COOKIE_SECURE` off, `SECURE_PROXY_SSL_HEADER` without a proxy that overwrites the header. Find the file that production loads first; a `local.py` is no finding.

## Limits and races

- `DATA_UPLOAD_MAX_MEMORY_SIZE` (2.5 MB) does not count files in a form.
- REST framework has no throttling and no pagination unless they are set.
- `obj.balance -= x; obj.save()` loses updates: `F()` with a condition in the update, or `select_for_update()` inside `transaction.atomic()`.
- Work started inside `atomic()` can run before the commit, or although it is rolled back: `transaction.on_commit`.

## Depends on the version

- **5.0** removed `PickleSerializer` for sessions. Before, with signed cookies and a known `SECRET_KEY`, it ran code.
- **6.0** brought `SECURE_CSP`. A missing Content-Security-Policy is hardening advice.
- **6.1** changed the salt of signed cookies; `SIGNED_COOKIE_LEGACY_SALT_FALLBACK = True` accepts the old, ambiguous one.

## Typical false alarms

- A view without a check whose URL is wrapped: `path("x/", login_required(view))`, or an `admin.site.urls`
- `raw("... %s", [x])` and `execute("... %s", [x])` with the values as a second argument
- `mark_safe` on a constant

Sources: Django 6.0 and 6.1 documentation (security, authentication, CSRF, release notes 5.0 to 6.1), Django REST framework documentation (permissions, serializers, settings) and source, version 3.18 (all read December 2026).
