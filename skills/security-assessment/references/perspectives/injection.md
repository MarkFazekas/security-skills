# Perspective: injection, SSRF and files

Input reaches something that interprets it: a database, shell, template, browser, URL client, file system or parser.

For each item, find the values it uses, trace them back to where they enter, and name what stands in between. Data that was stored earlier is still input. An item with only constant values is checked and done.

## By item

- **Database**: values in the query text instead of parameters. Also names of columns, tables and sort orders, which parameters cannot carry; `raw`, `text` and `extra` of an ORM; query objects built from JSON (`{"$gt": ""}`).
- **Shell**: a shell that gets a joined string; without a shell, an argument that starts with `-` or changes what the program does, such as `--output`.
- **Dynamic code and templates**: `eval`, computed imports, a template whose source comes from input. Values passed to a fixed template are a question of HTML escaping instead.
- **HTML**: escaping switched off, HTML built by hand, `javascript:` in links, values inside a script, attribute or URL. Follow stored text to every place that shows it. A sanitiser has to run after the last change.
- **HTTP client**: a host, scheme or path from input. Check redirects, the second DNS lookup after validation, other spellings of internal addresses, and whether the answer is shown. Cloud metadata and internal services are the usual targets.
- **Files**: `..`, absolute paths and symbolic links after joining; the check has to be on the resolved path. Archives that unpack outside the folder; uploads by type, name and the place they are served from.
- **Parsers**: formats that create objects (`pickle`, `yaml.load`, Java and PHP serialisation), XML with external entities, prototype pollution from merged JSON.

An endpoint in this share is a starting point: follow each of its parameters, headers and body fields until it is harmless or reaches one of these.

## Beyond the inventory

- Header, log, e-mail and CSV output that contains input with line breaks or a leading `=`
- LDAP, XPath, search and expression languages
- Helpers of the project that wrap one of the items above: check every caller of the helper
- Open redirects, above all in login flows

## What does not defeat it

A deny list of characters, a check on the client, validation of another copy of the value, or an escape for a different context.

## CWE

CWE-89 SQL, CWE-943 other query languages, CWE-78 command, CWE-88 arguments, CWE-94 code, CWE-1336 template, CWE-79 cross-site scripting, CWE-918 SSRF, CWE-22 path traversal, CWE-434 upload, CWE-502 deserialization, CWE-611 XML external entities, CWE-1321 prototype pollution, CWE-601 open redirect, CWE-113 header, CWE-117 log, CWE-1236 CSV.

Sources: OWASP ASVS 5.0, OWASP API Security Top 10 2023, CWE.
