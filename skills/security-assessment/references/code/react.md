# React

React escapes text and attributes. These ways lead around it:

- `dangerouslySetInnerHTML`, `ref.current.innerHTML`, `srcDoc`, and libraries that take HTML. Sound: DOMPurify or a similar sanitiser as the last step, on the value that is shown. Cleaning before a Markdown step is undone by it.
- `react-markdown` drops raw HTML unless `rehype-raw` is added; then `rehype-sanitize` has to come after it.
- `{...props}` or `createElement(type, props)` with an object from outside: it can hold `dangerouslySetInnerHTML`, or a type such as `iframe`.
- Addresses from others in `href`, `src`, `formAction` or `window.location`: see the version below. React does not look at `window.location = x`, `window.open(x)` and `router.push(x)`.
- State of the server in the page: `<script>window.__STATE__ = ${JSON.stringify(state)}</script>` ends at a `</script>` in the data. Escape `<` as `\u003c`.
- Text in `<style>` or a style library that is put together from input.

## What a component cannot protect

- Hiding a button, a route or a page is no access check. The finding is the endpoint without a check, at its place on the server.
- Everything in the bundle is public: keys in `VITE_*`, `REACT_APP_*`, `NEXT_PUBLIC_*`, and source maps.
- `window.addEventListener('message', ...)` without a comparison of `event.origin`; `postMessage(data, '*')` with private data.

## Tokens and data in the browser

Any script on the page reads `localStorage`. A session token there is worth a finding of its own when a way to run a script exists, or as hardening advice without one. Personal data in `localStorage`, persisted query caches or a service worker stays after the logout.

## Depends on the version

- **javascript: addresses**: React 19 replaces them in `href`, `src`, `action` and similar with a script that only throws. React 18 and earlier run them and warn during development. The place still matters in 19 for `data:` in frames and for phishing links.
- **Server Functions** (React 19): arguments come from the caller, and each function is an endpoint. See [nextjs.md](nextjs.md).

## Typical false alarms

- `{value}` in JSX with any text, and `title={value}` or other ordinary attributes
- `target="_blank"` without `rel="noopener"`: current browsers act as if it were there
- `dangerouslySetInnerHTML` with a constant, or with the output of a highlighter that escapes its input
- `key={Math.random()}`

Sources: react.dev reference (common components, `use server`), source of React 19.0 (`sanitizeURL`), all read December 2026.
