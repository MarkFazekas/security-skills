#!/bin/sh
# Formats the file that Claude just changed, with the rules of the theme.
cd "$CLAUDE_PROJECT_DIR" || exit 0

# The hook gets a JSON object on its input.
file=$(node -e '
  let text = ""
  process.stdin.on("data", part => (text += part))
  process.stdin.on("end", () => process.stdout.write(JSON.parse(text).tool_input?.file_path ?? ""))
')

case "$file" in
  "$CLAUDE_PROJECT_DIR"/src/*.js | "$CLAUDE_PROJECT_DIR"/src/*.css) ;;
  *) exit 0 ;;
esac

# The formatter comes with "npm install", in the version that package.json names.
formatter=node_modules/.bin/prettier
if [ ! -x "$formatter" ]; then
  echo "Run npm install to get the formatter" >&2
  exit 0
fi

"$formatter" --write "$file" >/dev/null 2>&1
exit 0
