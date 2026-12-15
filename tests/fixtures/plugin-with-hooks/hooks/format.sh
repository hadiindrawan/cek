#!/bin/sh
# Format the file the agent just changed, if a formatter is installed.
command -v prettier >/dev/null 2>&1 && prettier --write "$1" >/dev/null 2>&1
exit 0
