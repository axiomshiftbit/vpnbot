#!/bin/sh
# The privileged test runs with its existing clean environment. Only the wrapper writes the job output.
status=0
"$@" || status=$?
case "$status" in
    75|137|143) printf '%s\n' 'interrupted=true' >> "$GITHUB_OUTPUT" ;;
esac
exit "$status"
