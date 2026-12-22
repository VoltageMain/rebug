#!/bin/sh
set -e
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
JAVAC=$(command -v javac || true)
if [ -n "${JAVA_HOME:-}" ]; then
  JDK="$JAVA_HOME"
elif [ -n "$JAVAC" ]; then
  JDK=$(dirname "$(dirname "$(readlink -f "$JAVAC")")")
else
  echo "JDK not found (set JAVA_HOME)" >&2
  exit 1
fi
gcc -shared -fPIC -O2 -I"$JDK/include" -I"$JDK/include/linux" -o "$DIR/librebug_agent.so" "$DIR/rebug_agent.c"
echo "built $DIR/librebug_agent.so"
