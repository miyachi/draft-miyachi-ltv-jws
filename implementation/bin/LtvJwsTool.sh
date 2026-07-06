#!/bin/sh
# Location: implementation/bin/LtvJwsTool.sh

ROOTDIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
LIBDIR="$ROOTDIR/../lib"

CP="$ROOTDIR:$LIBDIR/ossal-ltvjws-1.0.jar:$LIBDIR/jackson-core-2.21.0.jar:$LIBDIR/jackson-annotations-2.21.jar:$LIBDIR/jackson-databind-2.21.0.jar"

# Use JAVA from the environment when supplied by Makefile or the caller.
JAVA_CMD=${JAVA:-java}

"$JAVA_CMD" -Dfile.encoding=UTF-8 -cp "$CP" LtvJwsTool "$@"
CODE=$?

if [ "$CODE" -ne 0 ]; then
    echo "ERROR $CODE"
fi

exit "$CODE"
