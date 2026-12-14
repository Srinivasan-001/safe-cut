#!/bin/sh
# Stop the SAFE-CUT processes started by start_all.sh.
case "$0" in */*) cd "${0%/*}" || exit 1 ;; esac
if ./sc_ctl status > /dev/null 2>&1; then
    ./sc_ctl stop > /dev/null
    echo "SAFE-CUT stopped (sc_launchd)"
    exit 0
fi
if [ -f run.pids ]; then
    kill $(cat run.pids) 2>/dev/null
    rm -f run.pids
fi
echo "SAFE-CUT stopped"
