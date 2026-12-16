#!/bin/sh
# Runs inside the detonator container as the unprivileged "victim" user.
# The sample is started exactly once, under strace, and killed when the timeout expires.
set -u
T="${DETONATE_TIMEOUT:-120}"
mkdir -p /tmp/run
cp /sample/sample.bin /tmp/run/update
chmod 700 /tmp/run/update
echo "[detonate] starting sample, timeout ${T}s"
timeout -s KILL "$T" strace -f -tt -s 512 -o /out/strace.log \
  -e trace=process,network,file /tmp/run/update
echo "[detonate] sample exited with $?"
ps -eo pid,ppid,user,args > /out/ps_after.txt 2>/dev/null || true
