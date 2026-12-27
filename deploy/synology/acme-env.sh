# acme agent on Synology DSM: where everything is (sourced by the start script and the window's CGI)
PKG=acmeagent
T="/var/packages/$PKG/target"
V="/var/packages/$PKG/var"
export ACME_AGENT_SYNO=1 ACME_SYNO_PKG="$PKG" ACME_SYNO_VAR="$V"
export ACME_AGENT_ETC="$V/etc" ACME_AGENT_STATE="$V/net" ACME_AGENT_ROOT_STATE="$V/root" ACME_AGENT_RUN="$V/run"
export ACME_AGENT_OPENSSL=/usr/bin/openssl
PY=""
for p in /usr/bin/python3 /usr/local/bin/python3 /var/packages/Python3.9/target/usr/bin/python3 \
         /var/packages/Python3.11/target/usr/bin/python3 /var/packages/py3k/target/usr/local/bin/python3; do
    if [ -x "$p" ]; then PY="$p"; break; fi
done
# an update from acme is kept in $V/lib (the package's own folder is DSM's) - newer than the
# package's when it is there
AGENT="$T/lib/acme_agent.py"
if [ -f "$V/lib/acme_agent.py" ]; then AGENT="$V/lib/acme_agent.py"; fi
