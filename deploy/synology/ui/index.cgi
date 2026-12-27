#!/bin/sh
# the acme agent window in DSM: run by DSM's web server as the package's account
. "/var/packages/acmeagent/target/acme-env.sh"
if [ -z "$PY" ]; then
    printf 'Status: 500 Error\r\nContent-Type: text/plain\r\n\r\nacme agent needs Python 3 (DSM 7: /usr/bin/python3)\n'
    exit 0
fi
exec "$PY" -I "$AGENT" syno cgi
