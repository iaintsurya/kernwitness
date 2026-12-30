#!/bin/sh
# root opens the script, then drops to nobody with no capabilities before running it
[ "$(id -u)" = 0 ] || exit 2
exec setpriv --reuid=65534 --regid=65534 --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs \
  python3 -I - packet_socket < "$(dirname "$0")/probe.py"
