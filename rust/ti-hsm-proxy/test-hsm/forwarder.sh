#!/bin/sh
# Carries the test HSM's p11-kit socket across the network (TASK-482), in plaintext: p11-kit has
# no TCP transport and its RPC authenticates nobody. servers.md rule 29 allows plaintext inside
# the cluster only where the deployment protects the connection (a NetworkPolicy admitting only
# the sidecars, encryption between nodes, a mesh) and the operator says so: without
# TEST_HSM_PLAINTEXT_ACCEPTED=true this does not start. Test keys only, never production.
#
#   forwarder serve     TCP port TEST_HSM_LISTEN_PORT to the HSM's socket /run/p11/hsm.sock
#   forwarder connect   the socket /run/p11/hsm.sock in a sidecar's pod to TEST_HSM_ADDRESS (host:port)
#
# nodelay on both TCP ends: every PKCS#11 call is a small request and a small answer, which
# Nagle's algorithm with delayed acknowledgements would hold back by tens of milliseconds.
set -eu
socket=/run/p11/hsm.sock
if [ "${TEST_HSM_PLAINTEXT_ACCEPTED:-}" != true ]; then
    echo "forwarder: plaintext refused; set TEST_HSM_PLAINTEXT_ACCEPTED=true once the deployment protects the connection (servers.md rule 29)" >&2
    exit 1
fi
case "${1:-}" in
serve)
    port="${TEST_HSM_LISTEN_PORT:?TEST_HSM_LISTEN_PORT}"
    echo "forwarder: plaintext accepted by the operator; tcp :$port -> unix $socket" >&2
    exec socat -d "TCP-LISTEN:$port,reuseaddr,fork,nodelay" "UNIX-CONNECT:$socket"
    ;;
connect)
    address="${TEST_HSM_ADDRESS:?TEST_HSM_ADDRESS (host:port of the HSM)}"
    echo "forwarder: plaintext accepted by the operator; unix $socket -> tcp $address" >&2
    exec socat -d "UNIX-LISTEN:$socket,fork,unlink-early,mode=0600" "TCP:$address,nodelay"
    ;;
*)
    echo "usage: forwarder serve|connect" >&2
    exit 2
    ;;
esac
