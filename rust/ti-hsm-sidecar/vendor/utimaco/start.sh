#!/bin/sh
# Starts the simulator on the container's loopback, waits for it, creates the administrator AD
# that the PKCS#11 library logs in by itself when a token is initialised (cs_pkcs11_R3.cfg),
# and runs the command: hsm-provision, then ti-hsm-pkcs11-sidecar, or a suite. With AD, C_InitToken works
# for a caller that knows no CryptoServer administrator, which is how the suites and
# hsm-provision provision their tokens through the same generic path as on SoftHSM2. TEST-ONLY:
# the simulator's default ADMIN key and AD's password protect nothing.
set -eu
ad_password=ad-password-TEST-ONLY
dev=3001@127.0.0.1
cd /opt/utimaco/sim/bin
./bl_sim5 -h -o >/tmp/simulator.log 2>&1 &
tries=0
until /opt/utimaco/bin/csadm Dev=$dev GetState >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -gt 60 ]; then
        echo "the simulator does not answer on $dev" >&2
        cat /tmp/simulator.log >&2
        exit 1
    fi
    sleep 1
done
if ! /opt/utimaco/bin/csadm Dev=$dev ListUser | grep -q '^AD '; then
    /opt/utimaco/bin/csadm Dev=$dev LogonSign=ADMIN,/opt/utimaco/key/ADMIN.key \
        "AddUser=AD,20000000{CXI_GROUP=*},hmacpwd,$ad_password" >/dev/null
fi
touch /tmp/simulator.ready
exec "$@"
