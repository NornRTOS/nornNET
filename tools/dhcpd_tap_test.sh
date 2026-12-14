#!/bin/bash
# The DHCP server and the catch-all DNS against the Linux kernel: test/test_dhcpd_tap serves
# on the TAP (nn0, see tap_setup.sh) while busybox's DHCP client on the Linux side of it
# asks for an address and dig asks the DNS. The client needs root (raw sockets on port 68),
# so the script asks for sudo once; the server and dig run as the user.
#
#   sudo tools/tap_setup.sh        once
#   tools/dhcpd_tap_test.sh        the test, about 25 s; RESULT test_dhcpd_tap PASS at the end
set -u
cd "$(dirname "$0")/.."
TAP=${NN_TAP:-nn0}
if ! ip link show "$TAP" >/dev/null 2>&1; then
    echo "no $TAP: run sudo tools/tap_setup.sh first"; exit 1
fi
if ! command -v busybox >/dev/null; then echo "busybox missing (sudo apt install busybox)"; exit 1; fi
make -s build/test_dhcpd_tap || exit 1
LOG=build/test_dhcpd_tap.log
NN_DHCPD_TAP_SECS=25 ./build/test_dhcpd_tap > "$LOG" 2>&1 &
SERVER=$!
sleep 2
echo "== dig @10.0.77.2 example.com (should answer 10.0.77.2)"
dig +short +time=2 +tries=1 @10.0.77.2 example.com A || true
echo "== udhcpc on $TAP (sudo): expects an offer and an ack from 10.0.77.2"
# -n: exit when no lease; -q: quit after obtaining one; -f: foreground; -s: a script that
# only prints, so the Linux interface is left as it is.
PRINT=$(mktemp)
cat > "$PRINT" <<'EOF'
#!/bin/sh
echo "udhcpc: $1 ip=${ip:-} server=${serverid:-} mask=${subnet:-} router=${router:-} dns=${dns:-} lease=${lease:-}"
EOF
chmod +x "$PRINT"
sudo busybox udhcpc -i "$TAP" -n -q -f -t 5 -T 2 -s "$PRINT" 2>&1 | grep -v '^$'
rm -f "$PRINT"
echo "== waiting for the server's verdict"
wait $SERVER
cat "$LOG"
grep -q 'RESULT test_dhcpd_tap PASS' "$LOG"
