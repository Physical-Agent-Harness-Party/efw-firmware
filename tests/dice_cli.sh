#!/bin/sh
# Run on a TLS-enabled DICE image. Pass "enrolled" to require the DICE chain.
set -eu
unset OPENSSL_CONF LD_LIBRARY_PATH
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
cd "$work"

openssl genpkey -algorithm EC -propquery provider=pkcs11 -pkeyopt dice:tls -out key.pem
grep -qx -- '-----BEGIN PKCS#11 PROVIDER URI-----' key.pem
test "$(stat -c %a key.pem)" = 600
openssl pkey -in key.pem -pubout -out key.pub
openssl req -new -x509 -key key.pem -subj /CN=rk3588 -days 365 -out cert.pem
openssl x509 -in cert.pem -noout -pubkey -out self.pub
cmp key.pub self.pub
openssl verify -check_ss_sig -CAfile cert.pem cert.pem
openssl req -new -key key.pem -subj /CN=rk3588 -out request.csr
openssl req -in request.csr -verify -noout
openssl req -in request.csr -noout -pubkey -out request.pub
cmp key.pub request.pub
echo 'PASS self-signed certificate and CSR'

# With zero matches storeutl can leave an existing output file untouched.
: > chain.pem
openssl storeutl -certs -out chain.pem 'pkcs11:token=EFW-DICE;object=tls;type=cert'
if [ "${1:-}" = enrolled ]; then
    /efw/bin/efw-dice-certs tls leaf > expected.pem
    /efw/bin/efw-dice-certs tls intermediates >> expected.pem
    # OpenSSL storeutl appends a count after the PEM blocks.
    sed '${/^Total found: [0-9]*$/d;}' chain.pem > actual.pem
    cmp expected.pem actual.pem
    openssl x509 -in chain.pem -noout -pubkey -out chain.pub
    cmp key.pub chain.pub
    echo 'PASS original DICE chain'
else
    if grep -q 'BEGIN CERTIFICATE' chain.pem || /efw/bin/efw-dice-certs tls evidence > evidence.der; then
        echo 'Unexpected DICE certificate or evidence without enrollment' >&2
        exit 1
    fi
    echo 'PASS TLS signing without a DICE chain'
fi

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out software.pem
grep -qx -- '-----BEGIN PRIVATE KEY-----' software.pem
for opt in dice:unknown group:P-384; do
    if openssl genpkey -algorithm EC -propquery provider=pkcs11 -pkeyopt dice:tls \
        -pkeyopt "$opt" -out invalid.pem; then
        echo "Unexpected acceptance of $opt" >&2
        exit 1
    fi
    test ! -s invalid.pem
done
echo 'PASS software EC generation and rejection of invalid DICE options'
