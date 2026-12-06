#!/bin/sh
set -eu
umask 077

case "${1-}" in
    /tmp|/var/tmp|/dev/shm) ;;
    *) echo 'Select a disposable scratch parent: /tmp, /var/tmp or /dev/shm.' >&2; exit 2 ;;
esac
test "$#" -eq 1
scratch=$(mktemp -d "$1/mastra-n8n-forward-proof.XXXXXX")
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=n8n disposable fixture CA' \
    -keyout "$scratch/fixture-ca.key" -out "$scratch/n8n-ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=n8n-fixture.invalid' \
    -keyout "$scratch/native.key" -out "$scratch/fixture.csr" >/dev/null 2>&1
printf '%s\n' 'subjectAltName=DNS:n8n-fixture.invalid,DNS:n8n.adilzuberi.com' 'extendedKeyUsage=serverAuth' > "$scratch/extensions"
openssl x509 -req -in "$scratch/fixture.csr" -CA "$scratch/n8n-ca.pem" -CAkey "$scratch/fixture-ca.key" \
    -CAcreateserial -days 1 -extfile "$scratch/extensions" -out "$scratch/native.crt" >/dev/null 2>&1
rm "$scratch/fixture-ca.key" "$scratch/fixture.csr" "$scratch/extensions" "$scratch/n8n-ca.srl"
printf '%s\n' "$scratch"
