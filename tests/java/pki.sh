#!/bin/sh
# Test PKI for the x509.chain_signature cases of Suite.java, made with keytool (Java 15+).
#   pki.sh <dir>
#
# One trust anchor (P-256, self-signed with SHA-256: the anchor is never checked) and leaf
# certificates for localhost signed by it with different digests:
#   leaf384.p12 / leaf384.pem   SHA384withECDSA   (allowed by the test policies)
#   leaf256.p12 / leaf256.pem   SHA256withECDSA   (refused by `strict`, reported by `audit`)
# Every leaf key is P-256, so a TLS 1.3 handshake signs with ecdsa_secp256r1_sha256: SHA-256
# in the handshake must keep working while SHA-256 in the chain is refused.
# Three tiers under the same anchor, leaf always signed SHA-384 by the intermediate:
#   inter256.pem (signed SHA-256 by the anchor) + leaf-inter256.pem   refused at the intermediate
#   inter384.pem (signed SHA-384 by the anchor) + leaf-inter384.pem   allowed
# RSASSA-PSS: pss-leaf.pem, signed by rsa-root.pem (RSA 3072) with keytool's default PSS
# parameters for that key size, so the digest is only in the parameters.
# An Ed25519 anchor and leaf (no digest: exempt from the rule): ed-root.pem / ed-leaf.pem.
# trust.p12 holds the P-256 anchor. Every store uses the password "changeit".
set -eu
d=$1
rm -rf "$d" && mkdir -p "$d" && cd "$d"
kt() { keytool -storetype PKCS12 -storepass changeit -keypass changeit -noprompt "$@"; }

kt -genkeypair -keystore root.p12 -alias root -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
  -dname CN=lexcipher-test-root -ext bc:c -validity 30
kt -exportcert -keystore root.p12 -alias root -rfc -file root.pem
kt -importcert -keystore trust.p12 -alias root -file root.pem

for md in 256 384; do
  kt -genkeypair -keystore "leaf$md.p12" -alias leaf -keyalg EC -groupname secp256r1 -dname CN=localhost -validity 30
  kt -certreq -keystore "leaf$md.p12" -alias leaf -file "leaf$md.csr"
  kt -gencert -keystore root.p12 -alias root -sigalg "SHA${md}withECDSA" -infile "leaf$md.csr" -outfile "leaf$md.pem" \
    -rfc -validity 30 -ext san=dns:localhost,ip:127.0.0.1 -ext eku=serverAuth
  kt -importcert -keystore "leaf$md.p12" -alias root -file root.pem
  cat "leaf$md.pem" root.pem > "chain$md.pem"
  kt -importcert -keystore "leaf$md.p12" -alias leaf -file "chain$md.pem"
done

for md in 256 384; do
  kt -genkeypair -keystore "inter$md.p12" -alias inter -keyalg EC -groupname secp256r1 -dname "CN=lexcipher-test-inter$md" -validity 30
  kt -certreq -keystore "inter$md.p12" -alias inter -file "inter$md.csr"
  kt -gencert -keystore root.p12 -alias root -sigalg "SHA${md}withECDSA" -infile "inter$md.csr" -outfile "inter$md.pem" \
    -rfc -validity 30 -ext bc:c
  kt -importcert -keystore "inter$md.p12" -alias root -file root.pem
  cat "inter$md.pem" root.pem > "ichain$md.pem"
  kt -importcert -keystore "inter$md.p12" -alias inter -file "ichain$md.pem"
  kt -genkeypair -keystore "leaf-inter$md.p12" -alias leaf -keyalg EC -groupname secp256r1 -dname CN=leaf-under-inter -validity 30
  kt -certreq -keystore "leaf-inter$md.p12" -alias leaf -file "leaf-inter$md.csr"
  kt -gencert -keystore "inter$md.p12" -alias inter -sigalg SHA384withECDSA -infile "leaf-inter$md.csr" \
    -outfile "leaf-inter$md.pem" -rfc -validity 30
done

kt -genkeypair -keystore rsa.p12 -alias root -keyalg RSA -keysize 3072 -sigalg SHA384withRSA \
  -dname CN=lexcipher-test-rsa-root -ext bc:c -validity 30
kt -exportcert -keystore rsa.p12 -alias root -rfc -file rsa-root.pem
kt -genkeypair -keystore rsa.p12 -alias pss -keyalg EC -groupname secp256r1 -dname CN=pss-leaf -validity 30
kt -certreq -keystore rsa.p12 -alias pss -file pss-leaf.csr
kt -gencert -keystore rsa.p12 -alias root -sigalg RSASSA-PSS -infile pss-leaf.csr -outfile pss-leaf.pem -rfc -validity 30
# RSA server certificate for TLS 1.2 key-exchange probes (DheProbe): rsaleaf.p12 / rsatrust.p12.
kt -importcert -keystore rsatrust.p12 -alias root -file rsa-root.pem
kt -genkeypair -keystore rsaleaf.p12 -alias leaf -keyalg RSA -keysize 3072 -dname CN=localhost -validity 30
kt -certreq -keystore rsaleaf.p12 -alias leaf -file rsaleaf.csr
kt -gencert -keystore rsa.p12 -alias root -sigalg SHA384withRSA -infile rsaleaf.csr -outfile rsaleaf.pem \
  -rfc -validity 30 -ext san=dns:localhost,ip:127.0.0.1 -ext eku=serverAuth
kt -importcert -keystore rsaleaf.p12 -alias root -file rsa-root.pem
cat rsaleaf.pem rsa-root.pem > rsachain.pem
kt -importcert -keystore rsaleaf.p12 -alias leaf -file rsachain.pem

kt -genkeypair -keystore ed.p12 -alias root -keyalg Ed25519 -dname CN=lexcipher-test-ed-root -ext bc:c -validity 30
kt -exportcert -keystore ed.p12 -alias root -rfc -file ed-root.pem
kt -genkeypair -keystore ed.p12 -alias leaf -keyalg Ed25519 -dname CN=ed-leaf -validity 30
kt -certreq -keystore ed.p12 -alias leaf -file ed-leaf.csr
kt -gencert -keystore ed.p12 -alias root -infile ed-leaf.csr -outfile ed-leaf.pem -rfc -validity 30
rm -f ./*.csr
