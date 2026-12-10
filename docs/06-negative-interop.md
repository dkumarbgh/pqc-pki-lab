# Step 6: Negative and interop tests

Personal lab project. Nothing here is production. Throwaway keys, localhost only, plus read-only handshakes with two public websites.

## Goal

Steps 2 to 5 proved the happy paths and a few failures. This step tries to break things on purpose, the way a test team would before a PQC rollout:

- **Part A, bad certificates:** wrong hostname, expired cert, unknown CA, wrong EKU, pathlen violation. Each must be rejected with the *right* error, not just "some error".
- **Part B, protocol mismatches:** a TLS 1.2 client against ML-DSA and dual-cert servers, and a client that guesses the wrong key share (HelloRetryRequest).
- **Part C, a second TLS stack:** a real Java (JSSE, OpenJDK 25) client instead of OpenSSL pretending with `-sigalgs`.
- **Part D, public interop:** OpenSSL 3.5.5 against public sites that run a different TLS implementation.

Failures already covered earlier, not repeated: no shared group, alert 40 (step 2); missing intermediate, error 20 (step 3); no client cert, alert 116 (step 3); PQC-capable client without the PQ root, no fallback (step 4 client E); composite tamper and no provider (step 5).

## Flow (for the diagram)

```
 REUSED FROM EARLIER STEPS                    NEW IN STEP 6 (signed by the step 3 intermediate unless noted)
  PQC Lab Root CA (ML-DSA-65)                  expired.crt   CN=localhost, valid Jan 2025 only
   └─ PQC Lab Intermediate CA (pathlen:0)      rogue.crt     CN=localhost, self-signed (unknown CA)
       ├─ server.crt  localhost, serverAuth    subca.crt     "PQC Lab Sub CA", CA:TRUE  ← breaks pathlen:0
       └─ client.crt  lab-client, clientAuth    └─ deep.crt  CN=localhost
  Classic Lab Root → Intermediate → rsa-server.crt (RSA-3072, step 4)

 PART A  openssl verify (and two s_client checks)
  A1 server.crt, name wrong.example   ──► error 62 hostname mismatch
  A2 server.crt, IP 127.0.0.1         ──► OK (IP SAN)
  A3 expired.crt                      ──► error 10 certificate has expired
  A4 rogue.crt                        ──► error 18 self-signed certificate
  A5 client.crt used as a server      ──► error 26 unsuitable certificate purpose
  A6 deep.crt via subca               ──► error 25 at depth 2 (the pathlen:0 intermediate)

 SERVERS (s_server)
  :4447  ML-DSA cert, TLS 1.3 only, group X25519MLKEM768 only            (PQ-only)
  :4448  expired ML-DSA cert, TLS 1.3, X25519MLKEM768
  :4449  dual cert ML-DSA + RSA, TLS 1.2 + 1.3, X25519MLKEM768 + X25519   (migration server)
  :4450  ML-DSA cert only, TLS 1.2 + 1.3, X25519MLKEM768 + X25519

 CLIENTS
  OpenSSL 3.5.5 TLS 1.2   ──► :4449  RSA chain, X25519 (no PQ at all)            ✔
  OpenSSL 3.5.5 TLS 1.2   ──► :4450  no usable cert in TLS 1.2 → alert 40        ✘ expected
  OpenSSL key share X25519──► :4447  HelloRetryRequest → 2nd ClientHello hybrid  ✔ (extra round trip)
  Java 25 (JSSE)          ──► :4449  RSA chain, TLS 1.3                          ✔
  Java 25 (JSSE)          ──► :4450  no ML-DSA in JSSE → handshake_failure       ✘ expected
  Java 25 (JSSE)          ──► :4447  no ML-DSA (and no hybrid group) → handshake_failure ✘ expected
  OpenSSL 3.5.5           ──► www.cloudflare.com / www.google.com : X25519MLKEM768, classical cert ✔
```

## Commands (one at a time)

### Setup

```
mkdir -p ~/pqc-pki-lab/step6
cd ~/pqc-pki-lab/step6
cp ../step3/ext.cnf ../step3/root.crt ../step3/int.crt ../step3/int.key ../step3/server.crt ../step3/server.key ../step3/client.crt .
cp ../step4/rsa-root.crt ../step4/rsa-int.crt ../step4/rsa-server.crt ../step4/rsa-server.key ../step4/both-roots.crt .
printf '[sub_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n' >> ext.cnf
```
The `printf` adds one profile, `sub_ca`: a CA certificate. Our intermediate has `pathlen:0`, which means "I may sign only end-entity certs, no more CAs", so any cert made with this profile under it breaks that rule.

### Part A: bad certificates

A1, wrong hostname. The cert says `localhost`; we ask for `wrong.example`:
```
openssl verify -CAfile root.crt -untrusted int.crt -verify_hostname wrong.example server.crt
```
A2, IP address. The cert also has `IP:127.0.0.1` in its SAN:
```
openssl verify -CAfile root.crt -untrusted int.crt -verify_ip 127.0.0.1 server.crt
```
A3, expired. `-not_before/-not_after` (OpenSSL 3.4+) set exact dates in the past:
```
openssl genpkey -algorithm ML-DSA-65 -out expired.key
openssl req -new -key expired.key -subj "/CN=localhost" -out expired.csr
openssl x509 -req -in expired.csr -CA int.crt -CAkey int.key -CAcreateserial -not_before 20250101000000Z -not_after 20250201000000Z -extfile ext.cnf -extensions server -out expired.crt
openssl x509 -in expired.crt -noout -dates
openssl verify -CAfile root.crt -untrusted int.crt expired.crt
```
A4, unknown CA. A self-signed cert for `localhost`, as an attacker or a misconfigured server would present:
```
openssl genpkey -algorithm ML-DSA-65 -out rogue.key
openssl req -x509 -key rogue.key -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -days 90 -out rogue.crt
openssl verify -CAfile root.crt rogue.crt
```
A5, wrong EKU. `client.crt` is valid and chains to our root, but its Extended Key Usage is `clientAuth` only. `-purpose sslserver` asks "may this be a TLS server cert?":
```
openssl verify -CAfile root.crt -untrusted int.crt -purpose sslserver client.crt
```
A6, pathlen violation. The intermediate signs a sub-CA (which it must not), and the sub-CA signs a leaf:
```
openssl genpkey -algorithm ML-DSA-65 -out subca.key
openssl req -new -key subca.key -subj "/CN=PQC Lab Sub CA" -out subca.csr
openssl x509 -req -in subca.csr -CA int.crt -CAkey int.key -CAcreateserial -days 365 -extfile ext.cnf -extensions sub_ca -out subca.crt
openssl genpkey -algorithm ML-DSA-65 -out deep.key
openssl req -new -key deep.key -subj "/CN=localhost" -out deep.csr
openssl x509 -req -in deep.csr -CA subca.crt -CAkey subca.key -CAcreateserial -days 90 -extfile ext.cnf -extensions server -out deep.crt
cat int.crt subca.crt > int-subca.crt
openssl verify -CAfile root.crt -untrusted int-subca.crt deep.crt
```
Note that `openssl x509` issued the sub-CA without complaint. The signing tool does not enforce pathlen; only the verifier does.

Depths count from the leaf: deep.crt is 0, subca.crt 1, int.crt 2, root.crt 3. OpenSSL reports error 25 at depth 2, on the intermediate, because that is the cert whose `pathlen:0` constraint is exceeded.

### Start the four servers

```
openssl s_server -accept 4447 -cert server.crt -key server.key -cert_chain int.crt -tls1_3 -groups X25519MLKEM768 -www > s4447.log 2>&1 &
openssl s_server -accept 4448 -cert expired.crt -key expired.key -cert_chain int.crt -tls1_3 -groups X25519MLKEM768 -www > s4448.log 2>&1 &
openssl s_server -accept 4449 -cert server.crt -key server.key -cert_chain int.crt -dcert rsa-server.crt -dkey rsa-server.key -dcert_chain rsa-int.crt -groups X25519MLKEM768:X25519 -www > s4449.log 2>&1 &
openssl s_server -accept 4450 -cert server.crt -key server.key -cert_chain int.crt -groups X25519MLKEM768:X25519 -www > s4450.log 2>&1 &
```
4449 and 4450 have no `-tls1_3`, so they also accept TLS 1.2.

### Part A over TLS: what a client sees

```
openssl s_client -connect localhost:4447 -CAfile root.crt -verify_hostname wrong.example -verify_return_error -brief < /dev/null
openssl s_client -connect localhost:4448 -CAfile root.crt -verify_hostname localhost -verify_return_error -brief < /dev/null
openssl s_client -connect localhost:4448 -CAfile root.crt -verify_hostname localhost -brief < /dev/null
```
The third command drops `-verify_return_error`. s_client then reports the error *and connects anyway*. Lesson: the server does not stop a bad cert; the client's settings decide.

### Part B: protocol mismatches

B1, TLS 1.2 client against the dual-cert server:
```
openssl s_client -connect localhost:4449 -CAfile both-roots.crt -verify_hostname localhost -tls1_2 < /dev/null 2>&1 | grep -E "i:|Temp Key|Protocol|return code"
```
B2, TLS 1.2 client against the ML-DSA-only server:
```
openssl s_client -connect localhost:4450 -CAfile root.crt -tls1_2 -brief < /dev/null
grep -iE "no shared cipher|no suitable" s4450.log
```
B3, HelloRetryRequest. The client lists X25519 first, so it sends a key share for X25519 only. The PQ-only server on 4447 cannot use it, asks the client to retry with X25519MLKEM768, and the client sends a second ClientHello. Count the ClientHellos:
```
openssl s_client -connect localhost:4447 -CAfile root.crt -groups X25519:X25519MLKEM768 -msg < /dev/null 2>&1 | grep -c ">>> .*ClientHello"
openssl s_client -connect localhost:4447 -CAfile root.crt -groups X25519MLKEM768 -msg < /dev/null 2>&1 | grep -c ">>> .*ClientHello"
```

### Part C: Java client (OpenJDK 25)

Install Java (Ubuntu 26.04's default LTS JDK; about 250 MB on D:):
```
sudo apt install -y openjdk-25-jdk-headless
java -version
```
Write the test client. It is one long line on purpose, so it pastes in one go (the same program, formatted, is `scripts/TlsProbe.java`):
```
echo 'import javax.net.ssl.*; import java.security.cert.*; public class TlsProbe { public static void main(String[] a) throws Exception { try (SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket(a[0], Integer.parseInt(a[1]))) { SSLParameters p = s.getSSLParameters(); p.setEndpointIdentificationAlgorithm("HTTPS"); s.setSSLParameters(p); s.startHandshake(); SSLSession x = s.getSession(); System.out.println("Protocol: " + x.getProtocol()); System.out.println("Cipher: " + x.getCipherSuite()); for (Certificate c : x.getPeerCertificates()) { X509Certificate k = (X509Certificate) c; System.out.println("Cert: " + k.getSubjectX500Principal() + " | issuer: " + k.getIssuerX500Principal() + " | sig: " + k.getSigAlgName()); } } catch (Exception e) { System.out.println("FAILED: " + e); } } }' > TlsProbe.java
```
It opens a TLS socket, checks the hostname like a browser does (`HTTPS` endpoint identification), and prints the protocol, cipher and the server's chain, or `FAILED:` with the exception.

Can Java read an ML-DSA cert? Then build a trust store with both roots:
```
keytool -printcert -file root.crt
keytool -importcert -noprompt -alias pq-root -file root.crt -keystore lab-trust.p12 -storepass changeit
keytool -importcert -noprompt -alias rsa-root -file rsa-root.crt -keystore lab-trust.p12 -storepass changeit
```
C1 dual-cert server, C2 ML-DSA-only server, C3 PQ-group-only server:
```
java -Djavax.net.ssl.trustStore=lab-trust.p12 -Djavax.net.ssl.trustStorePassword=changeit TlsProbe.java localhost 4449
java -Djavax.net.ssl.trustStore=lab-trust.p12 -Djavax.net.ssl.trustStorePassword=changeit TlsProbe.java localhost 4450
grep -i "suitable" s4450.log
java -Djavax.net.ssl.trustStore=lab-trust.p12 -Djavax.net.ssl.trustStorePassword=changeit TlsProbe.java localhost 4447
grep -iE "key share|group" s4447.log
```

### Part D: public sites

```
openssl s_client -connect www.cloudflare.com:443 -servername www.cloudflare.com -groups X25519MLKEM768 -verify_return_error -brief < /dev/null
openssl s_client -connect www.google.com:443 -servername www.google.com -groups X25519MLKEM768 -verify_return_error -brief < /dev/null
java TlsProbe.java www.cloudflare.com 443
```
The Java run uses the JDK's normal `cacerts`, so no trust store options.

### Stop the servers

```
pkill -f "accept 44(47|48|49|50)"
```

Or run everything at once: `bash scripts/negative-interop.sh` (builds its own PKIs in a temp folder; Part C runs if `java` is installed; Part D only with `NET=1`). PASS/FAIL per check, non-zero exit on failure.

## Results (2026-12-10)

Run by hand on OpenSSL 3.5.5 and OpenJDK 25, WSL2 Ubuntu 26.04. All 19 checks behaved as expected; two details differed from my predictions (A6 depth, C3 reason), noted below.

| # | Test | Expected | Got |
|---|---|---|---|
| A1 | wrong hostname | `error 62 ... hostname mismatch` | `CN=localhost`, `error 62 at 0 depth lookup: hostname mismatch`, `error server.crt: verification failed` |
| A2 | IP SAN 127.0.0.1 | `server.crt: OK` | `server.crt: OK` |
| A3 | expired cert | `notAfter=Feb 1 ... 2025`, then `error 10 ... certificate has expired` | `notBefore=Jan  1 00:00:00 2025 GMT`, `notAfter=Feb  1 00:00:00 2025 GMT`; `error 10 at 0 depth lookup: certificate has expired` (and `-not_before/-not_after` worked on 3.5.5) |
| A4 | self-signed, unknown CA | `error 18 ... self-signed certificate` | `error 18 at 0 depth lookup: self-signed certificate` |
| A5 | clientAuth cert as server | `error 26 ... unsupported certificate purpose` | `error 26 at 0 depth lookup: unsuitable certificate purpose` (3.5 wording) |
| A6 | sub-CA under pathlen:0 | `error 25 at 1 depth lookup: path length constraint exceeded` | `CN=PQC Lab Intermediate CA`, `error 25 at 2 depth lookup: path length constraint exceeded`. My guess of depth 1 was wrong: OpenSSL blames the cert whose constraint is broken (the intermediate with pathlen:0, depth 2), not the extra sub-CA at depth 1 |
| A1-TLS | s_client, wrong name | `verify error:num=62:hostname mismatch`, handshake aborted | `verify error:num=62:hostname mismatch`, then `tls_post_process_server_certificate:certificate verify failed` (aborted) |
| A3-TLS | s_client, expired | `verify error:num=10:certificate has expired`, aborted | `verify error:num=10:certificate has expired`, `notAfter=Feb  1 00:00:00 2025 GMT`, `certificate verify failed` (aborted) |
| A3-TLS soft | same, no `-verify_return_error` | error printed, but connection completes | `verify error:num=10`, then `CONNECTION ESTABLISHED`, TLSv1.3, `Signature type: mldsa65`, `Negotiated TLS1.3 group: X25519MLKEM768`, `Verification error: certificate has expired` |
| B1 | TLS 1.2 vs dual-cert | `Protocol : TLSv1.2`, `i:CN = Classic Lab Intermediate CA`, `Server Temp Key: X25519`, `0 (ok)` | `i:CN=Classic Lab Intermediate CA`, `i:CN=Classic Lab Root CA`, `Peer Temp Key: X25519, 253 bits`, `Protocol: TLSv1.2`, `Verify return code: 0 (ok)` |
| B2 | TLS 1.2 vs ML-DSA-only | alert 40 (handshake failure); server log `no shared cipher` or `no suitable signature algorithm` | Client: `ssl/tls alert handshake failure ... SSL alert number 40`. Server: `tls_post_process_client_hello:no shared cipher` (in TLS 1.2 the cert type is tied to the cipher suite, so no suite fits an ML-DSA cert) |
| B3 | key share X25519 first | `2` ClientHellos (HelloRetryRequest); control `1` | `2`, control `1` |
| C0 | keytool on ML-DSA root | prints the cert with signature algorithm `ML-DSA-65`; import succeeds | `Signature algorithm name: ML-DSA-65`, `Subject Public Key Algorithm: ML-DSA-65 key`, extensions decoded; both roots `added to keystore` (OpenJDK 25) |
| C1 | Java vs dual-cert | `Protocol: TLSv1.3`, chain issued by `Classic Lab Intermediate CA`, `SHA256withRSA` | `Protocol: TLSv1.3`, `TLS_AES_256_GCM_SHA384`, `CN=localhost` issued by `Classic Lab Intermediate CA`, `SHA256withRSA` (x2) |
| C2 | Java vs ML-DSA-only | `FAILED: ... Received fatal alert: handshake_failure`; server `no suitable signature algorithm` | `FAILED: javax.net.ssl.SSLHandshakeException: (handshake_failure) Received fatal alert: handshake_failure`; server log `tls_choose_sigalg:no suitable signature algorithm` |
| C3 | Java vs PQ-group-only | `FAILED: ... handshake_failure` (no shared group) | `FAILED: ... (handshake_failure) Received fatal alert: handshake_failure`; server log `tls_choose_sigalg:no suitable signature algorithm`, not a group error (see What I learned) |
| D1 | cloudflare.com | `Negotiated TLS1.3 group: X25519MLKEM768`, `Verification: OK`, classical (ECDSA or RSA) peer signature | `Negotiated TLS1.3 group: X25519MLKEM768`, `Verification: OK`, `Signature type: ecdsa_secp256r1_sha256`, `CN=www.cloudflare.com` |
| D2 | google.com | same | `X25519MLKEM768`, `Verification: OK`, `ecdsa_secp256r1_sha256`, `CN=www.google.com` |
| D3 | Java vs cloudflare.com | `TLSv1.3`, connects with a classical group | `TLSv1.3`, `TLS_AES_256_GCM_SHA384`; chain `www.cloudflare.com` ← `WE1` (Google Trust Services, `SHA256withECDSA`) ← `GTS Root R4` (`SHA384withECDSA`) ← cross-signed by `GlobalSign Root CA` (`SHA256withRSA`). Group not printed by the probe; Java 25 has no hybrid groups, so it was classical |

## What I learned

- **X.509 checks don't change with PQC.** ML-DSA certs failed hostname (62), expiry (10), unknown CA (18), EKU (26) and pathlen (25) with the same error numbers as RSA or ECDSA certs would. Existing negative test suites carry over unchanged; only the algorithm under them changes.
- **Error depth points at the rule, not the culprit.** The pathlen violation was reported at depth 2, on the intermediate whose `pathlen:0` was exceeded, not at depth 1 on the extra sub-CA. I predicted depth 1 and was wrong.
- **Signing tools don't enforce policy; verifiers do.** `openssl x509` happily issued an expired cert and a sub-CA under a pathlen:0 intermediate. Only `verify` caught them.
- **The client config decides.** Without `-verify_return_error`, s_client printed `certificate has expired` and then completed a full ML-DSA + X25519MLKEM768 handshake. Perfect PQ crypto, wrong trust decision.
- **ML-DSA needs TLS 1.3.** A TLS 1.2 client got `no shared cipher` from the ML-DSA-only server (TLS 1.2 cipher suites name the cert type, and none exists for ML-DSA). From the dual-cert server it got RSA *and* classical X25519, so TLS 1.2 clients lose both halves of PQ protection.
- **A wrong key-share guess costs a round trip.** Listing X25519 first against a PQ-only server produced a HelloRetryRequest: 2 ClientHellos instead of 1. It still connects, just slower.
- **Java 25: parses ML-DSA, can't use it in TLS.** keytool read the ML-DSA root (`Signature algorithm name: ML-DSA-65`) and imported it, but JSSE got the RSA chain from the dual-cert server and failed against both PQ-only servers. Hybrid key exchange in Java needs JDK 27 (JEP 527), which Ubuntu 26.04 does not package; ML-DSA in TLS is not in any JDK yet.
- **C3 did not isolate the group problem.** The server on 4447 logged `no suitable signature algorithm`, not a group error: OpenSSL chose the signature algorithm first and stopped there, so Java's missing hybrid group never got checked. To test the group alone you'd need a server with an RSA or ECDSA cert and `-groups X25519MLKEM768` only. Lesson for triage: a server reports the *first* thing it couldn't agree on, not every mismatch.
- **Alert 42 in the 4447 log** came from the earlier wrong-hostname s_client: the client rejected the cert and sent `bad_certificate`, which the server logs.
- **Public web today = PQ key exchange, classical certs.** Cloudflare and Google both negotiated X25519MLKEM768 with OpenSSL 3.5.5 (a different TLS stack on the server side, so real interop), but signed with `ecdsa_secp256r1_sha256`. Java 25 still connected to Cloudflare classically, so these sites keep serving old clients.

## Limitations

Localhost plus two public sites, one machine. Java 25 only; JDK 27's hybrid key exchange not tested. C3 does not isolate the group mismatch (see above). TlsProbe does not print the negotiated group, so Java's group choice is inferred, not observed. No browser, no load balancer or middlebox in the path. The script was dry-run in a container with OpenSSL 3.0 and Java 21, using ECDSA P-256 as a stand-in for ML-DSA: Part A passed there, and the Part B and C cases that depend on ML-DSA being TLS 1.3-only can only be checked on 3.5.5. Since step 8 the full script (parts A to C, with OpenJDK 25) runs end to end in CI on ubuntu:26.04 with OpenSSL 3.5.5; part D stays off in CI (NET=0) so the build does not depend on public sites.

## Sources

- JEP 527, Post-Quantum Hybrid Key Exchange for TLS 1.3: https://openjdk.org/jeps/527 and the JDK 27 heads-up https://inside.java/2026/05/17/quality-heads-up/
- JEP 497, ML-DSA in the JDK (TLS out of scope): https://openjdk.org/jeps/497
- Java versions in Ubuntu 26.04: https://ubuntu.com/developers/docs/reference/availability/java.md
- ML-DSA in TLS 1.3 (IETF draft): https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/
