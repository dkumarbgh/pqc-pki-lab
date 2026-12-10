# Step 1: Lab environment setup (OpenSSL 3.5 with native PQC)

Personal lab project. Nothing here is production.

## Result (2026-12-10)

| Item | Value |
|---|---|
| Host | Windows 10 Pro 21H1 (19043.1766) laptop |
| Linux | Ubuntu 26.04.1 LTS on WSL2 (kernel 5.10.16.3), imported to D:\WSL\Ubuntu |
| OpenSSL | 3.5.5 (27 Jan 2026), Ubuntu package, default provider |
| KEMs | ML-KEM-512/768/1024 (FIPS 203); hybrids X25519MLKEM768, X448MLKEM1024, SecP256r1MLKEM768, SecP384r1MLKEM1024 |
| Signatures | ML-DSA-44/65/87 (FIPS 204); 12 SLH-DSA variants, SHA2 and SHAKE, 128/192/256, s/f (FIPS 205) |

All PQC algorithms come from OpenSSL's built-in `default` provider. No oqs-provider is needed for steps 2 to 4.

## Reproduce

Option A, WSL/Ubuntu 26.04:
```
./scripts/setup-wsl.sh        # apt installs openssl, then runs the verify script
```
Option B, Docker:
```
docker build -t pqc-pki-lab .
docker run --rm pqc-pki-lab   # runs scripts/run-all.sh (all steps except 5)
```
`scripts/verify-openssl.sh` prints PASS/FAIL for each algorithm and exits non-zero if any is missing, so CI can use it.

## What broke and how I found it

1. `wsl --install -d Ubuntu` installed the Windows features but failed to download Ubuntu with **0x80072ee7**, a DNS/name-resolution error.
2. The inbox `wsl.exe` on build 19043.1766 kept printing a cut-down help text, even for `--list`. That meant the WSL optional feature wasn't really enabled, and the build was too old for the Store WSL (which needs KB5020030, build 19043.2311+). Fix: enable `Microsoft-Windows-Subsystem-Linux` and `VirtualMachinePlatform` with DISM, then reboot.
3. C: had only ~7 GB free, so I downloaded the official Ubuntu 26.04.1 `.wsl` image, checked its SHA-256 against Ubuntu's `SHA256SUMS` (`certutil -hashfile`), and used `wsl --import` straight onto D:.
4. The import failed with "enable Virtual Machine Platform and ensure virtualization is enabled in the BIOS". `systeminfo` showed `Virtualization Enabled In Firmware: No`. Fix: enable VT-x in the BIOS.
5. An imported distro logs in as root. Fix: create a user, add it to `sudo`, and set `[user] default=` in `/etc/wsl.conf`.

Lesson: check prerequisites one layer at a time (OS build, Windows feature, firmware, distro, user) and verify each with a command before moving on. It's the same discipline as checking a TLS chain link by link.
