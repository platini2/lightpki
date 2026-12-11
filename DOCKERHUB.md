A lightweight, self-hosted two-tier Certificate Authority (root + intermediate)
built on plain OpenSSL shell scripts: certificate issuance, revocation, CRL,
an OCSP responder, an ACME server, and an optional web admin UI. All state
(keys, certificates, CA database) lives in a few plain directories you control.

Source, full documentation and issue tracker: https://github.com/platini2/lightpki

## Features

- Root CA + intermediate CA, standard X.509v3 extensions.
- Issue server, client and OCSP-signing certificates; wildcard CNs and
  multiple SANs (DNS names and IPv4/IPv6).
- **Post-quantum ready:** ML-DSA (NIST FIPS 204) and SLH-DSA (FIPS 205)
  keys, alongside RSA and ECDSA (`prime256v1`, `secp384r1`, `secp521r1`),
  chosen independently for the root CA, the intermediate CA and each
  issued certificate. HTTPS services use the hybrid post-quantum key
  exchange `X25519MLKEM768` (FIPS 203 ML-KEM) with clients that offer it.
- Sign externally generated CSRs; the requester's private key never
  touches this CA.
- Revocation with automatic CRL regeneration and a built-in OCSP responder.
- CRL and CA certificates served over HTTP at the CRL Distribution Point.
- Optional ACME server (RFC 8555, http-01): certbot, acme.sh, lego, Caddy,
  Traefik or cert-manager get and renew certificates automatically.
- Optional web admin UI over HTTPS: dashboard, issue/revoke/renew, sign
  CSRs, CRL view/download, expiry alerts via webhook. Uses its own
  certificate or one you mount (e.g. from certbot).
- Runs as a non-root user (uid 10001) with tini as PID 1 and a built-in
  health check. Alpine 3.24 with OpenSSL 3.5 LTS; amd64 and arm64.

## Quick start (Docker Compose)

```yaml
services:
  lightpki:
    image: platini2/lightpki:1.6
    container_name: lightpki
    init: true
    environment:
      - PKI_HOME=/opt/pki
      - DOMAIN=example.com
      - OCSP=true
      - OCSP_PORT=2560
      - OCSP_SERVER=true
      - CRL=true
      - CRL_PORT=8081
      - ACME=false
      - ROOTCA_DIRECTORY=/opt/pki/root
      - ROOTCA_PASSPHRASE=${ROOT_CA_PASS}
      - INTERMEDIATECA_DIRECTORY=/opt/pki/intermediate
      - INTERMEDIATECA_PASSPHRASE=${INTERMEDIATE_CA_PASS}
      - OUTPUT_DIRECTORY=/opt/pki/out
      - C=US
      - ST=New York
      - L=New York
      - O=Example
      - OU=Example Certificate Authority
      - ROOTCN=Example Root CA
      - INTERMEDIATECN=Example Intermediate CA
      - MAIL=admin@example.com
      - ADMIN_UI=true
      - ADMIN_PORT=8080
      - ADMIN_USERNAME=admin
      - ADMIN_PASSWORD=${ADMIN_PASSWORD}
      - ADMIN_TLS=true
    ports:
      - "2560:2560"
      - "127.0.0.1:8080:8080"
      - "8081:8081"
    volumes:
      - /var/docker/lightpki/root:/opt/pki/root
      - /var/docker/lightpki/intermediate:/opt/pki/intermediate
      - /var/docker/lightpki/out:/opt/pki/out
    restart: unless-stopped
```

The container runs as uid 10001, so give it the data directories first:

```
sudo mkdir -p /var/docker/lightpki/{root,intermediate,out}
sudo chown -R 10001:10001 /var/docker/lightpki
```

On first start LightPKI creates the root CA, the intermediate CA, an OCSP
signing certificate and a `www.$DOMAIN` certificate. Use real secrets for
both CA passphrases and the admin password. After the first start, move the
root CA key (`root/private/ca.key.pem`) to offline storage.

## Issuing and revoking certificates

```
docker exec lightpki ./issue_key_cert www.example.com "Web" server_cert 2048
docker exec lightpki ./issue_key_cert pq.example.com "Web" server_cert ML-DSA-65
docker exec lightpki ./revoke_serial <SERIAL> keyCompromise
```

Key specs: an RSA length (`2048`, `4096`), an EC curve, or a post-quantum
algorithm (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, ...).
The admin UI offers the same choices.

## Post-quantum certificates

- An existing RSA/ECDSA CA can issue ML-DSA or SLH-DSA certificates right
  away.
- For a fully post-quantum chain, start a new instance with empty volumes
  and, for example, `ROOTCA_KEY_SPEC=ML-DSA-87` and
  `INTERMEDIATECA_KEY_SPEC=ML-DSA-65`. A CA can't change its algorithm
  after it is created.
- Clients must support ML-DSA/SLH-DSA to verify these certificates:
  OpenSSL 3.5+ does; most browsers, macOS/iOS, Windows and Java don't yet.
- ACME accepts CSRs with ML-DSA keys.

## Key environment variables

| Variable | Default | Purpose |
|---|---|---|
| `ROOTCA_KEY_SPEC` / `INTERMEDIATECA_KEY_SPEC` | `4096` | Key for each CA: RSA length, EC curve, or ML-DSA/SLH-DSA. |
| `ROOTCA_DAYS` / `INTERMEDIATECA_DAYS` | `3650` | Validity of the CA certificates. |
| `CERT_DAYS` | `3650` | Default validity of issued certificates. |
| `OCSP` / `OCSP_SERVER` / `OCSP_PORT` | `false` / `false` / — | OCSP signing certificate and responder. |
| `CRL` / `CRL_PORT` | `false` / `8081` | Serve the CRL and CA certificates over HTTP. |
| `ACME` / `ACME_PORT` / `ACME_ALLOWED_DOMAINS` | `false` / `8443` / `$DOMAIN` | ACME server. |
| `ADMIN_UI` / `ADMIN_PORT` | `false` / `8080` | Web admin UI. |
| `ADMIN_TLS` / `ADMIN_TLS_CERT` / `ADMIN_TLS_KEY` | `false` / — / — | HTTPS for the admin UI, with an issued or mounted certificate. |
| `EXPIRY_WARNING_DAYS` / `EXPIRY_WEBHOOK_URL` | `30` / — | Expiry alerts. |

See the README on GitHub for every variable, ACME setup, trusting the root
on each OS, and using a certbot certificate for the admin UI.

## License

GPLv3. Copyright (C) 2026 Patricio S. Latini.
