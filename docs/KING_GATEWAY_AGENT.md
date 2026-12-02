# KING VPN — Owner-authenticated FRR gateway agent

This optional gateway-side service exposes a narrow management API for an FRR
instance. It is not part of the Android VPN data plane and does not claim a
BGP/OSPF adjacency merely because a config was accepted.

## Security model

- TLS 1.2 or newer and mutual TLS are mandatory. The gateway verifies the
  client certificate chain against the configured CA.
- The client's SHA-256 certificate fingerprint must also appear in the
  explicit owner fingerprint allowlist. Possession of another CA-issued
  certificate is not sufficient.
- The service binds to `127.0.0.1` by default. A non-loopback bind requires
  `--allow-remote`, a firewall rule, and a deliberately configured owner
  certificate. Never expose the port to the public Internet.
- State-changing requests require a timestamp and unique nonce in
  `X-King-Timestamp` and `X-King-Nonce`; stale and replayed requests are
  rejected. The nonce cache is bounded and fails closed at capacity rather than
  evicting an unexpired nonce. Request sockets have a bounded read timeout.
- The API accepts only a JSON FRR topology object. It never accepts shell
  commands, arbitrary file paths, executable names, or arbitrary FRR CLI.
- Each validate/apply operation is written to a JSONL audit log with the owner
  certificate fingerprint and canonical config hash.
- Applying FRR configuration requires gateway administrative privileges.
  Run this only on a gateway you administer and restrict the service, files,
  firewall, and service manager appropriately.

## Certificates

Create a private CA, then issue separate gateway-server and owner-client
certificates from it. The server certificate must include the DNS/IP names
used by the client and `serverAuth` EKU. The owner certificate must include
`clientAuth` EKU. Keep the CA private key offline; do not put private keys in
this repository or the Android application package.

Get the owner certificate fingerprint:

```bash
openssl x509 -in owner-client.crt -outform DER | sha256sum
```

Start the agent on loopback:

```bash
sudo python3 tools/king_gateway_agent.py \
  --host 127.0.0.1 --port 9443 \
  --ca /etc/king-gateway/ca.crt \
  --cert /etc/king-gateway/server.crt \
  --key /etc/king-gateway/server.key \
  --owner-fingerprints SHA256_HEX_WITHOUT_SPACES \
  --config-path /etc/frr/frr.conf \
  --backup-dir /var/backups/king-frr \
  --audit-log /var/log/king-gateway/audit.jsonl
```

For remote management, bind to a specific private gateway address and add
`--allow-remote`; configure network ACLs so only the owner's management
network can reach TCP/9443. mTLS and the certificate fingerprint allowlist
remain mandatory.

## API

All endpoints require an allowlisted client certificate.

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/health` | Authenticated agent health |
| GET | `/v1/status` | FRR service, BGP summary, OSPFv2/v3 neighbors, BFD peers, IPv4/IPv6 RIB |
| POST | `/v1/config/validate` | Compile and syntax-check a topology without applying it |
| POST | `/v1/config/apply` | Validate, back up, atomically update the KING-managed FRR region, reload and verify configured routing processes; restore the prior file if apply verification fails |

POST requests use `Content-Type: application/json`, a body of the form
`{"config": { ... }}`, and these headers:

- `X-King-Timestamp`: current Unix time in seconds
- `X-King-Nonce`: a fresh random URL-safe value of at least 20 characters

The JSON topology schema is the same schema consumed by
`tools/king_frr_config.py`; see `docs/KING_FRR_GATEWAY.md` for a complete
BGP/OSPFv2/OSPFv3 example. The API returns a canonical SHA-256 config digest.

## Evidence boundaries and rollout

`/v1/status` reports the actual output of read-only FRR/systemd commands.
A successful apply response proves only that the managed config was accepted
and the requested protocol process configuration is visible in FRR's running
configuration. It does **not** prove BGP Established state, OSPF Full state,
BFD Up state, route propagation, convergence, or tunneled application traffic.
Those require checking the returned status evidence and exercising the real
owner-operated topology from both ends.

The API is ready for a future Android owner-console integration, but this
commit does not claim that the Android application already has a gateway client
or that any live gateway has been deployed.


## Android-side client transport

The Flutter application now has an HTTPS/mTLS client transport in
`lib/king_gateway_client.dart`. It accepts a gateway CA, owner client
certificate and private key as byte inputs, rejects clear-text HTTP and
base-URI user-info/query/fragment values, sends timestamped one-time nonces
for state-changing requests, bounds response size, applies request timeouts,
and exposes health/status/validate/apply methods. The transport does not
persist credentials; the caller must obtain them from the app's secure
credential workflow and must not log or export private-key material. The
client accepts only a root HTTPS base URI (host and optional port) so endpoint
paths cannot silently discard a configured path prefix. Its response byte
limit and total response-read timeout are enforced while consuming the stream.

The owner mTLS material can now be stored and loaded through
`KingGatewayCredentialStore` in `lib/king_gateway_credentials.dart`, using
the platform secure-storage backend. It validates the HTTPS endpoint and PEM
markers on both save and load, clears incomplete or malformed credential slots,
preserves the original storage/validation error if best-effort cleanup also
fails, and redacts private-key material from its string representation. This is secure local storage, not certificate
issuance or identity enrollment: the owner must still provision the CA,
client certificate and private key out of band. A user-facing Android settings
screen and enrollment flow remain pending. No device-to-gateway TLS handshake
or live routing session is claimed until tested against an installed gateway.
