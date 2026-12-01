# KING VPN â€” Owner-authenticated FRR gateway agent

This optional gateway-side service exposes a narrow management API for an FRR
instance. It is not part of the Android VPN data plane and does not claim a
BGP/OSPF adjacency merely because a config was accepted.

## Security model

- TLS 1.2 or newer and mutual TLS are mandatory. The gateway verifies the
  client certificate chain against the configured CA.
- The client certificate's SHA-256 fingerprint must also appear in the
  explicit owner fingerprint allowlist. Possession of any other CA-issued
  certificate is not sufficient.
- The service binds to `127.0.0.1` by default. A non-loopback bind requires
  `--allow-remote`, a firewall rule, and a deliberately configured owner
  certificate. Never expose the port to the public Internet.
- State-changing requests require a timestamp and unique nonce in
  `X-King-Timestamp` and `X-King-Nonce`; stale and replayed requests are
  rejected. The nonce cache is bounded.
- The API accepts only a JSON FRR topology object. It never accepts shell
  commands, arbitrary file paths, executable names, or arbitrary FRR CLI.
- Every accepted validate/apply operation is written to a restrictive JSONL
  audit log with the owner certificate fingerprint and canonical config hash.
- The process needs gateway administrative privileges to apply FRR config.
  Run it only on a gateway you administer and restrict the service account,
  filesystem, firewall, and service manager as appropriate.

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

Start the agent on loopbacÎ‚‚˜˜\ÚœİYÈ]ÛŒÈÛÛËÚÚ[™×ÙØ]]Ø^WØYÙ[œHˆKZÜİLËŒŒŒHK\ÜMÈˆKXØHÙ]ËÚÚ[™ËYØ]]Ø^KØØK˜ÜˆKXÙ\Ù]ËÚÚ[™ËYØ]]Ø^KÜÙ\™\‹˜ÜˆKZÙ^HÙ]ËÚÚ[™ËYØ]]Ø^KÜÙ\™\‹šÙ^HˆK[İÛ™\‹Yš[™Ù\œš[ÈÒLM—ÒVÕÒUÕUÔÔPÑTÈˆKXÛÛ™šYË\]Ù]ËÙœœ‹Ùœœ‹˜ÛÛ™ˆˆKX˜XÚİ\Y\ˆİ˜\‹Ø˜XÚİ\ËÚÚ[™ËYœœˆˆKX]Y][ÙÈİ˜\‹ÛÙËÚÚ[™ËYØ]]Ø^KØ]Y]šœÛÛ›˜‚‘›Üˆ™[[İHX[˜YÙ[Y[š[™ÈHÜXÚYšXÈš]˜]HØ]]Ø^HY™\ÜÈ[™Y˜KX[İË\™[[İXÈÛÛ™šYİ\™H™]ÛÜšÈPÓÈÛÈÛ›HHİÛ™\‰ÜÈX[˜YÙ[Y[›™]ÛÜšÈØ[ˆ™XXÚÔÎMËˆUÈ[™HÙ\YšXØ]Hš[™Ù\œš[[İÛ\İœ™[XZ[ˆX[™]ÜK‚‚ˆÈÈTB‚[[™Ú[È™\]Z\™H[ˆ[İÛ\İYÛY[Ù\YšXØ]K‚‚ŸY]Ù]\œÜÙHŸKK_KK_KK_ŸÑUİŒKÚX[]][XØ]YYÙ[X[ŸÑUİŒKÜİ]\Ø””ˆÙ\šXÙK‘Ôİ[[X\KÔÔŒ‹İŒÈ™ZYÚ›ÜœË‘‘Y\œËTÒTˆ’PˆŸÔÕİŒKØÛÛ™šYËİ˜[Y]XÛÛ\[H[™Ş[^XÚXÚÈHÜÛÙŞHÚ]İ]\Z[™È]ŸÔÕİŒKØÛÛ™šYËØ\X˜[Y]K˜XÚÈ\]ÛZXØ[H\]HHÒS‘Ë[X[˜YÙY””ˆ™YÚ[Û‹™[ØY[™™\šYHÛÛ™šYİ\™Y›İ][™È›ØÙ\ÜÙ\ÎÈ™\İÜ™HHš[Üˆš[HYˆ\H™\šYšXØ][Ûˆ˜Z[È‚”ÔÕ™\]Y\İÈ\ÙHÛÛ[U\Nˆ\XØ][Û‹ÚœÛÛ˜H›ÙHÙˆH›Ü›B˜È˜ÛÛ™šYÈˆÈ‹‹ˆ_X[™\ÙHXY\œÎ‚‚‹HRÚ[™ËU[Y\İ[\ˆİ\œ™[[š^[YH[ˆÙXÛÛ™Â‹HRÚ[™ËS›Û˜ÙXˆHœ™\Ú˜[™ÛHT“\ØY™H˜[YHÙˆ]X\İŒÚ\˜Xİ\œÂ‚•H”ÓÓˆÜÛÙŞHØÚ[XH\ÈHØ[YHØÚ[XHÛÛœİ[YYB˜ÛÛËÚÚ[™×Ùœœ—ØÛÛ™šYËœXÈÙYHØÜËÒÒS‘×Ñ””—ÑĞUUĞVK›Y›ÜˆHÛÛ\]B‘ÔÓÔÔŒ‹ÓÔÔŒÈ^[\KˆHTH™]\›œÈHØ[›ÛšXØ[ÒKLMˆÛÛ™šYÈYÙ\İ‚‚ˆÈÈ]šY[˜ÙH›İ[™\šY\È[™›Ûİ]‚˜İŒKÜİ]\Ø™\ÜÈHXİX[İ]]Ùˆ™XY[Û›H””‹ÜŞ\İ[YÛÛ[X[™Ë‚HİXØÙ\ÜÙ[\H™\ÜÛœÙH›İ™\ÈÛ›H]HX[˜YÙYÛÛ™šYÈØ\ÈXØÙ\Y˜[™H™\]Y\İY›İØÛÛ›ØÙ\ÜÈÛÛ™šYİ\˜][Ûˆ\Èš\ÚX›H[ˆ””‰ÜÈ[›š[™Â˜ÛÛ™šYİ\˜][Û‹ˆ]Ù\È
Š››İ
Šˆ›İ™H‘Ô\İX›\ÚYİ]KÔÔˆ[İ]K‘‘\İ]K›İ]H›ÜYØ][Û‹ÛÛ™\™Ù[˜ÙKÜˆ[›™[Y\XØ][Ûˆ˜Y™šXË‚•ÜÙH™\]Z\™HÚXÚÚ[™ÈH™]\›™Yİ]\È]šY[˜ÙH[™^\˜Ú\Ú[™ÈH™X[›İÛ™\‹[Ü\˜]YÜÛÙŞHœ›ÛH›İ[™Ë‚‚•HTH\È™XYH›ÜˆH]\™H[™›ÚYİÛ™\‹XÛÛœÛÛH[YÜ˜][Û‹]\Â˜ÛÛ[Z]Ù\È›İÛZ[H]H[™›ÚY\XØ][Ûˆ[™XYH\ÈHØ]]Ø^HÛY[›Üˆ][H]™HØ]]Ø^H\È™Y[ˆ\ŞYY‚