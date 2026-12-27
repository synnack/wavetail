# Standards references

This directory contains verbatim copies of the standards documents relevant
to the controller, DHCP, IPv6, wireless, RADIUS and OIDC implementation.

## IEEE 802.11

- `802.11-2020.md` / `802.11-2020.pdf` — IEEE Std 802.11-2020 (includes the
  802.11k/r/v/w amendments; `802.11-2020-LICENSE.md` contains the license
  notice).

## Radio regulation

- `etsi-en-301-893-v2.2.1.pdf` — ETSI EN 301 893 V2.2.1, 5 GHz WAS/RLAN
  harmonised standard for access to radio spectrum
  (`https://www.etsi.org/deliver/etsi_en/301800_301899/301893/02.02.01_60/en_301893v020201p.pdf`)
- Country channel/EIRP data is sourced from the upstream `wireless-regdb`
  snapshot in `controller/src/regdb/` (`db.txt`, commit `da89bb8`).

## OpenID Connect and OAuth 2.0 / JOSE

- `openid-connect-core-1_0.html` — OpenID Connect Core 1.0 incorporating
  errata set 2
- `openid-connect-discovery-1_0.html` — OpenID Connect Discovery 1.0
- `rfc6749.txt` — The OAuth 2.0 Authorization Framework
- `rfc7515.txt` — JSON Web Signature (JWS)
- `rfc7517.txt` — JSON Web Key (JWK)
- `rfc7518.txt` — JSON Web Algorithms (JWA)
- `rfc7519.txt` — JSON Web Token (JWT)
- `rfc7636.txt` — Proof Key for Code Exchange by OAuth Public Clients (PKCE)

## DHCP and IPv6

- `rfc2131.txt` — Dynamic Host Configuration Protocol (DHCPv4)
- `rfc2132.txt` — DHCP Options and BOOTP Vendor Extensions
- `rfc2563.txt` — DHCP Option to Disable Stateless Auto-Configuration in IPv4 Clients
- `rfc3046.txt` — DHCP Relay Agent Information Option (option 82)
- `rfc4861.txt` — Neighbor Discovery for IP version 6 (IPv6)
- `rfc4862.txt` — IPv6 Stateless Address Autoconfiguration
- `rfc6106.txt` — IPv6 Router Advertisement Options for DNS Configuration (RDNSS)
- `rfc6146.txt` — Stateful NAT64
- `rfc6147.txt` — DNS64
- `rfc6877.txt` — 464XLAT
- `rfc8415.txt` — Dynamic Host Configuration Protocol for IPv6 (DHCPv6)
- `rfc8925.txt` — IPv6-Only Preferred Option for DHCPv4 (option 108)

## RADIUS and EAP

- `rfc2865.txt` — Remote Authentication Dial In User Service (RADIUS)
- `rfc2866.txt` — RADIUS Accounting
- `rfc2868.txt` — RADIUS Attributes for Tunnel Protocol Support
- `rfc3579.txt` — RADIUS Support for Extensible Authentication Protocol (EAP)
- `rfc3748.txt` — Extensible Authentication Protocol (EAP)
- `rfc5176.txt` — Dynamic Authorization Extensions to RADIUS (CoA/Disconnect)
- `rfc6614.txt` — Transport Layer Security (TLS) Encryption for RADIUS (RadSec)
- `rfc6696.txt` — EAP Extensions for the EAP Re-authentication Protocol (ERP)

## Cryptographic and protocol references

- `rfc3394.txt` — Advanced Encryption Standard (AES) Key Wrap Algorithm
- `rfc3610.txt` — Counter with CBC-MAC (CCM)
- `rfc3986.txt` — Uniform Resource Identifier (URI): Generic Syntax
- `rfc4106.txt` — The AES-GCM Cipher Algorithm and Its Use with IPsec
- `rfc4493.txt` — The AES-CMAC Algorithm
- `rfc5424.txt` — The Syslog Protocol
- `rfc5880.txt` — Bidirectional Forwarding Detection (BFD)

RFC files are copied verbatim from `https://www.rfc-editor.org/rfc/`.
OpenID Connect documents are copied verbatim from `https://openid.net/specs/`.
