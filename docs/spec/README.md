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
- `rfc4648.txt` — The Base16, Base32, and Base64 Data Encodings

## Ethernet, IP, ARP, ICMP, DNS and mDNS

- `rfc768.txt` — User Datagram Protocol (UDP)
- `rfc791.txt` — Internet Protocol (IPv4)
- `rfc826.txt` — An Ethernet Address Resolution Protocol (ARP)
- `rfc1035.txt` — Domain Names - Implementation and Specification (DNS)
- `rfc1071.txt` — Computing the Internet Checksum
- `rfc4443.txt` — Internet Control Message Protocol (ICMPv6) for the Internet Protocol Version 6 (IPv6)
- `rfc6762.txt` — Multicast DNS (mDNS)
- `rfc6763.txt` — DNS-Based Service Discovery (DNS-SD)
- `rfc8200.txt` — Internet Protocol, Version 6 (IPv6) Specification
- `rfc4291.txt` — IP Version 6 Addressing Architecture (EUI-64)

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
- `rfc2548.txt` — Microsoft Vendor-specific RADIUS Attributes (MS-MPPE)

## Cryptographic and protocol references

- `rfc3394.txt` — Advanced Encryption Standard (AES) Key Wrap Algorithm
- `rfc3610.txt` — Counter with CBC-MAC (CCM)
- `rfc3986.txt` — Uniform Resource Identifier (URI): Generic Syntax
- `rfc7230.txt` — Hypertext Transfer Protocol (HTTP/1.1): Message Syntax and Routing
- `rfc1321.txt` — The MD5 Message-Digest Algorithm
- `rfc5869.txt` — HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
- `rfc4106.txt` — The AES-GCM Cipher Algorithm and Its Use with IPsec
- `rfc4493.txt` — The AES-CMAC Algorithm
- `rfc5424.txt` — The Syslog Protocol
- `rfc5425.txt` — Transport Layer Security (TLS) Transport Mapping for Syslog
- `rfc5880.txt` — Bidirectional Forwarding Detection (BFD)
- `rfc2784.txt` — Generic Routing Encapsulation (GRE)
- `rfc4303.txt` — IP Encapsulating Security Payload (ESP)
- `rfc7348.txt` — Virtual eXtensible Local Area Network (VXLAN)
- `rfc7432.txt` — BGP MPLS-Based Ethernet VPN (EVPN, Type-2 MAC/IP routes)

RFC files are copied verbatim from `https://www.rfc-editor.org/rfc/`.
OpenID Connect documents are copied verbatim from `https://openid.net/specs/`.
