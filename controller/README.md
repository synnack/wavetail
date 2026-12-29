# wavetail controller

Rust controller core. Configuration is a TOML file (default
`/etc/wavetail/controller.toml`); use `--config <path>` to override.

```toml
controller_id = "controller-a"
listen = "<controller-a-address>:7443"
peer = "<controller-b-address>:7443"
peer_name = "controller-b.example"
cert = "/etc/wavetail/pki/controller.crt"
key = "/etc/wavetail/pki/controller.key"
ca = "/etc/wavetail/pki/ca.crt"
```

`cargo test` covers the DashMap LWW/expiry core and peer protocol. The mTLS
transport/binary are scaffolding; certificates and systemd packaging come from
the Ansible playbook.

The RADIUS hot path links OpenSSL's `libcrypto` for accelerated MD5; building
from source requires the OpenSSL development headers (for example
`libssl-dev` on Debian). Runtime targets already have `libssl3` via the base
`openssl` package.
