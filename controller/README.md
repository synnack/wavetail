# wifictl controller

Rust controller core. Configuration is a TOML file (default
`/etc/wifictl/controller.toml`); use `--config <path>` to override.

```toml
controller_id = "controller0"
listen = "10.255.5.44:7443"
peer = "10.255.5.45:7443"
peer_name = "controller1.synnack.net"
cert = "/etc/wifictl/pki/controller.crt"
key = "/etc/wifictl/pki/controller.key"
ca = "/etc/wifictl/pki/ca.crt"
```

`cargo test` covers the DashMap LWW/expiry core and peer protocol. The mTLS
transport/binary are scaffolding; certificates and systemd packaging come from
the Ansible playbook.
