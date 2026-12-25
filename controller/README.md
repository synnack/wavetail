# wifictl controller

Rust controller core. Configuration is a TOML file (default
`/etc/wifictl/controller.toml`); use `--config <path>` to override.

```toml
controller_id = "controller-a"
listen = "<controller-a-address>:7443"
peer = "<controller-b-address>:7443"
peer_name = "controller-b.example"
cert = "/etc/wifictl/pki/controller.crt"
key = "/etc/wifictl/pki/controller.key"
ca = "/etc/wifictl/pki/ca.crt"
```

`cargo test` covers the DashMap LWW/expiry core and peer protocol. The mTLS
transport/binary are scaffolding; certificates and systemd packaging come from
the Ansible playbook.
