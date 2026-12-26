fn main() {
    if let Err(e) = wifictl_core::dp_worker::run_from_args() {
        eprintln!("wifictl-dp-worker: {e}");
        std::process::exit(1);
    }
}
