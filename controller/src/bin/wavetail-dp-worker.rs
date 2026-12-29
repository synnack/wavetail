fn main() {
    if let Err(e) = wavetail_core::dp_worker::run_from_args() {
        eprintln!("wavetail-dp-worker: {e}");
        std::process::exit(1);
    }
}
