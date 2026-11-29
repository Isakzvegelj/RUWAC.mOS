mod cliprdr;
mod gfx;
mod handover;
mod rdp_retry;
mod rdp_trust;
mod transport;

fn main() {
    if transport::wire::run().is_err() {
        // Diagnostics are sent through the private framed output, never stderr.
        std::process::exit(1);
    }
}
