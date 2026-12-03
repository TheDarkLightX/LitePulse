#![forbid(unsafe_code)]

fn main() -> Result<(), litepulse_exec_probe::Failure> {
    litepulse_exec_probe::run_cli()
}
