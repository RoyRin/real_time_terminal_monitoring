use aya_build::{Package, Toolchain, build_ebpf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let bpf_root = format!("{manifest_dir}/bpf-programs");

    build_ebpf(
        [Package {
            name: "bpf-programs",
            root_dir: &bpf_root,
            ..Default::default()
        }],
        Toolchain::Nightly,
    )?;

    Ok(())
}
