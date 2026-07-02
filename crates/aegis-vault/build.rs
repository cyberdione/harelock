fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=schema/");

    capnpc::CompilerCommand::new()
        .src_prefix("schema")
        .file("schema/page_state.capnp")
        .run()?;
    Ok(())
}
