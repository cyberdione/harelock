fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=schema/");

    capnpc::CompilerCommand::new()
        .src_prefix("schema")
        .file("schema/page_state.capnp")
        .run()
        .expect("failed to compile page_state.capnp");
}
