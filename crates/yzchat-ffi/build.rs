fn main() {
    uniffi_build::generate_scaffolding("src/yzchat.udl")
        .expect("Failed to generate UniFFI scaffolding");
}
