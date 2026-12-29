mod hello_wasi

fn main() -> i64 uses [IO] {
    print("Hello from Nomancry WASM!")
    print_i64(42)
    return 0
}
