fn main() {
    let mut s = String::new();
    for _ in 0..20000 {
        s.push_str("abcdefgh");
    }
    let mut hits = 0;
    for _ in 0..10000 {
        if s.contains("ghz") {
            hits += 1;
        }
    }
    println!("{}", s.len() + hits);
}
