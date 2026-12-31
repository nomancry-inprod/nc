mod vec_extend

pub fn joined(x: i64) -> i64 {
    let mut xs: vec[i64] = []
    let empty: vec[i64] = []
    let tail = [2, 3, 4, x]
    xs.append(1)
    xs.extend(empty)
    xs.extend(tail)
    xs.extend(xs)
    return xs.len() * 100 + xs[5] * 10 + tail[0] + xs[9]
}

fn main() -> i64 uses [IO] {
    print_i64(joined(1))
    return 0
}
