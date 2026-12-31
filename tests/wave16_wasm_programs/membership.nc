mod membership

pub fn membership(x: i64) -> i64 {
    let xs = [-3, 0, 5, 5]
    let empty: vec[i64] = []
    let mut score = 0
    if x in xs { score = score + 1 }
    if -3 not in xs { return -1 }
    if 8 in xs { return -2 }
    if xs.contains(5) { score = score + 2 }
    if 0 not in empty { score = score + 4 }
    return score
}

fn main() -> i64 uses [IO] {
    print_i64(membership(0))
    return 0
}
