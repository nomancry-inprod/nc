mod str_concat

fn build(appends: i64) -> str {
    let sb = sb_new()
    defer sb_free(sb)
    let mut i = 0
    while i < appends {
        sb_append(sb, "abcdef")
        i = i + 1
    }
    return sb_finish(sb)
}

pub fn main() -> i64
    uses [IO]
{
    let mut total = 0
    let mut round = 0
    while round < 2200 {
        total = total + str_len(build(100000 + round))
        round = round + 1
    }
    print(i64_to_str(total))
    return 0
}
