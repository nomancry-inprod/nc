mod str_membership

fn matches_role(roles: vec[str], role: str) -> bool {
    return role in roles
}

pub fn str_membership() -> i64 {
    let roles = ["audit", "admin", "editor", "", "ไทย"]
    let role = str_concat("ad", "min")
    if role not in roles { return -1 }
    if !roles.contains(role) { return -2 }
    if "Admin" in roles { return -3 }
    if roles.contains("admi") { return -4 }
    if !matches_role(roles, str_slice("!editor!", 1, 7)) { return -5 }
    if str_concat("", "") not in roles { return -6 }
    if !roles.contains(str_concat("ไ", "ทย")) { return -7 }
    let empty: vec[str] = []
    if "" in empty { return -8 }
    if empty.contains(role) { return -9 }
    if role not in ["admin", "editor"] { return -10 }
    if "admin" not in [str_concat("ad", "min")] { return -11 }
    if roles.contains("admix") { return -12 }
    return 12
}

fn main() -> i64 uses [IO] {
    print_i64(str_membership())
    return 0
}
