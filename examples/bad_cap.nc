mod bad_cap

// Missing `uses [IO]` — caught by `isurus check --ai examples/bad_cap.nc`
pub fn leak() -> unit {
    print("should fail capability check")
}
