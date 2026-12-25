# Run the unit tests and the linters
check:
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked

# Build the static binary, as /seal-audit in localhost/seal-audit
static:
    podman build -t localhost/seal-audit .
