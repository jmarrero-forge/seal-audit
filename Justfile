# Where the sealed bootc test image was built, for its Secure Boot test keys
bootc := env("BOOTC_DIR", "../bootc")
_keys := bootc + "/target/test-secureboot"
_vm_build := "podman build -f tests/vm/Containerfile --cap-add=all --device /dev/fuse" + \
    " --security-opt=label=type:container_runtime_t" + \
    " --build-context=seal-audit=container-image://localhost/seal-audit" + \
    " --build-context=secureboot=" + _keys + \
    " --secret=id=secureboot_key,src=" + _keys + "/db.key" + \
    " --secret=id=secureboot_cert,src=" + _keys + "/db.crt"

# Run the unit tests and the linters
check:
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    # --all-targets leaves out the VM test, as `cargo test` doesn't run it
    cargo clippy --locked --test vm -- -D warnings
    cargo test --locked

# Build the static binary, as /seal-audit in localhost/seal-audit
static:
    podman build -t localhost/seal-audit .

# Build the sealed VM test image, one with an allow list, and an unsealed one
vm-images: static
    {{_vm_build}} -t localhost/seal-audit-vm tests/vm
    {{_vm_build}} -t localhost/seal-audit-vm-allow --build-arg=allow_list=demo tests/vm
    {{_vm_build}} -t localhost/seal-audit-vm-unsealed --build-arg=seal_state=unsealed \
        --build-arg=allow_list=demo --build-arg=missing_verity=--allow-missing-verity tests/vm

# Boot the VM test images and check what a scan of each kind of drift reports
vm-test *phases:
    cargo test --locked --test vm -- {{_keys}} target/vm-logs {{phases}}
