# sfp

an ebpf tool written in rust using [aya](https://github.com/aya-rs/aya) that hooks into
`vfs_read` via `fentry`/`fexit` to measure file read latency in nanoseconds.

---

### requirements

- linux kernel with BTF support (`CONFIG_DEBUG_INFO_BTF=y`, check `/sys/kernel/btf/vmlinux` exists)
- rust (stable + nightly, with `rust-src` for the nightly toolchain)
- [bpf-linker](https://github.com/aya-rs/bpf-linker) (install the prebuilt release binary, not
  via `cargo install`, to avoid LLVM version mismatches with your system LLVM)
- `bpftool` and [`aya-tool`](https://github.com/aya-rs/aya/tree/main/aya-tool) (only needed to
  regenerate `sfp-ebpf/src/vmlinux.rs`, see below)

### regenerate vmlinux.rs

`sfp-ebpf/src/vmlinux.rs` is generated from your kernel's BTF and is gitignored, since it must
match the exact kernel you're building on. Regenerate it with:

```
make vmlinux
```

---

### cli flags

| flag          | description                                                |
| ------------- | ---------------------------------------------------------- |
| `--files`     | print live per-file latency: `pid / filename / latency_ns` |
| `--histogram` | accumulate into latency buckets, print histogram on exit   |
