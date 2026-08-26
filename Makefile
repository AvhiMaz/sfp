.PHONY: build test clean format check run

build:
	cargo build

test:
	cargo test

clean:
	cargo clean

format:
	cargo +nightly fmt --all

check:
	cargo clippy

run:
	sudo -E env HOME=$(HOME) PATH=$(PATH) cargo run -- $(ARGS)

vmlinux:
	aya-tool generate file path dentry qstr > sfp-ebpf/src/vmlinux.rs
