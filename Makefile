.PHONY: all ui build release test lint demo install clean

all: ui release

ui:
	cd ui && npm ci && npm run build

build:
	cargo build

release:
	cargo build --release

test:
	cargo test --workspace

lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings

demo: release
	./target/release/leash demo --delay-ms 1200

install: ui
	cargo install --path crates/leash-cli --locked

clean:
	cargo clean
	rm -rf ui/node_modules
