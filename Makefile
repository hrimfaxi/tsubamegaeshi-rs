.PHONY: all build release clean run run-with

all: build

build:
	cargo build

release:
	cargo build --release

clean:
	cargo clean

run:
	cargo run

run-with:
	cargo run -- $(ARGS)
