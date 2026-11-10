default:
    just -l

build:
    cargo odra build

test:
    cargo odra test
    cargo test -p permit2-cli

test-casper:
    cargo odra test -b casper

lint:
    cargo fmt --all
    cargo clippy --workspace --all-targets -- -D warnings

cli *ARGS:
    cargo run -p permit2-cli --bin permit2-cli -- {{ARGS}}
