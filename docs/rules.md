Run this before every commit. Clippy with -D warnings turns lint warnings into errors, so problems cannot pile up:

```
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
```

Optional: put it in ```.git/hooks/pre-commit``` (and chmod +x it) so git runs it.
