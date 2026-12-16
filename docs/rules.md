Run this before every commit. Clippy with -D warnings turns lint warnings into errors, so problems cannot pile up:

```
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
```

Optional: put it in ```.git/hooks/pre-commit``` (and chmod +x it) so git runs it.


### Useful launchd commands while developing

```sh
sudo launchctl print system/com.kidlock.daemon | head -20   # state, pid, last exit code
sudo launchctl kickstart -k system/com.kidlock.daemon       # restart it
tail -f /Library/Logs/kidlock/daemon.log                     # watch its output
```
