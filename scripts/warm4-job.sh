set -u
echo "== pins at HEAD"
cargo test --release --offline --locked -p mpcs lag_ 2>&1 | grep -E "test result|^test |panicked" | head -12
cargo test --release --offline --locked -p mpcs invert_slice_chunked 2>&1 | grep -E "test result" | head -2
echo "== warm ladder both shapes at HEAD"
bash scripts/verify-warm.sh fibonacci-scale/e12 fibonacci-scale/e16 fibonacci-scale/e18 fibonacci-scale/e20 stream-copy-scale/e12 stream-copy-scale/e20 tapeflood-scale/e12 tapeflood-scale/e14 tapeflood-scale/e16
echo "== warm4 COMPLETE rc=$?"
