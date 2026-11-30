#!/bin/bash -eu
# Theo docs/build-integration/python_lang.md của ClusterFuzzLite: đóng gói fuzzer bằng pyinstaller vào $OUT.
# requirements-dev.txt như job fuzz trong tests.yml: tests/helpers.py (hạt giống) cần pytest
pip3 install --require-hashes -r requirements-dev.txt
pip3 install --no-deps .

# Hạt giống: evasion corpus (tests/evasion.py), giống job fuzz trong tests.yml
python3 tests/fuzz_zip.py --write-seeds "$WORK/seeds"
python3 -c "import pathlib, sys, zipfile
with zipfile.ZipFile(sys.argv[2], 'w') as z:
    [z.write(p, p.name) for p in sorted(pathlib.Path(sys.argv[1]).iterdir())]" "$WORK/seeds" "$OUT/zip_fuzzer_seed_corpus.zip"

# Scanner đọc rules.py/scanner.py (dấu vân tay bộ luật) và data/ lúc chạy: kèm cả thư mục gói vào bản đóng gói
pyinstaller --distpath "$OUT" --workpath "$WORK/pyinstaller" --specpath "$WORK" --onefile --name zip_fuzzer.pkg \
  --add-data "$SRC/archive-guard/archive_guard:archive_guard" tests/fuzz_zip.py

# Không LD_PRELOAD sanitizer: code Python thuần, extension C cài từ wheel không được instrument (theo docs CFLite)
cat > "$OUT/zip_fuzzer" <<'WRAP'
#!/bin/sh
# LLVMFuzzerTestOneInput for fuzzer detection.
this_dir=$(dirname "$0")
"$this_dir/zip_fuzzer.pkg" "$@"
WRAP
chmod +x "$OUT/zip_fuzzer"
