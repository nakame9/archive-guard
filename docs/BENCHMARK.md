# Đo độ chính xác của ArchiveGuard

Tài liệu này ghi lại **những gì đã đo được**, **những gì chưa đo**, và **cách tự đo**. Mọi con số đều kèm
khoảng tin cậy 95% (Wilson), vì với vài chục đến vài trăm mẫu, một tỷ lệ đơn lẻ dễ gây hiểu lầm.

## Công cụ

```bash
python -m archive_guard.benchmark --malicious mau_doc/ --benign phan_mem_sach/ -p infected --out ketqua
```

- Mỗi file dưới hai thư mục là một mẫu. Thư mục con đầu tiên là **tên nhóm**: họ mã độc
  (`mau_doc/AgentTesla/…`) hoặc nhóm phần mềm sạch (`phan_mem_sach/thong-dung/…`).
- Kết quả: precision, recall, F1, tỷ lệ báo nhầm (FPR) ở hai ngưỡng (≥ ĐÁNG NGỜ và = NGUY HIỂM),
  recall theo họ, FPR theo nhóm, **danh sách từng ca báo nhầm và bỏ sót** kèm luật gây ra, xuất ra `.md` và `.json`.
- Mỗi kết quả ghi kèm phiên bản ArchiveGuard, `rules_version` (và từng thành phần), hệ điều hành, phiên bản
  Python, số CPU, thời gian trung vị/p95/max mỗi mẫu. Chỉ so sánh hai lần đo có cùng thành phần luật mà bạn
  không cố ý thay đổi.
- Kết quả được tách theo **lớp phát hiện**. Dòng **"Không dùng mã băm"** mô phỏng mã độc *mới*, chưa có trong
  danh sách mã băm. Đây là dòng phản ánh đúng năng lực heuristic, vì mẫu lấy từ MalwareBazaar gần như chắc chắn
  đã nằm trong danh sách mã băm, khiến dòng "Tất cả" cao một cách tự nhiên.

## Kết quả 1 – Báo nhầm trên phần mềm sạch (đã đo, 2026-10-30, bản 0.4.0)

**Bộ dữ liệu:** 109 file nén thật (585 MB, 22.209 file con) tải từ PyPI và npm, chủ yếu là bản Windows có
`.exe/.dll/.sys`. Danh sách và SHA-256 từng file: [`benchmark/benign-corpus.txt`](../benchmark/benign-corpus.txt).
Kết quả thô: [`benchmark/results-2026-10-30-benign.md`](../benchmark/results-2026-10-30-benign.md).

| Nhóm | Số mẫu | Bị gắn ≥ ĐÁNG NGỜ | Bị gắn NGUY HIỂM |
|---|---|---|---|
| **Phần mềm thông dụng** (numpy, pandas, cryptography, PyQt/PySide, pygame, esbuild, ruff…) | 93 | **8,6%** (KTC 95%: 4,4%–16,1%) | **0%** (0%–4,0%) |
| **Công cụ hai mặt**: hợp pháp nhưng làm đúng việc mã độc làm (hook bàn phím, tiêm tiến trình, terminal ẩn, kiểm thử xâm nhập: pynput, frida, pymem, impacket, AutoHotkey…) | 16 | 62,5% (38,6%–81,5%) | 6,2% (1,1%–28,3%) |
| Tất cả | 109 | 16,5% (10,7%–24,6%) | 0,9% (0,2%–5,0%) |

- **Lớp mã băm** (20.772 mã từ MalwareBazaar) gây **0** báo nhầm.
- Thời gian quét: trung vị 0,16 giây/mẫu, lâu nhất 25,7 giây (pyside6, file nén 78 MB).

**Ý nghĩa:** với phần mềm thông dụng, kết luận **NGUY HIỂM chưa sai lần nào** (cận trên 4%), còn
**ĐÁNG NGỜ thì cứ khoảng 12 gói có 1 gói bị gắn nhầm**. Vì vậy ĐÁNG NGỜ nên được hiểu là "cần xem lại", không phải "có mã độc".

### Nguyên nhân từng ca báo nhầm ở phần mềm thông dụng (8 ca)

| Mẫu | Luật | Nguyên nhân gốc | Loại lỗi |
|---|---|---|---|
| ruff, biome (trình biên dịch Rust) | `BACKDOOR.KNOWN_RAT` | Chuỗi `dcrat` (tên một họ RAT) khớp **bên trong** từ khác trong file nhị phân; luật không kiểm tra ranh giới từ | **Lỗi luật** – sửa được |
| esbuild | `RANSOM.NOTE` | `.onion` và "decryption key" là chuỗi bình thường trong thư viện mạng/mã hóa của Go | **Lỗi luật** – chuỗi quá chung chung |
| pygame (SDL2), pyside6 (Qt), wxpython | `KEYLOG.API` | Thư viện giao diện nào cũng đọc phím, cửa sổ đang mở và clipboard – đúng tổ hợp API của keylogger | Giới hạn bản chất của heuristic |
| pywin32 | `INJECT.PROCESS`, `KEYLOG.API`, `WORM.NETWORK` | Bọc gần như toàn bộ Windows API | Giới hạn bản chất |
| electron-winstaller (Squirrel) | `DOWNLOAD.API`, `PERSIST.AUTOSTART` | Bộ cập nhật tự động hợp pháp: tải bản mới và tự chạy khi khởi động | Giới hạn bản chất |

Ở nhóm công cụ hai mặt, 10/16 bị gắn cờ, chủ yếu vì `KEYLOG.API` và `INJECT.PROCESS`: chức năng chính của
các công cụ này *chính là* hook bàn phím hay tiêm mã. Ca NGUY HIỂM duy nhất là **impacket**, bộ công cụ kiểm thử
xâm nhập có chứa script trích xuất mật khẩu và xóa shadow copy. Heuristic không phân biệt được ý định, chỉ phân
biệt được khả năng.

### Hạn chế của phép đo này

- **Thiên lệch chọn mẫu:** chỉ có gói lập trình (PyPI/npm), chưa có phần mềm người dùng phổ thông (game, bộ cài
  ứng dụng, tài liệu Office/PDF), vốn là thứ hay được tải về dạng file nén.
- **n = 109:** khoảng tin cậy còn rộng; muốn cận trên dưới 1% cần khoảng 400 mẫu sạch liên tiếp không bị gắn cờ.
- **Bộ này đã được dùng để chỉnh luật** ở vòng 2 bên dưới, nên số liệu "sau khi sửa" trên bộ này bị thiên lệch.
  Số liệu khách quan là số đo trên bộ kiểm tra riêng.

## Vòng 2 – Sửa 2 lỗi luật, kiểm tra trên bộ chưa từng dùng (2026-10-31, bản 0.8.0)

**Hai thay đổi** (chỉ hai, đã chọn từ vòng 1 trước khi nhìn bộ kiểm tra):

1. `BACKDOOR.KNOWN_RAT`: tên họ mã độc chỉ được tính khi **đứng đầu một từ** (ký tự đứng trước không phải chữ/số;
   kiểm tra cả ASCII lẫn UTF-16 và cả ở ranh giới giữa hai khúc quét). Phía sau tên được tự do (`DcRatBuilder`).
2. `RANSOM.NOTE`: phải có **cả lời đòi tiền chuộc** ("your files have been encrypted", "decrypt your files"…)
   **lẫn cách trả tiền/liên lạc** (bitcoin, monero, .onion, Tor, decryptor…). Trước đây hai chuỗi bất kỳ trong một
   danh sách chung là đủ, nên `.onion` + "decryption key" trong thư viện mạng của esbuild bị gắn nhầm.

**Phương pháp:** dựng một **bộ kiểm tra mới** gồm 81 gói ([`benchmark/holdout-corpus-1.txt`](../benchmark/holdout-corpus-1.txt),
không trùng gói nào với bộ cũ), đo nó bằng **luật cũ trước**, rồi mới đo bằng luật mới. Bộ kiểm tra không được
dùng để chọn hay chỉnh thay đổi nào.

| Bộ dữ liệu | Nhóm | Trước (0.7.0) | Sau (0.8.0) |
|---|---|---|---|
| **Bộ kiểm tra mới** (khách quan) | Thông dụng, 71 gói | 11,3% (5,8–20,7%) | **4,2%** (1,4–11,7%) |
| | Thông dụng, gắn NGUY HIỂM | 0% | 0% (0–5,1%) |
| | Hai mặt, 10 gói | 30% | 30% |
| Bộ cũ (đã dùng để chỉnh, thiên lệch) | Thông dụng, 93 gói | 8,6% | 6,5% |
| | Hai mặt, 16 gói | 62,5% | 62,5% |

Kết quả thô: [`results-2026-10-31-holdout-before.md`](../benchmark/results-2026-10-31-holdout-before.md),
[`…-holdout-after.md`](../benchmark/results-2026-10-31-holdout-after.md),
[`…-benign-after.md`](../benchmark/results-2026-10-31-benign-after.md).

**Đọc kết quả cho đúng:**

- Trên bộ kiểm tra, **5/5 ca `KNOWN_RAT` biến mất** (uv, turbo, rspack, tauri, jiter: đều là file nhị phân Rust
  có chuỗi ghép kiểu `…ed` + `crates`). Đây là bằng chứng chính, vì cơ chế khớp đúng loại lỗi đã sửa.
- Với 71 mẫu, khoảng tin cậy trước và sau **vẫn chồng lên nhau**, nên riêng con số chưa đủ khẳng định về mặt thống kê.
- **Recall chưa đo** (xem Kết quả 2). Thay đổi chỉ được kiểm chứng bằng test: các mẫu thử có tên họ mã độc thật
  và thư đòi tiền chuộc thật vẫn bị bắt; một kiểu thư mới ("Send Monero to get the decryptor") trước bị sót, giờ bắt được.

**Còn tồn tại, để dành cho vòng sau** (cần một bộ kiểm tra thứ ba):

| Mẫu | Luật | Nguyên nhân |
|---|---|---|
| ruff (bộ cũ) | `BACKDOOR.KNOWN_RAT` | Chuỗi `#\d` + `crates` → `\dcrates`: `dcrat` đứng sau dấu `\` nên vẫn là "đầu từ". Tên `DcRat` quá ngắn; sửa triệt để cần so khớp phân biệt hoa/thường, có rủi ro làm sót mã độc nên chờ có số liệu recall |
| pip, virtualenv (bộ kiểm tra) | `BACKDOOR.REVERSE_SHELL` | `pty.spawn(` trong một đoạn ví dụ của thư viện `rich` mà pip đóng gói kèm. Cùng kiểu yếu điểm: luật mức HIGH dựa vào **một chuỗi đơn lẻ** |
| cmake, pygame, Qt, wxPython | `KEYLOG.API` | Thư viện giao diện dùng đúng tổ hợp API của keylogger; giới hạn bản chất của heuristic |

## Vòng 3 – Tách khả năng và hành vi (2026-10-31, bản 0.12.0)

**Vấn đề:** 62,5% công cụ hai mặt bị gắn cờ (vòng 1). Gần như toàn bộ do **một** luật "khả năng" đứng một mình:
`KEYLOG.API` (pynput, keyboard, AutoHotkey, pygame, Qt…) và `INJECT.PROCESS` (frida, pymem, debugpy). Có
`SetWindowsHookExA` chỉ chứng minh chương trình *có thể* bắt phím, không chứng minh nó là keylogger.

**Thay đổi** (thiết kế từ các ca báo nhầm ở vòng 1–2, trước khi dựng bộ kiểm tra thứ ba):

1. **Tách severity và confidence**, gắn mã MITRE ATT&CK cho từng luật (`RULE_META`). 9 luật là *khả năng*
   (`confidence: low`); một mình chúng không gắn cờ trừ khi một file có khả năng ở ≥ 3 nhóm hành vi.
2. **Luật ngữ cảnh** đòi khả năng + bằng chứng bổ trợ trong cùng file: `KEYLOG.EXFIL` (bắt phím + gửi ra ngoài),
   `STEAL.EXFIL`, `INJECT.LOADER` (tiêm mã + né máy ảo/tải payload).
3. **NGUY HIỂM cần ≥ 2 chỉ dấu độc lập** (trừ mã băm/ClamAV/YARA critical); một luật HIGH đơn lẻ dừng ở ĐÁNG NGỜ.
4. **So khớp theo token:** tên họ mã độc không được nối tiếp bằng chữ thường (`dcrates` ≠ `DcRat`, nhưng
   `DcRatBuilder` vẫn khớp). Sửa ca ruff còn tồn tại từ vòng 2.
5. `BACKDOOR.REVERSE_SHELL` cần cả phần mở shell **và** phần kết nối mạng. Sửa ca pip/virtualenv (`pty.spawn(`).

**Hiệu chỉnh ngưỡng** chỉ dùng hai bộ đã thấy (190 gói). Trên đó, file chỉ có khả năng chứa tối đa 2 nhóm
(Squirrel `Setup.exe`: tải file + tự khởi động); mọi ngưỡng từ 2 đến 99 cho cùng kết quả. Chọn **3**: giá trị
thấp nhất (giữ recall) mà vẫn cao hơn mức lớn nhất đã thấy ở phần mềm sạch.

**Phương pháp kiểm tra:** bộ kiểm tra thứ ba gồm 70 gói ([`benchmark/holdout-corpus-2.txt`](../benchmark/holdout-corpus-2.txt),
không trùng bộ nào trước), đo bằng **luật cũ 0.11.0 trước**, rồi mới đo bằng 0.12.0. Recall chỉ được kiểm tra bằng
22 mẫu **tổng hợp** (`tests/positives.py`, chuỗi vô hại theo kiểu mã độc phổ biến) – xem giới hạn bên dưới.

| Bộ dữ liệu | Nhóm | Trước (0.11.0) | Sau (0.12.0) |
|---|---|---|---|
| **Bộ kiểm tra 3** (khách quan) | Thông dụng, 51 gói | 5,9% (2,0–15,9%) | **2,0%** (0,3–10,3%) |
| | Hai mặt, 19 gói | 10,5% (2,9–31,4%) | 10,5% (2,9–31,4%) |
| | Gắn NGUY HIỂM, 70 gói | 0% | 0% (0–5,2%) |
| Mẫu tổng hợp, 22 mẫu | ≥ ĐÁNG NGỜ | 22/22 | **22/22** |
| | NGUY HIỂM | 5/22 | 8/22 |
| Bộ 1 (đã dùng để chỉnh, thiên lệch) | Thông dụng, 93 gói | 6,5% | 2,2% |
| | Hai mặt, 16 gói | 62,5% (38,6–81,5%) | **6,2%** (1,1–28,3%) |
| Bộ kiểm tra 2 (đã thấy ở vòng 2, thiên lệch) | Thông dụng, 71 gói | 4,2% | 0% (0–5,1%) |
| | Hai mặt, 10 gói | 30% | 20% |

Kết quả thô: [`results-2026-10-31-holdout2-before.md`](../benchmark/results-2026-10-31-holdout2-before.md),
[`…-holdout2-after.md`](../benchmark/results-2026-10-31-holdout2-after.md),
[`…-v3-benign.md`](../benchmark/results-2026-10-31-v3-benign.md), [`…-v3-holdout1.md`](../benchmark/results-2026-10-31-v3-holdout1.md).

**Đọc kết quả cho đúng:**

- Con số **62,5% → 6,2%** đo trên bộ đã dùng để thiết kế thay đổi, nên lạc quan. Nó cho thấy cơ chế xử lý đúng
  loại lỗi nhắm tới: 9/10 ca hai mặt biến mất, ca còn lại là impacket (chứa thật lệnh trích xuất mật khẩu).
- Trên bộ kiểm tra khách quan, nhóm hai mặt **không đổi**: hai ca báo nhầm ở đó thuộc loại khác, không phải khả năng
  đơn lẻ (masky: file `.exe` bị nén entropy cao; regedit: script `.wsf`). Nhóm thông dụng giảm 3 → 1 ca
  (playwright: `DOWNLOAD.API`; pygame-ce: `KEYLOG.API`). Khoảng tin cậy trước/sau vẫn chồng lên nhau.
- **Không ca báo nhầm nào ở mức NGUY HIỂM** trên cả ba bộ ngoài impacket.
- **Đánh đổi recall đã biết:** mã độc chỉ để lộ **một** khả năng (vd. chỉ có `SetWindowsHookEx`, chuỗi gửi dữ liệu
  bị mã hóa) giờ không bị heuristic gắn cờ. Mã băm/YARA/ClamAV không bị ảnh hưởng. Chưa đo được tác động này
  trên mã độc thật (Kết quả 2).

**Còn tồn tại** (không chỉnh trên bộ kiểm tra 3 để giữ nó khách quan):

| Mẫu | Luật | Nguyên nhân |
|---|---|---|
| bufbuild-buf (bộ kiểm tra 3) | `DOWNLOAD.EXEC_PS` | File nhị phân Go chứa đủ chuỗi tải + chạy PowerShell; một luật confidence `high` đơn lẻ |
| masky (bộ kiểm tra 3) | `PACKER.ENTROPY` | Công cụ kiểm thử xâm nhập kèm `.exe` bị nén |
| regedit (bộ kiểm tra 3), pywin32, electron-winstaller | `NAME.RISKY_TYPE` | Script `.wsf/.sct/.lnk` hợp pháp; giữ ở `medium` vì đây là kiểu phát tán mã độc rất phổ biến (T1204.002) |
| impacket, bloodhound, pypykatz | `STEAL.CREDENTIAL_DUMP` | Công cụ tấn công thật – gắn cờ là đúng về nội dung, sai về ý định |

## Vòng 4 – Luật YARA cộng đồng (2026-11-01, bản 0.15.0)

**Thay đổi:** đóng gói 140 file luật `crime_*`/`mal_*` (≈ 275 luật) của
[signature-base](https://github.com/Neo23x0/signature-base) – Detection Rule License 1.1, xem
`archive_guard/data/rules/signature-base/README.md`. Bỏ 2 file khác giấy phép (CC BY-NC 4.0, GPL-3.0), không lấy
luật chung `gen_*` và luật công cụ tấn công `hktl_*`. Mức độ suy từ `score` (≥ 80 → NGUY HIỂM). Yara-Rules
(GPL-2.0) không đóng gói; vẫn dùng được qua `--yara`.

**Báo nhầm** (chọn luật trên bộ 1 + bộ kiểm tra 1, đo trên bộ kiểm tra 3):

| Bộ | Số gói | Luật cộng đồng khớp | Kết luận thay đổi |
|---|---|---|---|
| Bộ 1 + bộ kiểm tra 1 (dùng để chọn) | 190 | 0 | 0 |
| Bộ kiểm tra 3 | 70 | 0 (KTC 95% của tỷ lệ báo nhầm: 0–5,2%) | 0 |

Thời gian quét tăng khoảng 15–40% (bộ 1 + bộ kiểm tra 1: 66 → 93 giây). **Recall chưa đo:** signature-base
tập trung vào APT và công cụ tấn công, chỉ có luật cho vài họ trong danh sách (GuLoader, Amadey, NanoCore, Quasar,
njRAT, LockBit, Mirai…); AgentTesla, Formbook, Lumma, XWorm… không có luật. Tác động thật cần đo theo Kết quả 2.

## Vòng 5 – Office, LNK, PowerShell mã hóa, cấu trúc ZIP (2026-11-03, bản 0.17.0)

**Thay đổi:** giải nén mã nguồn VBA (kiểm chứng bằng ví dụ 3.2.2 của đặc tả MS-OVBA) để tìm macro tự chạy + gọi
lệnh; template/đối tượng Office tải từ ngoài; đọc cấu trúc `.lnk` (đích LOLBin, tham số đệm); giải mã PowerShell
`-EncodedCommand`; ZIP có entry chồng nhau hoặc bị giấu khỏi danh mục; ký tự điều khiển trong tên; dữ liệu entropy
gần tối đa (chỉ là *khả năng*). Nguồn mã băm thứ hai: URLhaus; VirusTotal tùy chọn.

| Bộ | Trước (0.16.0) | Sau (0.17.0) |
|---|---|---|
| Bộ kiểm tra 3 (70 gói, khách quan): ≥ ĐÁNG NGỜ / NGUY HIỂM | 3 / 0 | **3 / 0** (không gói nào đổi kết luận) |
| Bộ 1 + bộ kiểm tra 1 (190 gói, dùng để chỉnh) | 5 / 1 | 5 / 1 (không gói nào đổi kết luận) |
| 28 mẫu tổng hợp (6 mẫu mới): ≥ ĐÁNG NGỜ | 25/28 | **28/28** |
| 28 mẫu tổng hợp: NGUY HIỂM | 9/28 | 11/28 |

- Các bộ dò mới khớp **0 lần** ở mức gắn cờ trên 260 gói sạch. Luật entropy (mức khả năng, không gắn cờ) khớp dữ liệu
  mã hóa của pyarmor và icon `.icns` ở bộ chỉnh (đã loại `.icns`), và một font PostScript `.pfb` ở bộ kiểm tra 3
  (không chỉnh theo bộ kiểm tra).
- 3 mẫu tổng hợp trước đây bị bỏ sót hoàn toàn: template từ xa, entry ZIP bị giấu, entry chồng nhau. Mẫu tổng hợp do
  chính người viết luật tạo ra: chỉ chứng minh luật hoạt động như thiết kế, **không** phải recall trên mã độc thật.
- Không làm, vì khó tránh báo nhầm: "nhiều entry tên ngẫu nhiên" (bộ nhớ đệm, object Git, file băm tên trong gói
  phần mềm), "mã hóa tên file lạ" (file ZIP tạo trên Windows tiếng Việt/Trung/Nhật thường không bật cờ UTF-8), phát hiện
  obfuscation JavaScript chung (JS đã minify trong gói npm).

## Vòng 6 – Bộ kiểm tra 4, đo nguyên trạng (2026-11-30, bản 0.19.0)

**Mục đích:** bộ phần mềm sạch thứ tư cho M2, đo luật 0.19.0 (gồm quy tắc byte lạ trong ZIP) trên các gói chưa
từng dùng. **Không sửa luật nào** theo bộ này.

**Phương pháp:** 75 gói ([`benchmark/holdout-corpus-3.txt`](../benchmark/holdout-corpus-3.txt): 51 thông dụng, 24
công cụ hai mặt; 54 file là bản Windows), không trùng tên gói nào với 3 bộ trước. Danh sách ứng viên và quy tắc chọn
file (bản mới nhất; wheel `win_amd64` trước, rồi wheel thuần, rồi sdist; bỏ file > 150 MB) cố định trước khi đo. Đo
trên Windows 11, Python 3.13, không ClamAV, có YARA. Kết quả đầy đủ:
[`results-2026-11-30-holdout3-v0.19.0.md`](../benchmark/results-2026-11-30-holdout3-v0.19.0.md).

| Bộ kiểm tra 4 (75 gói) | Kết quả |
|---|---|
| ≥ ĐÁNG NGỜ | 2/75 = **2,7%** (KTC 95%: 0,7–9,2%); thông dụng 1/51, hai mặt 1/24 |
| NGUY HIỂM | **0/75** (0–4,9%) |
| CHƯA QUÉT ĐỦ | 0/75 |
| ZIP còn byte chưa giải thích | **0/53** (0–6,8%) |

Hai ca gắn cờ, cùng nhóm luật PowerShell mã hóa (không chỉnh theo bộ kiểm tra):

- `nx-win32-x64-msvc` 24.1.0 (thông dụng) → `EXEC.PS_HIDDEN`: binary native của Nx chứa chuỗi `-encodedcommand` và
  `frombase64string`.
- `pywinrm` 0.5.0 (hai mặt) → `EXEC.PS_ENCODED`: thư viện chạy PowerShell từ xa, tự mã hóa lệnh base64 (lệnh giải mã
  được: `Write-Error "Error"`). Đây đúng là khả năng của công cụ.

## Kết quả 2 – Phát hiện mã độc thật (recall): **CHƯA ĐO**

Đây là con số quan trọng nhất và hiện **chưa có**. Lý do: môi trường phát triển không tải được mẫu mã độc,
và việc đó chỉ nên làm trong máy ảo cách ly. Trước khi có số liệu, mọi nhận định về khả năng phát hiện
mã độc bị **obfuscate, pack, mã hóa hoặc chưa có chữ ký** đều chỉ là suy luận từ cơ chế hoạt động:

| Tình huống | Dự đoán (chưa kiểm chứng) | Lý do |
|---|---|---|
| Mẫu đã có trên MalwareBazaar | Gần 100% | Trùng mã băm |
| Mã độc mới, không pack, dạng script hoặc .exe | Trung bình | Chuỗi API/hành vi còn lộ |
| Mã độc bị pack (UPX, Themida…) | Chỉ ở mức ĐÁNG NGỜ | Chỉ biết là "đã pack", không biết bên trong làm gì |
| Mã độc .NET bị obfuscate, payload tải về lúc chạy, macro Office | Thấp | Chuỗi bị giấu; không có phân tích động |

### Cách tự đo recall (khoảng 1–2 giờ)

> ⚠️ Chỉ làm trong **máy ảo cách ly**: không thư mục chia sẻ, không đăng nhập tài khoản cá nhân, chụp snapshot
> trước và khôi phục sau khi xong. ArchiveGuard không chạy file nào, nhưng bản thân các mẫu là mã độc thật.
> Không chạy trên máy cá nhân hay GitHub Actions.

1. **Lấy mẫu** (cần Auth-Key MalwareBazaar, cùng khóa với `--update-hashes`):

   ```bash
   python benchmark/lay_mau.py --toi-dang-o-may-ao --out mau_doc --moi-ho 10
   ```

   Mỗi họ trong `archive_guard/malwarebazaar.py` lấy 10 mẫu mới nhất của 30 ngày gần đây (≈ 200 mẫu), giữ nguyên
   ZIP mật khẩu `infected`, và **chia theo thời gian**: nửa cũ hơn vào `mau_doc/chinh/` (dùng để chỉnh luật), nửa
   mới hơn vào `mau_doc/kiemtra/` (chỉ để đo). `--thu` liệt kê mà không tải.
2. **Đo trên cả hai phần bằng luật hiện tại, trước khi sửa gì:**

   ```bash
   python -m archive_guard.benchmark --malicious mau_doc/chinh -p infected --out ketqua_chinh
   python -m archive_guard.benchmark --malicious mau_doc/kiemtra -p infected --out ketqua_kiemtra
   ```

3. **Gửi lại** `ketqua_*.md`/`.json` và `mau_doc/danh_sach.csv` (chỉ chứa tên file, mã băm, luật đã khớp),
   **không** gửi mẫu. Con số công bố là dòng **"Không dùng mã băm"** của `ketqua_kiemtra`: mẫu MalwareBazaar gần
   như chắc chắn đã có trong danh sách mã băm, nên dòng "Tất cả" cao một cách tự nhiên.
4. **Chỉnh luật** chỉ dựa trên `ketqua_chinh`; rồi đo lại `kiemtra` đúng một lần với luật mới. Lặp lại thì cần
   một lượt mẫu mới hơn (chạy lại bước 1 vài tuần sau), vì `kiemtra` đã bị nhìn thấy.

## Tái hiện các phép đo báo nhầm

Bốn manifest trong `benchmark/` ghi nhóm, tên file, SHA-256 và nguồn (`pypi:tên==phiên_bản` hoặc
`npm:tên@phiên_bản`) của từng gói. Tải lại đúng từng byte (mã băm được kiểm tra) rồi chạy công cụ:

```bash
python benchmark/tai_bo_sach.py benchmark/benign-corpus.txt phan_mem_sach/
python -m archive_guard.benchmark --benign phan_mem_sach/ --no-clamav --out ketqua
```

Bộ mẫu dương tính tổng hợp: `python benchmark/dung_mau_tong_hop.py tonghop/` rồi `--malicious tonghop/`.
Quy trình đo trước/sau khi sửa luật: [CONTRIBUTING.md](../CONTRIBUTING.md#đo-báo-nhầm-trước-khi-gửi-pr-đổi-luật).
