ArchiveGuard 0.19.0 · luật `883e0ea405c4` (heuristic 8eb981986e0b, yara 44960f19d6a9, hashes 30c1506c18fd) · Windows-11-10.0.26200-SP0, Python 3.13.7, 12 CPU

Mẫu: 75 (0 độc, 75 sạch); quét chưa đầy đủ: 0; thời gian/mẫu: trung vị 0.09 s, p95 3.62 s, max 7.95 s

Độ phủ cấu trúc ZIP (mẫu sạch): 0/53 mẫu có ZIP còn byte chưa giải thích được – 0.0% (0.0%–6.8%)

### Dương tính khi kết luận ≥ ĐÁNG NGỜ

| Lớp | TP | FN | FP | TN | Precision | Recall (KTC 95%) | F1 | Tỷ lệ báo nhầm (KTC 95%) |
|---|---|---|---|---|---|---|---|---|
| Tất cả | 0 | 0 | 2 | 73 | 0.0% | – | – | 2.7% (0.7%–9.2%) |
| Không dùng mã băm | 0 | 0 | 2 | 73 | 0.0% | – | – | 2.7% (0.7%–9.2%) |
| Chỉ heuristic | 0 | 0 | 2 | 73 | 0.0% | – | – | 2.7% (0.7%–9.2%) |

### Dương tính khi kết luận = NGUY HIỂM

| Lớp | TP | FN | FP | TN | Precision | Recall (KTC 95%) | F1 | Tỷ lệ báo nhầm (KTC 95%) |
|---|---|---|---|---|---|---|---|---|
| Tất cả | 0 | 0 | 0 | 75 | – | – | – | 0.0% (0.0%–4.9%) |
| Không dùng mã băm | 0 | 0 | 0 | 75 | – | – | – | 0.0% (0.0%–4.9%) |
| Chỉ heuristic | 0 | 0 | 0 | 75 | – | – | – | 0.0% (0.0%–4.9%) |

### Tỷ lệ báo nhầm theo nhóm phần mềm sạch (lớp Tất cả)

| Nhóm | Số mẫu | ≥ ĐÁNG NGỜ | = NGUY HIỂM |
|---|---|---|---|
| common | 51 | 2.0% | 0.0% |
| dual-use | 24 | 4.2% | 0.0% |

### Báo nhầm (mẫu sạch bị gắn cờ)

- `nx-win32-x64-msvc-24.1.0.tgz` (common) → suspicious: EXEC.PS_HIDDEN
- `pywinrm-0.5.0-py3-none-any.whl` (dual-use) → suspicious: EXEC.PS_ENCODED

### Bỏ sót khi không dùng mã băm (mẫu độc bị coi là sạch)

- Không có
