# Chuẩn bị chốt mã — candidate RC1

Ngày cập nhật: 18/12/2026. Trạng thái hiện tại và bằng chứng xác minh ở [BAN-GIAO.md](BAN-GIAO.md) và [KET-QUA-CHOT-KY-THUAT.md](KET-QUA-CHOT-KY-THUAT.md). Source/test sản phẩm ở workspace gốc giữ nguyên; candidate được tái tạo riêng từ base + patch. PDF/slide/demo plan tiếp tục hoãn theo yêu cầu.

API đã chạy bằng **Postman Desktop 12.40.3 Collection Runner**, 10 request / 19 assertion PASS sau cổng coverage; xem [ảnh và hồ sơ Desktop](POSTMAN-DESKTOP.md). Native run JSON export bị yêu cầu nâng gói; giữ ảnh/văn bản gốc và dữ liệu ghi nhận từ UI, không khai là native export. CLI/E2E → k6 smoke → load đã chạy lại PASS sau cùng cổng này; Newman riêng lẻ không thay Desktop.

Cổng hiện hành: Unit 657 PASS, regression measurement v2 1.848 PASS/8 SKIP, bổ sung 336 PASS. [Coverage Unit/Integration](CONG-COVERAGE-UNIT-INTEGRATION.md) >90% statement và tổng hợp ở cả ba package. Xác minh checkout sạch được ghi riêng trong `latest-clean-checkout.json`: clone mới, cache rỗng, ba venv và DB mới trên WSL hiện có; không phải cài OS mới. Candidate 495 file và ZIP RC1 không đổi; 21 case thêm nằm trong `kiem-thu/tests-course`, cần bàn giao cùng repo.

## Nhận diện bản mã

- Base: `fc2c43f98ed027cc354e995fa9657bedc85e0652`.
- Manifest candidate v2 SHA-256: `de330282dbd795957ba78eae5bc307369673ea791324a3cc43fbdab166a62759`.
- Gói [AEGISX-CANDIDATE-RC1.zip](candidate/AEGISX-CANDIDATE-RC1.zip) chứa `source/` với đủ 495 file, `candidate-manifest.json` và patch LF cho Linux. Các quyền executable được ghi trong metadata ZIP; công cụ giải nén cần giữ quyền này.
- Hash ZIP và kiểm chứng tại [release-readiness.json](candidate/release-readiness.json). Đã tái dựng từ Git archive của base, kiểm hash baseline, `git apply --check`, áp patch thật trong thư mục tạm, kiểm lại 495 hash candidate và Python AST; đọc lại ZIP kiểm CRC/hash.
- Các test bổ sung nằm trong repo tại `kiem-thu/tests-course/` và `kiem-thu/tests-independent/`; runner nằm ở `kiem-thu/scripts/`. ZIP candidate chỉ đóng băng source sản phẩm và test kế thừa, **không phải gói cài đặt độc lập chứa venv/DB/công cụ hay toàn bộ hồ sơ kiểm thử**. Khi bàn giao cần giữ cả thư mục `kiem-thu` cùng repository.

## Phạm vi thay đổi đã có bằng chứng

| File | Loại thay đổi | Căn cứ |
|---|---|---|
| `apps/api/src/aegisx_api/services/telemetry_ingestion.py` | Sửa sản phẩm: duplicates đếm từng phần tử bị lặp, kể cả UUID có sẵn lặp nhiều lần | QA-007, các case AX-API-001..004; hợp đồng candidate `accepted + duplicates = N` |
| `apps/api/tests/integration/test_postgres_execution.py` | Sửa oracle score 20 → low theo policy trung tâm | QA-004; không sửa rule sản phẩm |
| `apps/api/tests/integration/test_postgres_ingestion.py` | Sửa oracle score 5 → informational theo policy trung tâm | QA-005; không sửa rule sản phẩm |
| `apps/api/tests/services/test_behavior.py` | V2 await refresh quan hệ ORM trước khi đọc | TEST-011; giữ nguyên assertion `len == 1` |

Lịch sử v1: full regression 1.848 PASS/8 SKIP, bổ sung/độc lập lúc đó 315 PASS. V2 thêm refresh trong test; file sản phẩm v1/v2 trùng byte. Các run partial lỗi fixture, 187-case remainder/retest và CLI-measure cũ được giữ riêng, không dùng cho cổng Unit/Integration mới. Bộ bổ sung hiện tại 336 PASS; xem run hiện hành và lần xác minh sạch ở BAN-GIAO.

## Cách kiểm lại trước mỗi lần đóng gói

1. Dùng checkout/môi trường mới, dependency frozen và DB test riêng theo [runbook](CHAY-LAI-DOT-HOAN-THIEN.md). Đối chiếu candidate sau chuẩn bị với manifest v2; metadata thời gian/source trong manifest mới có thể khác, nhưng nội dung 495 file phải khớp. Không ghi đè manifest hoặc Run ID lịch sử để giả cùng phiên bản.
2. Chạy Unit → full Integration/regression → extra → đo/gộp coverage Unit/Integration >90% → Postman Desktop → CLI/E2E → k6 smoke → load; giữ Run ID/exit/JUnit và log mới. Newman là bước bổ sung, không thay Desktop. Không dời cổng coverage sang sau performance.
3. Rà kết quả, giải thích 8 SKIP theo môi trường/phạm vi. Nhánh hiện <90% phải giữ là giới hạn hoặc bổ sung test nếu chốt mục tiêu branch >90%. Không đổi expected, timeout hay exclusions chỉ để vượt gate.
4. Khi đổi mã hay test, tạo revision/gói mới và đo lại phần bị ảnh hưởng; không sửa ZIP RC1 tại chỗ. Chốt manifest và hash của bản thực sự nộp sau lượt xác minh.

Thông tin nhóm đã xác nhận ở [THANH-VIEN.json](THANH-VIEN.json). Đã lập phân công phụ trách kỹ thuật cho đợt rà soát/bàn giao; không gán người đã thực hiện run lịch sử. PDF, slide và demo plan ngoài phạm vi cập nhật lần này; cần hoàn thiện riêng trước khi gọi là bản nộp cuối.

## Duy trì Excel

Sau khi chạy updater/finalizer cũ nếu cần, chạy tiếp `python -B kiem-thu/scripts/update_course_members_and_rationale.py` để giữ roster và sheet giải thích từ nguồn hiện hành; script sao lưu Excel trước khi ghi. Đợt hiện tại không chạy finalizer tạo lại PDF/slide. Seal hồ sơ mới phải được lập sau mọi chỉnh sửa; seal lịch sử giữ riêng, không sửa hash bằng chứng cũ.
