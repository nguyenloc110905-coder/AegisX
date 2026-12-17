# Chạy lại đợt hoàn thiện

Phương án đã được duyệt: **Unit → Integration → coverage Unit/Integration >90% → API → Automation CLI/E2E → Performance**. Cổng coverage bổ sung theo yêu cầu người dùng ngày 17/12/2026. Xác nhận thay UI ở `approval.json`; không cần tạo giao diện web cho đợt này.

## Phiên bản được kiểm thử

Đợt này thực thi trên **candidate snapshot**: commit gốc `fc2c43f98ed027cc354e995fa9657bedc85e0652` cộng [patch](candidate/course-fixes.patch). Patch đồng bộ hai expectation severity với policy hiện hành, sửa duplicate accounting theo từng phần tử request và sửa một test cần await nạp quan hệ ORM trước assertion. Manifest v1 của functional run và manifest v2 của fixture-retest được giữ riêng; file sản phẩm của v1/v2 được đối chiếu byte-identical. Kết quả candidate không được dùng để tuyên bố main chưa áp dụng patch đã hết lỗi.

Mã/test/config gốc được giữ nguyên. Source thực thi nằm trong `~/aegisx-course-20261215/source`; venv dùng lại lockfile của baseline, import code candidate qua PYTHONPATH. Cờ `-I` của subprocess vẫn giữ nguyên; không tự gỡ cách ly để làm đẹp coverage. Các test mới ở `kiem-thu/tests-course/`, bộ độc lập ở `kiem-thu/tests-independent/`.

## Chuẩn bị trên máy sạch

Để xác minh khả năng tái tạo trên một checkout mới, dùng runner sau trong WSL user thường. Đích phải **chưa tồn tại**. Runner clone commit đã commit của repository, lấy base qua Git archive, áp patch, đối chiếu 495 hash candidate, dùng cache rỗng và ba venv mới cài `uv sync --frozen --all-groups`, tạo DB riêng, rồi chạy Unit → full regression/Integration → extra. Nó không sử dụng lại venv, không cập nhật cổng coverage/Desktop và không thay thế việc cài hệ điều hành trên máy mới.

```bash
python3.12 -B kiem-thu/scripts/verify_clean_checkout.py \
  --destination ~/aegisx-clean-YYYYMMDD \
  --uv /duong-dan/uv \
  --postgres-url-file kiem-thu/work/postgres/url.txt
```

URL PostgreSQL chỉ lưu local, không đưa vào Git. Runner mới nằm trong checkout đang làm việc; nội dung sản phẩm/test được lấy từ commit clone và candidate manifest, không sao chép source đang sửa. Setup lỗi hoặc test FAIL đều dừng và giữ log. Bằng chứng mới ở `results/RUN-CLEAN-CHECKOUT-*/`; sau rà soát lưu vào `ho-so/bang-chung/`.

1. Clone repository, dùng Ubuntu/WSL2, user Linux thường, Python 3.12. Cài uv theo `../WSL2.md`; tạo baseline bằng `workspace.py prepare --destination ~/aegisx-baseline`. Đường dẫn checkout có thể khác; chạy script bằng đường dẫn thực tế của checkout.
2. Sync `--frozen --all-groups` cho API/agent/launcher trong baseline theo RUNBOOK. Cài coverage theo `../requirements-measurement.txt` cho **cả ba** venv. Chuẩn bị venv/công cụ là setup, không phải test PASS.
3. Chỉ khi chưa có PostgreSQL test: PowerShell chạy `kiem-thu/scripts/setup_course_postgres.ps1`. Helper tạo container riêng, mật khẩu tổng hợp, DB `aegisx_test`, bind gateway WSL; không sửa hoặc xóa container/DB sản phẩm. Khi URL đã có, helper từ chối ghi đè. Không dùng `down -v`.
4. Trong WSL chạy `python3.12 -B /duong-dan-checkout/kiem-thu/scripts/prepare_course_run.py`. Script kiểm SHA baseline, tạo candidate mới và patch/manifest, từ chối ghi đè snapshot. Venv link chỉ nằm trong bản thực hành.
5. Trong PowerShell cài Newman vào vùng ignored: sao chép hai file `mon-hoc/tooling/package.json` và `package-lock.json` vào `work/course-tools/` rồi chạy `npm.cmd ci --prefix kiem-thu/work/course-tools` để lấy đúng Newman 6.2.3. Nếu chọn cài lần đầu không dùng lock đã cung cấp, dùng `npm.cmd install --prefix kiem-thu/work/course-tools newman@6.2.3` và lưu lock mới. k6 dùng binary 2.4.0 chính thức; đặt dưới `work/course-tools/k6-2.4.0/k6-v2.4.0-windows-amd64/k6.exe`. Bằng chứng phiên bản/hash đợt hiện tại ở `k6-tool-proof.json`. Không coi việc cài dependency là kết quả test.

## Thực thi tuần tự trong WSL

Từ gốc checkout:

```bash
python3.12 -B kiem-thu/scripts/run_course_tests.py unit
python3.12 -B kiem-thu/scripts/run_course_tests.py full --coverage-mode off
python3.12 -B kiem-thu/scripts/run_course_tests.py extra
```

Chạy từng lệnh và chỉ chuyển bước khi exit 0; `full` kiểm gate Unit. `full` tạo DB rỗng mới **mỗi run**, migration trước pytest để các test constraint không phụ thuộc dữ liệu lịch sử. Các case bắt buộc phải PASS; các SKIP native được ghi phạm vi riêng, không coi là PASS. `extra` bao gồm cả 19 case độc lập. Unit là tập con đã phân loại; không cộng 657 case đó một lần nữa vào tổng regression.

## Coverage Unit/Integration — bắt buộc trước API

Đo trên cùng revision candidate, trước khi mở tầng HTTP/API:

```bash
python3.12 -B kiem-thu/scripts/run_course_tests.py measure --suites api --coverage-mode parent
python3.12 -B kiem-thu/scripts/run_course_tests.py measure --suites agent launcher --coverage-mode subprocess
python3.12 -B kiem-thu/scripts/combine_course_coverage.py --unit-integration-only
python3.12 -B kiem-thu/scripts/course_coverage_gate.py
```

Cổng này hợp nhất Unit, full regression measurement và test bổ sung Unit/component/SQLite. Chỉ nhận lượt thành công, đầy đủ, cùng revision; không dùng dataset partial/remainder hoặc CLI-measure riêng, Newman, E2E, k6 để bù tỷ lệ. Các CLI test nội bộ trong regression pytest vẫn là kiểm thử hồi quy của package, không thay Automation CLI/E2E hệ thống.

Phải đạt **statement >90% và coverage.py tổng hợp >90% ở từng API/agent/launcher**; đúng 90% chưa đạt. Nhánh được công bố riêng, không gọi tổng hợp là nhánh. File cổng riêng là `latest-unit-integration-coverage.json`; báo cáo `latest-coverage.json` lịch sử không thay được cổng này. Server HTTP, Newman, CLI/E2E candidate và k6 đều từ chối chạy nếu thiếu cổng hợp lệ. Hash evidence/candidate phải khớp.

Nếu chưa đủ tỷ lệ: đọc HTML/JSON nhánh/dòng thiếu, bổ sung case Unit/Integration có oracle rõ, chạy lại và đo lại; không loại module hoặc nới tiêu chí cho qua.

## API HTTP thật

**Postman Desktop là bước bắt buộc theo yêu cầu mới:** chạy bằng Collection Runner theo [POSTMAN-DESKTOP.md](POSTMAN-DESKTOP.md). Newman bên dưới là lượt tự động hóa bổ sung, ghi `latest-newman.json`; E2E/k6 kiểm bằng chứng Desktop ở `latest-postman-desktop.json`, không dùng Newman thay Desktop. Đã có một run Desktop PASS sau cổng mới, kèm ảnh/văn bản UI và bảng kết quả.

Trong terminal WSL (venv API có sẵn):

```bash
~/aegisx-baseline/source/apps/api/.venv/bin/python -B kiem-thu/scripts/run_course_http.py
```

Server chỉ nhận loopback 8765; có database riêng, không chạy coverage. Đợi readiness rồi từ PowerShell:

```powershell
python -B kiem-thu/scripts/run_course_external.py api
```

Runner yêu cầu functional gate của API/agent/launcher PASS và cổng coverage Unit/Integration >90% hợp lệ. Newman đọc collection/environment Postman đã export, xuất log và JUnit, không xuất body chứa token đăng ký. Lượt Desktop và các bước quan sát kết quả ở tài liệu riêng bên trên; ảnh thực tế đã được lưu, không khai tự động hóa UI thành thao tác tay của thành viên.

## CLI/E2E đã duyệt

Từ WSL, trong gốc checkout:

```bash
~/aegisx-baseline/source/apps/api/.venv/bin/python -B kiem-thu/scripts/run_polling_e2e.py \
  --destination ~/aegisx-course-20261215 \
  --postgres-url-file kiem-thu/work/postgres/url.txt \
  --candidate-manifest kiem-thu/mon-hoc/candidate/manifest.json
```

E2E tự tạo DB/port riêng, chạy online → offline → phục hồi và đối chiếu UUID/checksum; không tắt server Newman ở cổng 8765. Sau run thành công, sao chép `results/<Run ID>/run.json` vào `mon-hoc/latest-e2e.json` (runner performance đọc gate này). Không sao chép status của run cũ cho run mới thất bại.

## Performance sau các tầng chức năng

Giữ server HTTP 8765 chạy, dừng các suite/coverage đang đo, rồi PowerShell:

```powershell
python -B kiem-thu/scripts/run_course_external.py smoke
python -B kiem-thu/scripts/run_course_external.py load
```

Chỉ chạy load sau smoke exit 0. Ngưỡng đề xuất ghi trước khi chạy: p95<500ms, HTTP lỗi<1%, business lỗi<1%. Workload 5 VU/30s, batch=1, think time 0,2s. Raw JSON, summary JSON, HTML và exit code nằm trong mỗi run. Không gọi JSON k6 là JTL của JMeter.

## Đóng gói và bằng chứng lịch sử

Coverage dùng làm cổng phải đo trước API như mục trên. Đợt lịch sử từng gộp partial/retest và CLI-measure riêng; giữ nguyên để truy vết, không dùng nó thay cổng mới. Không chạy coverage/pytest đồng thời bài tải; thời gian dưới coverage không phải kết quả performance.

Phạm vi đủ ba Python `src`; công bố **dòng/statement và nhánh riêng**. Không bao gồm Rust/eBPF, shell và subprocess chưa đo được. Khi còn nhánh <90%, ghi đúng tỷ lệ và nhánh thiếu; không ghi thành >90% nhánh.

Windows cài công cụ và cập nhật hồ sơ:

```powershell
python -m pip install --target kiem-thu/work/course-python -r kiem-thu/requirements-course-tools.txt
python -B kiem-thu/scripts/update_course_workbook.py
python -B kiem-thu/scripts/complete_course_handoff.py
```

Updater sao lưu Excel trước khi ghi, giữ sheet chỉnh tay và lịch sử. `complete_course_handoff.py` chỉ chạy sau khi E2E, smoke/load và clean checkout PASS: đối chiếu cùng candidate/cổng, lưu bằng chứng, cập nhật RTM/checklist/coverage hiện tại và phân công từ đợt chốt. Không chạy `finalize_course.py` trong đợt này vì PDF/slide/demo plan đang được hoãn theo yêu cầu. Báo cáo mới phải tham chiếu Run ID/manifest mới, không thay số trong hồ sơ lịch sử.

Cuối phiên, Ctrl+C đúng terminal server 8765; E2E tự dừng server do nó tạo. Không tắt WSL/Docker hoặc các ứng dụng khác để kết thúc bài test.
