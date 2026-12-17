# Lệnh chạy theo tầng

**Lưu ý:** các lệnh bên dưới mô tả đợt baseline lịch sử và không thay quy trình candidate hiện tại. Với bản chuẩn bị nộp, dùng [CHAY-LAI-DOT-HOAN-THIEN.md](CHAY-LAI-DOT-HOAN-THIEN.md): Unit → Integration → coverage >90% → Postman Desktop → CLI/E2E → k6. Kết quả hiện tại ở [BAN-GIAO.md](BAN-GIAO.md).

Lệnh dưới đây là hướng dẫn cho đợt thực thi tiếp theo, không phải log xác nhận đã chạy. Mở PowerShell để vào WSL; các khối `bash` chạy trong Ubuntu bằng user thường. Không chạy đồng thời các tầng dùng DB.

## 0. Máy sạch và môi trường hiện có

```powershell
wsl -d Ubuntu-24.04 -u aegisx-test
```

Máy sạch chưa có Ubuntu/user/uv thì làm theo [WSL2.md](../WSL2.md), tạo user thường và cài Python 3.12 + uv. Các đường dẫn bên dưới dùng snapshot Linux đã có; trên máy khác thay `AEGISX_SNAPSHOT`/`AEGISX_UV`. Chuẩn bị snapshot bằng `workspace.py prepare` chỉ khi đích **chưa tồn tại**.

```bash
cd /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX
export AEGISX_REPO="$PWD"
export AEGISX_SNAPSHOT="$HOME/aegisx-baseline"
export AEGISX_UV="$AEGISX_REPO/kiem-thu/work/audit-tools/bin/uv"
# Máy khác: export AEGISX_UV="$(command -v uv)"
python3.12 -B kiem-thu/scripts/workspace.py verify
# CHỈ máy mới: python3.12 -B kiem-thu/scripts/workspace.py prepare --destination "$AEGISX_SNAPSHOT"
```

Chuẩn bị venv cho ba thành phần, chạy trong snapshot. Đây là setup, chưa phải thực thi test:

```bash
export UV_CACHE_DIR="$AEGISX_SNAPSHOT/cache/uv"
export UV_PYTHON=/usr/bin/python3.12
export UV_PYTHON_DOWNLOADS=never
cd "$AEGISX_SNAPSHOT/source"
"$AEGISX_UV" sync --frozen --all-groups --project apps/api
"$AEGISX_UV" sync --frozen --all-groups --project apps/agent
"$AEGISX_UV" sync --frozen --all-groups --project tools/launcher
"$AEGISX_UV" pip install --python apps/api/.venv/bin/python -r "$AEGISX_REPO/kiem-thu/requirements-measurement.txt"
```

Chạy từng lệnh, dừng nếu setup lỗi. Dùng venv từng thành phần, không trộn Python Windows với Linux. Snapshot lấy commit đóng băng trong manifest, không tự lấy thay đổi hiện tại. Nếu sau này sửa source để xử lý bug, tạo phiên bản baseline mới rõ commit và phép đo mới; đừng ghi đè bằng chứng hiện tại.

## 1. Unit: bắt đầu bằng logic thuần đã xác định

```bash
cd "$AEGISX_SNAPSHOT/source"
export AEGISX_RUN="RUN-COURSE-UNIT-$(date -u +%Y%m%dT%H%M%SZ)"
export AEGISX_OUT="$AEGISX_REPO/kiem-thu/results/$AEGISX_RUN"
mkdir -p "$AEGISX_OUT"
apps/api/.venv/bin/python -B -m coverage run --branch \
  --data-file="$AEGISX_OUT/.coverage" --source=apps/api/src/aegisx_api/detection \
  -m pytest apps/api/tests/detection/test_severity.py apps/api/tests/detection/test_scoring.py \
  -q -ra --junitxml="$AEGISX_OUT/junit.xml" > "$AEGISX_OUT/console.log" 2>&1
echo "$?" > "$AEGISX_OUT/exit-code.txt"
apps/api/.venv/bin/python -m coverage json --data-file="$AEGISX_OUT/.coverage" -o "$AEGISX_OUT/coverage.json"
apps/api/.venv/bin/python -m coverage html --data-file="$AEGISX_OUT/.coverage" -d "$AEGISX_OUT/coverage-html"
```

Đây chỉ là **nhóm mở đầu/demo Unit**, chưa phải toàn bộ Unit của dự án. Coverage scope `detection` cũng chứa module chưa được hai file này thực thi; không dùng báo cáo này để công bố coverage toàn API. Mở `console.log`, `junit.xml`, `exit-code.txt`; nếu fail/skip bắt buộc, xử lý trước bước 2. Tiếp tục rà fixture để chọn và quản lý đầy đủ nhóm Unit trong Excel; không dùng `-m 'not integration'` để mặc định mọi test còn lại là Unit.

## 2. Integration: PostgreSQL riêng và phép đo đầy đủ

Môi trường đã có: [hướng dẫn baseline](../ho-so/12-CHAY-LAI-BASELINE.md). PowerShell khởi động đúng container test nếu cần: `docker start aegisx-qa-pg17-20261214`. Máy sạch phải tạo PostgreSQL 17 riêng, role/database `aegisx_test`, lưu URL `postgresql+asyncpg://.../aegisx_test` trong file local bị Git ignore. Không dùng DB `aegisx`.

```bash
cd "$AEGISX_REPO"
python3.12 -B kiem-thu/scripts/run_baseline.py \
  --destination "$AEGISX_SNAPSHOT" --uv "$AEGISX_UV" --suites api \
  --postgres-url-file "$AEGISX_REPO/kiem-thu/work/postgres/url.txt"
```

Runner chạy **toàn suite API**, bao gồm integration; không gọi toàn run này là chỉ Integration. Nó giữ hash baseline, kiểm DB name, chạy migration và xuất JUnit/coverage. Theo lịch sử có 3 FAIL và 1 SKIP; phải đọc/chốt oracle, xử lý và retest trước nghiệm thu. Bản full agent/launcher + coverage khi cần regression:

```bash
python3.12 -B kiem-thu/scripts/run_baseline.py \
  --destination "$AEGISX_SNAPSHOT" --uv "$AEGISX_UV" --suites agent launcher
```

`run_baseline.py` không chia tầng và vẫn chạy suite kế tiếp sau suite FAIL để thu bằng chứng. Vì vậy không dùng nó như công cụ tự động phê duyệt qua cổng. Với mỗi Run ID, lưu bằng chứng bằng `python3.12 -B kiem-thu/scripts/summarize_baseline.py TEN_RUN_ID`. Lệnh tổng hợp có cập nhật sổ CSV lịch sử; execution mới vẫn cần nhập/đối chiếu trong Excel.

## 3. API: chạy server riêng rồi Newman

Chỉ thực hiện acceptance sau khi bước 2 đạt cổng. Có thể chuẩn bị artifact trước nhưng ghi NON-ACCEPTANCE. Trong terminal WSL thứ nhất, dùng cùng snapshot đã setup, DB test đã migration; xác minh URL không in mật khẩu:

```bash
cd "$AEGISX_SNAPSHOT/source/apps/api"
export DATABASE_URL="$(cat "$AEGISX_REPO/kiem-thu/work/postgres/url.txt")"
.venv/bin/python -c 'import os; from urllib.parse import urlsplit; u=urlsplit(os.environ["DATABASE_URL"]); assert u.scheme == "postgresql+asyncpg" and u.path == "/aegisx_test"; print("Dedicated test DB verified")'
export AEGISX_ENV=test
# Bắt buộc xác minh không có cấu hình ghi đè telemetry_batch_limit=100.
.venv/bin/python -c 'from aegisx_api.config import get_settings; s=get_settings(); assert s.telemetry_batch_limit == 100; print("Batch limit:", s.telemetry_batch_limit)'
.venv/bin/python -m uvicorn aegisx_api.main:app --host 127.0.0.1 --port 8765
```

Terminal WSL thứ hai: Node/npm và Newman cài riêng cho kiểm thử (chưa cài trong đợt bổ sung này). Lần đầu có mạng, `npm install --prefix kiem-thu/work/course-tools newman@6`; giữ `package-lock.json`, lần sau dùng `npm ci --prefix ...`. Ghi `node --version` và Newman version vào environment log. Không phải dependency sản phẩm. Có thể import hai file JSON vào Postman GUI rồi export lại; giữ bản export không có token thật.

```bash
cd /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX
export AEGISX_RUN="RUN-COURSE-API-$(date -u +%Y%m%dT%H%M%SZ)"
export AEGISX_OUT="$PWD/kiem-thu/results/$AEGISX_RUN"
mkdir -p "$AEGISX_OUT"
./kiem-thu/work/course-tools/node_modules/.bin/newman run \
  kiem-thu/mon-hoc/api/AegisX.postman_collection.json \
  -e kiem-thu/mon-hoc/api/local.postman_environment.json \
  --bail -r cli,junit --reporter-junit-export "$AEGISX_OUT/junit.xml" \
  > "$AEGISX_OUT/console.log" 2>&1
echo "$?" > "$AEGISX_OUT/exit-code.txt"
```

Chạy **toàn collection theo thứ tự**, không gọi case replay lẻ khi chưa có token/payload. Token thiết bị tổng hợp sinh lúc chạy, lưu biến collection trong bộ nhớ; file environment nộp chỉ có baseUrl và expectedBatchLimit. Không export report JSON chứa body đăng ký/token. Dữ liệu sinh từ API/k6 còn lại trong DB test, tách đợt đo và ghi DB size nếu ảnh hưởng kết quả. Không reset DB sản phẩm.

## 4. CLI/E2E: đã duyệt thay UI ngày 15/12/2026

Dừng đúng uvicorn ở terminal bước 3 bằng Ctrl+C trước E2E. Script E2E tự tạo DB có tên timestamp từ DB test và tự start/stop API trong phạm vi run. Role cần quyền tạo DB; xem [bằng chứng và diễn giải](../ho-so/13-E2E-POLLING.md). Python chạy script phải có `asyncpg`, dùng venv API đã setup:

```bash
cd "$AEGISX_REPO"
"$AEGISX_SNAPSHOT/source/apps/api/.venv/bin/python" -B kiem-thu/scripts/run_polling_e2e.py \
  --destination "$AEGISX_SNAPSHOT" \
  --postgres-url-file "$AEGISX_REPO/kiem-thu/work/postgres/url.txt"
```

Ghi Run ID, online/offline/recovery, queued/accepted, UUID local↔remote vào execution Excel. CLI/E2E đã được duyệt thay UI theo xác nhận người dùng trong `approval.json`. Không bật biến `AEGISX_NATIVE_*` để ép qua điều kiện môi trường.

## 5. k6: tải đo riêng sau chức năng

Cài binary k6 từ [hướng dẫn chính thức](https://grafana.com/docs/k6/latest/set-up/install-k6/), lưu version; chưa cài k6 trong đợt này. Bật lại server bước 3, xác minh DB test; không chạy suite khác/coverage song song.

```bash
cd /mnt/d/IT/ITCLASS/KTPM/BTL/AegisX
export AEGISX_RUN="RUN-COURSE-K6-SMOKE-$(date -u +%Y%m%dT%H%M%SZ)"
export AEGISX_OUT="$PWD/kiem-thu/results/$AEGISX_RUN"
mkdir -p "$AEGISX_OUT"
k6 run -e VUS=1 -e DURATION=10s -e REPORT_DIR="$AEGISX_OUT" \
  --out "json=$AEGISX_OUT/metrics.json" kiem-thu/mon-hoc/performance/ingestion.js \
  > "$AEGISX_OUT/console.log" 2>&1
echo "$?" > "$AEGISX_OUT/exit-code.txt"
```

Khi smoke đạt, tạo Run ID/output mới và chạy tải đề xuất:

```bash
export AEGISX_RUN="RUN-COURSE-K6-LOAD-$(date -u +%Y%m%dT%H%M%SZ)"
export AEGISX_OUT="$PWD/kiem-thu/results/$AEGISX_RUN"
mkdir -p "$AEGISX_OUT"
k6 run -e VUS=5 -e DURATION=30s -e REPORT_DIR="$AEGISX_OUT" \
  --out "json=$AEGISX_OUT/metrics.json" kiem-thu/mon-hoc/performance/ingestion.js \
  > "$AEGISX_OUT/console.log" 2>&1
echo "$?" > "$AEGISX_OUT/exit-code.txt"
```

Đọc `summary.json`, `report.html`, `metrics.json`, exit code; ghi p95 ingestion, ingestion requests/s, HTTP Error % và business_errors. Raw JSON là format k6, **không phải** JMeter `results.jtl`; nhánh k6 nộp script và artifact k6 tương ứng. Nếu thầy yêu cầu riêng JTL cho cả lựa chọn k6, hỏi lại định dạng thay vì đổi tên JSON thành JTL. Ngưỡng p95<500ms, lỗi<1% chỉ là đề xuất phải chốt trước acceptance. Closed workload 5 VU/30s không chứng minh tải cực đại hoặc soak dài hạn.

## 6. Gói bằng chứng và cập nhật Excel

Mỗi run: commit/snapshot hash, UTC start/end, người chạy, command, cwd, tool versions, OS/CPU/RAM/DB version, workload và kết quả. Sao chép artifact đã kiểm tra không chứa secrets vào thư mục **mới** `kiem-thu/ho-so/bang-chung/<Run ID>/`, giữ nguyên tên/log/exit code và SHA-256; không ghi đè thư mục run cũ. Trong `NewExecutions` điền Case ID → Run ID → actual → status → evidence. Defect mới thêm vào `NewDefects`, liên kết lại case và retest. Đừng chạy generator để nhập run mới vì nó không đọc các chỉnh sửa trong Excel.

## Nguồn công cụ

- [Newman: cài và chạy collection/environment](https://learning.postman.com/docs/collections/using-newman-cli/installing-running-newman).
- [k6 thresholds](https://grafana.com/docs/k6/latest/using-k6/thresholds/): điều kiện PASS/FAIL của bài đo, không tự tạo SLO sản phẩm.
- [Playwright API testing](https://playwright.dev/docs/api-testing): APIRequestContext kiểm HTTP, không thay minh chứng tự động hóa UI sản phẩm.
# Lưu ý cổng mới ngày 17/12/2026

Các hướng dẫn bên dưới là nền tảng/lịch sử. Khi chạy candidate học phần, theo [CHAY-LAI-DOT-HOAN-THIEN.md](CHAY-LAI-DOT-HOAN-THIEN.md): Unit → Integration → coverage hai tầng >90% cho từng package → API → CLI/E2E → Performance. [Cổng coverage](CONG-COVERAGE-UNIT-INTEGRATION.md) là bắt buộc trước HTTP/API; coverage gộp lịch sử hoặc scope detection riêng không thay thế nó.

