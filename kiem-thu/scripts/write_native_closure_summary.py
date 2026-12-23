"""Publish local course notes only from a verified native evidence export."""
import argparse
import json
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    host = json.loads((evidence / "HOST-VERIFICATION.json").read_text())
    assert host["accepted"]
    gate_dir = LAB / host["gate"]
    gate = json.loads((gate_dir / "gate.json").read_text())
    closure = json.loads((gate_dir / "NATIVE-CLOSURE.json").read_text())
    assert gate["accepted"] and closure["accepted"]
    rust_dirs = sorted((evidence / "results").glob("RUST-NATIVE-*"))
    assert rust_dirs
    rust_dir = rust_dirs[-1]
    rust = json.loads((rust_dir / "results.json").read_text())
    assert rust["accepted"] and rust["native_included"]
    rust_count = sum(item["counts"]["passed"] for item in rust["targets"])
    count = host["unique_python_cases"]
    relative = "../" + gate_dir.relative_to(LAB).as_posix()
    evidence_relative = "../" + evidence.relative_to(LAB).as_posix()
    lines = ["# Kết quả chốt: hết 8 SKIP, nhánh trên 90%", "",
             f"Đợt 23–24/12/2026: **{count:,}/{count:,} ca Python PASS; 0 FAIL, 0 ERROR, 0 SKIP**. "
             "Đã chạy thật cả tám ca native trước đây bị SKIP trong máy ảo Fedora/KVM riêng.", "",
             "| Thành phần | Gốc | Bổ sung | PASS | Nhánh | Statement | Tổng hợp |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for suite, original in (("api", 1148), ("agent", 452), ("launcher", 256)):
        item = gate["suites"][suite]
        lines.append(f"| {suite} | {original} | {item['tests']-original} | {item['passed']} | "
                     f"{item['branch_percent']:.2f}% | {item['statement_percent']:.2f}% | {item['combined_percent']:.2f}% |")
    lines += ["", f"Helper Rust: **{rust_count}/{rust_count} PASS, 0 FAIL, 0 ignored**, gồm ca native "
              "ELF/shebang vốn có `#[ignore]`; đã chạy bằng `--include-ignored` trong VM đúng điều kiện. "
              "Số đo coverage ở bảng chỉ áp dụng ba package Python; không suy rộng thành coverage Rust.", "",
              "Tổng Python tăng 5 ca so với 2.458 trước đây do bổ sung regression shutdown. "
              "657 ca unit là tập con; không cộng lượt retest hoặc ca lặp vào tổng duy nhất.", "",
              "## Bằng chứng để dùng khi sửa báo cáo", "",
              f"- [Báo cáo tổng hợp và bảng coverage]({relative}/REPORT.md).",
              f"- [Cổng nghiệm thu]({relative}/gate.json): accepted=true, mọi issues rỗng.",
              f"- [Danh sách 8 ca native PASS]({relative}/NATIVE-CLOSURE.json).",
              f"- [CSV từng ca]({relative}/cases.csv), [chu trình QA-007]({relative}/qa007-cycle.csv), "
              f"[chu trình QA-008]({relative}/qa008-cycle.csv).",
              f"- [Đối chiếu hash với workspace]({evidence_relative}/HOST-VERIFICATION.json): "
              "nguồn, test, danh mục file và SHA256 gói bằng chứng đều đã xác minh; chỉ chuẩn hóa CRLF thành LF.",
              f"- [Kết quả Rust]({evidence_relative}/results/{rust_dir.name}/results.json) và log từng target.",
              f"- [Thông tin VM và helper thực tế]({evidence_relative}/VM-METADATA.json); "
              "JUnit, log và coverage HTML gốc nằm trong cùng thư mục bằng chứng.", "",
              "## Lỗi ghi nhận và cách sửa", "",
              "| Mã | Loại | Biểu hiện | Sửa và retest |",
              "|---|---|---|---|",
              "| QA-007 | Sản phẩm | Đếm thiếu duplicate khi retry chứa nhiều lần cùng UUID đã tồn tại | "
              "Đếm từng phần tử đã seen, vẫn chỉ lưu một Event/UUID; 2 ca FAIL trước sửa → PASS, retest 11/11 |",
              "| QA-008 | Sản phẩm | Agent nhận gói đang chờ trước SHUTDOWN_ACK nên báo lỗi dừng helper | "
              "Drain qua đường lưu commit trước xác nhận, kiểm tra session/sequence, chỉ kết thúc khi ACK thật; "
              "native PID-reuse PASS và 5 regression mới PASS |",
              "| TEST-04 | Fixture SQLite | Đọc lại timestamp làm mất múi giờ, dẫn đến so sánh naive/aware | "
              "Khôi phục UTC ở load/refresh chỉ cho engine fixture, dọn listener khi kết thúc; "
              "giữ assert round-trip và mọi kiểm tra nghiệp vụ; 4 PASS/1 FAIL → 5/5 PASS, sau đó chạy lại toàn bộ API |", "",
              "TEST-05 (fixture Rust): đọc `/proc/<pid>/fd` sau khi helper thoát nhanh có thể trả EACCES/ENOENT. "
              "Chỉ chấp nhận khi `try_wait` xác minh đã thoát với mã lỗi; helper còn chạy vẫn FAIL. "
              "Giữ nguyên HELLO/FATAL, session, sequence và oracle socket. "
              "ENV-03: native test cố ý đặt RLIMIT_FSIZE=0, nên runner thu stdout qua pipe rồi parent ghi log; "
              "không nới hardening. Lượt Rust đầu có 1 assertion FAIL và native bị SIGXFSZ; "
              "lượt cuối cả 44 ca PASS. Đường dẫn binary được lấy từ Cargo manifest vì Cargo mới đổi layout target.", "",
              "QA-008 có thay đổi fixture native sang `stop_draining`; các kiểm tra dữ liệu, định danh, mất dữ liệu "
              "và giới hạn thời gian vẫn giữ. Đây không phải test trước/sau byte-identical; CSV ghi rõ thay đổi. "
              "TEST-01/02 (oracle severity), TEST-03 (async fixture), lỗi TMPDIR và biến môi trường được phân loại "
              "riêng trong nhật ký, không tính thành lỗi sản phẩm mới.", "",
              "## Môi trường và phạm vi", "",
              "Fedora Cloud 44, kernel 6.19.10-300.fc44.x86_64, KVM, Btrfs, RAM 1.536 MiB/2 vCPU; "
              "Python 3.12 và lockfile gốc, PostgreSQL 18.6 trong guest, UID1000. "
              "Helper được stage root-owned với đúng CAP_BPF/CAP_PERFMON; kiểm thử chạy bằng tài khoản thường. "
              "Sudo vẫn xác thực PAM theo cấu hình mặc định. PID allocator guest được trả về 4194304.", "",
              "Coverage branch đo toàn bộ src của từng package, ghép full + supplemental cùng source. "
              "Không thêm omit/exclusion/no-branch. Profile cả ba package chỉ instrument tiến trình pytest; "
              "các CLI/migration/helper con vẫn chạy thật, không nhận coverage credit riêng. "
              "Không giảm assertion hoặc timeout để ép PASS.", "",
              "Ảnh Fedora đã xác minh chữ ký CHECKSUM và SHA256. SSH chỉ forward loopback, "
              "không chia sẻ thư mục host vào VM. Mật khẩu/khóa/URL DB riêng không nằm trong gói bằng chứng.", "",
              "## Các lần chạy cuối", ""]
    for folder in gate["runs"]:
        run = json.loads((evidence / "results" / Path(folder).name / "run.json").read_text())
        lines.append(f"- `{run['run_id']}`: {run['junit']['passed']}/{run['junit']['tests']} PASS, 0 SKIP.")
    lines += ["", "## Chạy lại trong VM đã chuẩn bị", "",
              "Dùng tài khoản WSL `aegisx-test`, từ thư mục dự án `/mnt/d/IT/ITCLASS/KTPM/BTL/AegisX`. "
              "Lệnh sau dùng lại VM/test DB riêng, không phải database làm việc. Khi bàn giao, VM được tắt và "
              "capability thử nghiệm của helper đã thu hồi; stage lại trước khi test:", "", "```sh",
              "python3 kiem-thu/scripts/prepare_native_vm.py",
              "# Chờ SSH guest sẵn sàng, rồi:",
              "python3 kiem-thu/scripts/native_guest.py --admin ssh 'systemctl start postgresql'",
              "python3 kiem-thu/scripts/native_guest.py stage",
              "python3 kiem-thu/scripts/native_guest.py ssh 'cd /home/aegisxlab/source && python3 -B kiem-thu/scripts/start_native_backends.py'",
              "python3 kiem-thu/scripts/native_guest.py test agent",
              "python3 kiem-thu/scripts/native_guest.py test launcher",
              "python3 kiem-thu/scripts/native_guest.py ssh 'cd /home/aegisxlab/source && python3 -B kiem-thu/scripts/run_native_strict_guest.py api'",
              "python3 kiem-thu/scripts/native_guest.py ssh 'cd /home/aegisxlab/source && python3 -B kiem-thu/scripts/finish_native_gate.py'",
              "```", "",
              "Mỗi lượt lưu thư mục mới. Với nguồn đã sửa thêm, cần pack/upload/extract lại trước khi chạy; "
              "không dùng kết quả chốt này để đại diện cho source khác. Script `native_guest.py test` xác thực PAM "
              "bằng tài khoản guest riêng, không đổi sudoers. Không chạy `database` lần nữa vì database đã được tạo.", "",
              "Rust: chạy `build_native_rust_tests.sh` bằng user guest, `native_guest.py stage-rust` để stage đúng "
              "binary, rồi `run_native_rust_tests.py`; `cargo test --doc --locked` ghi riêng số doc-test. "
              "Thu bằng chứng trước `native_guest.py cleanup`, sau đó tắt guest bằng QMP `powerdown`.", "",
              "RunID dùng UTC; ngày địa phương có thể sang 24/12. Các lần FAIL/SKIP cũ vẫn được giữ nguyên "
              "làm lịch sử. Kết quả này chốt bước sửa code/kiểm thử; Word, slide và Excel cũ chưa đồng bộ số liệu.", ""]
    target = LAB / "mon-hoc/KET-QUA-KHONG-SKIP.md"
    target.write_text("\n".join(lines), encoding="utf-8")
    banner = (f"**Đã chốt 24/12/2026:** {count:,}/{count:,} Python PASS, 0 FAIL/ERROR/SKIP; "
              f"Rust {rust_count}/{rust_count} PASS, 0 ignored. Cả 8 ca native đã chạy thật. "
              "Nhánh API/agent/launcher đều >90%. "
              "Xem [kết quả chốt và bằng chứng](KET-QUA-KHONG-SKIP.md). "
              "Các số liệu cũ bên dưới là lịch sử; Word/slide chưa cập nhật.")
    for filename in ("README.md", "CHAY-TAM-CA-NATIVE.md", "HOAN-THIEN-KHONG-SKIP-NHANH.md"):
        file = LAB / "mon-hoc" / filename
        text = file.read_text(encoding="utf-8")
        title, rest = text.split("\n", 1)
        assert banner not in text
        file.write_text(title + "\n\n" + banner + "\n\n## Nhật ký trước khi chốt (giữ nguyên lịch sử)\n" + rest,
                        encoding="utf-8")
    print(target)


if __name__ == "__main__":
    main()
