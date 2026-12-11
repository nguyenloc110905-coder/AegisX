# GitHub CI CD Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Xây CI đầy đủ và CD GitHub Release theo tag cho AegisX mà không tuyên bố đã chạy các kiểm thử native cần quyền host.

**Architecture:** `ci.yml` là reusable workflow chứa foundation, Python và Rust gates. `release.yml` gọi lại CI rồi đóng gói artefact, kiểm tra phiên bản và phát hành bằng token tối thiểu; script Python giữ logic SemVer độc lập với YAML.

**Tech Stack:** GitHub Actions, uv, Python 3.12, pytest, Ruff, mypy, PostgreSQL 17, Rust stable, Cargo, actionlint.

**Spec:** `docs/superpowers/specs/2026-12-11-github-ci-cd-design.md`

## Global Constraints

- Không push, tạo tag hoặc tạo GitHub Release trong lúc triển khai local.
- Chỉ `release.yml` job publish có `contents: write`.
- Dùng duy nhất `AEGISX_TEST_POSTGRES_URL` cho PostgreSQL test.
- Action bên thứ ba ghim full commit SHA.
- Native privileged checks giữ đúng SKIP hoặc ignored.

## Review Focus

- Pull request từ fork không được nhận token ghi hoặc chạy qua `pull_request_target`.
- Tag khác version package phải dừng trước khi upload artefact.
- API integration phải dùng database tên riêng, không chạm database phát triển `aegisx`.
- Release không được chạy song song với CI chưa hoàn tất.
- SHA256SUMS phải bao phủ đúng wheel và archive Rust được upload.

---

### Task 1: Khóa contract tự động hóa

**Files:**
- Create: `scripts/tests/test_github_automation.py`
- Create: `scripts/verify_release_version.py`

**Interfaces:**
- Consumes: tag, `pyproject.toml` và `Cargo.toml`.
- Produces: cổng version trả exit 0 khi bốn version khớp tag.

- [ ] Viết test cho tag hợp lệ, tag sai cú pháp, version lệch và invariant workflow; chạy để thấy fail vì script workflow chưa có.
- [ ] Viết script kiểm tra SemVer và metadata tối thiểu để test version PASS.
- [ ] Chạy lại test; phần workflow vẫn phải fail cho tới Task 2.

### Task 2: Tạo reusable CI workflow

**Files:**
- Create: `.github/workflows/ci.yml`
- Create: `.github/dependabot.yml`

**Interfaces:**
- Consumes: lệnh Makefile, uv lockfiles, PostgreSQL service và Cargo manifest.
- Produces: các check foundation, Python static test, API integration và Rust.

- [ ] Thêm workflow với trigger push pull request workflow dispatch workflow call và permissions đọc.
- [ ] Thêm PostgreSQL 17 dedicated test job và các Python Rust gates.
- [ ] Chạy test contract, check-yaml và actionlint tới khi PASS.

### Task 3: Tạo tag-driven release workflow

**Files:**
- Create: `.github/workflows/release.yml`

**Interfaces:**
- Consumes: reusable CI và script version.
- Produces: wheel, archive Rust, SHA256SUMS và GitHub Release.

- [ ] Thêm trigger `v*.*.*`, job verify gọi CI, job build chỉ đọc và job publish có quyền ghi.
- [ ] Build ba wheel và binary Rust, archive theo target, tạo checksum và upload artefact trung gian.
- [ ] Chạy test contract, actionlint và kiểm tra version với `v0.1.0`.

### Task 4: Tài liệu hóa và kiểm chứng toàn bộ

**Files:**
- Modify: `docs/development.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: workflow hoàn chỉnh.
- Produces: hướng dẫn branch protection, release tag và giới hạn native rõ ràng.

- [ ] Viết hướng dẫn CI CD, required checks và lệnh tạo tag.
- [ ] Chạy pre-commit, foundation, test contract, lint type test Python và Rust checks khả dụng.
- [ ] Rà soát diff, quyền workflow và xác nhận không có secret hay hành động publish local.
