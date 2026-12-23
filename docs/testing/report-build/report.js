// Báo cáo môn KIỂM THỬ PHẦN MỀM (AegisX) → .docx
// Định dạng BÁM SÁT bản PROJECT_1 VIET_HOA: bìa có khung viền + logo UTC, 2 trang bìa,
// khối thông tin SV căn trái; front-matter: Mục lục → Danh mục sơ đồ/hình → bảng biểu →
// viết tắt → phân công; mỗi chương có Tóm tắt chương + Kết luận chương; sơ đồ tiếng Việt
// caption "Hình X.Y", số trang chân trang. Số liệu lấy từ bản chạy thật (đo lại hôm nay).
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType,
  Table, TableRow, TableCell, WidthType, BorderStyle, ShadingType,
  TableOfContents, PageBreak, LevelFormat, ImageRun, Footer, PageNumber,
  HorizontalPositionRelativeFrom, VerticalPositionRelativeFrom,
} = require("docx");

const FONT = "Times New Roman";
const TW = 9026;
const ASSETS = path.join(__dirname, "assets");
const COVER = path.join(__dirname, "cover");
const NAVY = "1F3864", HEADTXT = "FFFFFF", PASSBG = "C6EFCE", PASSFG = "006100",
      FAILBG = "FFC7CE", FAILFG = "9C0006", GREY = "BFBFBF";

const run = (text, o = {}) => new TextRun({ text, font: FONT, size: o.size || 26, bold: !!o.bold, italics: !!o.italics, color: o.color });
const P = (text, o = {}) => new Paragraph({ spacing: { after: o.after ?? 120, line: 288 },
  alignment: o.align || AlignmentType.JUSTIFIED, ...o.paraOpts, children: [run(text, o)] });
const CENTER = (t, o = {}) => P(t, { align: AlignmentType.CENTER, ...o });
const H1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, spacing: { before: 240, after: 120 },
  children: [run(t, { size: 32, bold: true })] });
const H2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, spacing: { before: 180, after: 100 },
  children: [run(t, { size: 28, bold: true })] });
const H3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, spacing: { before: 140, after: 80 },
  children: [run(t, { size: 26, bold: true, italics: true })] });
const BULLET = (t) => new Paragraph({ bullet: { level: 0 }, spacing: { after: 60, line: 288 }, children: [run(t)] });
const GAP = () => new Paragraph({ children: [run("")] });
const PB = () => new Paragraph({ children: [new PageBreak()] });

let CH = 0, figN = 0, tblN = 0;
const figures = [], tables = [];
const chapter = (n) => { CH = n; figN = 0; tblN = 0; };

function FIG(file, caption, { w = 600 } = {}) {
  figN += 1;
  const label = `Hình ${CH}.${figN}`;
  figures.push(`${label}. ${caption}`);
  const h = Math.round(w * 1350 / 2400);
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 40 },
      children: [new ImageRun({ type: "png", data: fs.readFileSync(path.join(ASSETS, file)), transformation: { width: w, height: h } })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 160 }, children: [run(`${label}. ${caption}`, { size: 24, italics: true })] }),
  ];
}

function cell(text, { header = false, width, align, status } = {}) {
  let bg = header ? NAVY : undefined, fg = header ? HEADTXT : "000000", bold = header;
  if (status === "PASS") { bg = PASSBG; fg = PASSFG; bold = true; }
  if (status === "FAIL") { bg = FAILBG; fg = FAILFG; bold = true; }
  return new TableCell({ width: { size: width, type: WidthType.DXA },
    shading: bg ? { type: ShadingType.CLEAR, color: "auto", fill: bg } : undefined,
    margins: { top: 40, bottom: 40, left: 80, right: 80 },
    children: [new Paragraph({ alignment: align || (header ? AlignmentType.CENTER : AlignmentType.LEFT),
      spacing: { after: 0, line: 252 }, children: [new TextRun({ text: String(text), font: FONT, size: 22, bold, color: fg })] })] });
}
function TABLE(headers, rows, widths, { statusCol, caption } = {}) {
  if (!widths) { const w = Math.floor(TW / headers.length); widths = headers.map(() => w); }
  const b = { style: BorderStyle.SINGLE, size: 4, color: GREY };
  const borders = { top: b, bottom: b, left: b, right: b, insideHorizontal: b, insideVertical: b };
  const headRow = new TableRow({ tableHeader: true, children: headers.map((h, i) => cell(h, { header: true, width: widths[i] })) });
  const bodyRows = rows.map((r) => new TableRow({ children: r.map((v, i) => cell(v, { width: widths[i],
    status: statusCol && i === statusCol - 1 ? String(v).toUpperCase() : undefined,
    align: statusCol && i === statusCol - 1 ? AlignmentType.CENTER : undefined })) }));
  const tbl = new Table({ width: { size: TW, type: WidthType.DXA }, columnWidths: widths, borders, rows: [headRow, ...bodyRows] });
  if (!caption) return [tbl];
  tblN += 1;
  const label = `Bảng ${CH}.${tblN}`;
  tables.push(`${label}. ${caption}`);
  return [tbl, new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 60, after: 160 }, children: [run(`${label}. ${caption}`, { size: 24, italics: true })] })];
}
const TOMTAT = (n, text) => [H2(`${CH}.${n}. Tóm tắt chương`), P(text)];
const KETLUAN = (text) => [H2("Kết luận chương"), P(text)];

const D = [];

// ============================= TRANG BÌA =============================
function borderImg() {
  return new ImageRun({ type: "jpg", data: fs.readFileSync(path.join(COVER, "image1.jpg")),
    transformation: { width: 760, height: 1090 },
    floating: { horizontalPosition: { relative: HorizontalPositionRelativeFrom.PAGE, offset: 190500 },
      verticalPosition: { relative: VerticalPositionRelativeFrom.PAGE, offset: 160000 },
      behindDocument: true, allowOverlap: true } });
}
function coverPage(withGV) {
  const logo = new ImageRun({ type: "png", data: fs.readFileSync(path.join(COVER, "image2.png")), transformation: { width: 120, height: 120 } });
  const nameBlock = (lines) => lines.map((t, i) => new Paragraph({ alignment: AlignmentType.LEFT, spacing: { after: 40 },
    indent: { left: 2800 }, children: [run(t, { size: 28, bold: true })] }));
  return [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 0, after: 0 }, children: [borderImg()] }),
    CENTER("TRƯỜNG ĐẠI HỌC GIAO THÔNG VẬN TẢI", { size: 28, bold: true, after: 20 }),
    CENTER("PHÂN HIỆU TẠI TP. HỒ CHÍ MINH", { size: 28, bold: true, after: 20 }),
    CENTER("BỘ MÔN CÔNG NGHỆ THÔNG TIN", { size: 28, bold: true, after: 60 }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 60, after: 60 }, children: [logo] }),
    CENTER("BÁO CÁO BÀI TẬP LỚN", { size: 48, bold: true, after: 40 }),
    CENTER("---***---", { size: 28, bold: true, after: 40 }),
    CENTER("HỌC PHẦN: KIỂM THỬ PHẦN MỀM", { size: 28, bold: true, after: 40 }),
    CENTER("ĐỀ TÀI: KIỂM THỬ HỆ THỐNG PHÁT HIỆN HÀNH VI TRÊN LINUX - AEGISX", { size: 28, bold: true, after: 160 }),
    GAP(),
    ...(withGV ? nameBlock(["Giảng viên hướng dẫn: ……………………………"]) : []),
    ...nameBlock(["Sinh viên thực hiện:  Nguyễn Lộc", "MSSV: 6451071043", "Lớp: Công nghệ thông tin", "Khóa: K64"]),
    GAP(), GAP(), GAP(),
    CENTER("Tp. Hồ Chí Minh, năm 2026", { size: 28, after: 0 }),
    PB(),
  ];
}
D.push(...coverPage(false), ...coverPage(true));

// ============================= LỜI CẢM ƠN =============================
D.push(H1("LỜI CẢM ƠN"));
D.push(P("Để hoàn thành báo cáo này, trước hết em xin chân thành cảm ơn quý Thầy Cô Bộ môn Công nghệ Thông tin, Trường Đại học Giao thông Vận tải – Phân hiệu tại TP. Hồ Chí Minh đã truyền đạt cho em những kiến thức nền tảng về kiểm thử phần mềm."));
D.push(P("Em xin gửi lời cảm ơn sâu sắc đến giảng viên phụ trách môn Kiểm thử phần mềm. Những định hướng về quy trình kiểm thử, kỹ thuật thiết kế ca kiểm thử và cách trình bày báo cáo đã giúp em hoàn thiện đề tài một cách bài bản."));
D.push(P("Em cũng xin cảm ơn gia đình và bạn bè đã hỗ trợ, động viên trong suốt quá trình phân tích, triển khai, kiểm thử và hoàn thiện báo cáo."));
D.push(P("Do kiến thức và thời gian còn hạn chế, báo cáo khó tránh khỏi thiếu sót. Em rất mong nhận được ý kiến đóng góp của quý Thầy Cô để hoàn thiện hơn.", { italics: true }));
D.push(P("Một lần nữa, em xin chân thành cảm ơn!", { italics: true }));
D.push(PB());

// ============================= NHẬN XÉT GV =============================
D.push(H1("NHẬN XÉT CỦA GIẢNG VIÊN HƯỚNG DẪN"));
for (let i = 0; i < 14; i++) D.push(P("........................................................................................................................", { align: AlignmentType.LEFT, after: 60 }));
D.push(GAP(), P("Tp. Hồ Chí Minh, ngày …… tháng …… năm 2026", { align: AlignmentType.RIGHT, italics: true, after: 40 }), P("Giảng viên", { align: AlignmentType.RIGHT, bold: true }), PB());

// ============================= MỤC LỤC =============================
D.push(H1("MỤC LỤC"));
D.push(new TableOfContents("Mục lục", { hyperlink: true, headingStyleRange: "1-3" }));
D.push(PB());

// ===== chừa chỗ cho DANH MỤC SƠ ĐỒ/HÌNH + BẢNG (điền sau) =====
const DM_IDX = D.length;

// ============================= DANH MỤC VIẾT TẮT =============================
D.push(H1("DANH MỤC VIẾT TẮT"));
D.push(...TABLE(["Viết tắt", "Giải thích"], [
  ["BVA", "Boundary Value Analysis – phân tích giá trị biên"],
  ["EP", "Equivalence Partitioning – phân vùng tương đương"],
  ["API", "Application Programming Interface – giao diện lập trình ứng dụng"],
  ["REST", "Representational State Transfer – kiến trúc dịch vụ web"],
  ["HTTP", "HyperText Transfer Protocol – giao thức truyền siêu văn bản"],
  ["JSON", "JavaScript Object Notation – định dạng trao đổi dữ liệu"],
  ["CLI", "Command-Line Interface – giao diện dòng lệnh"],
  ["EDR", "Endpoint Detection and Response – phát hiện và phản hồi tại điểm cuối"],
  ["eBPF", "extended Berkeley Packet Filter – chạy chương trình trong nhân Linux"],
  ["FP", "False Positive – cảnh báo nhầm"],
  ["CI", "Continuous Integration – tích hợp liên tục"],
  ["TC", "Test Case – ca kiểm thử"],
  ["SUT", "System Under Test – hệ thống được kiểm thử"],
], [1800, 7226]));
D.push(PB());

// ============================= BẢNG PHÂN CÔNG =============================
D.push(H1("BẢNG PHÂN CÔNG CÔNG VIỆC"));
D.push(...TABLE(["STT", "Công việc", "Người thực hiện", "Mức hoàn thành"], [
  ["1", "Nghiên cứu lý thuyết kiểm thử, lập kế hoạch kiểm thử", "Nguyễn Lộc", "100%"],
  ["2", "Thiết kế ca kiểm thử (BVA / phân vùng tương đương / bảng quyết định)", "Nguyễn Lộc", "100%"],
  ["3", "Tự động hoá kiểm thử engine (pytest) và API (Postman/Newman)", "Nguyễn Lộc", "100%"],
  ["4", "Đo độ bao phủ mã, vẽ sơ đồ, tổng hợp báo cáo và nhật ký lỗi", "Nguyễn Lộc", "100%"],
], [700, 5126, 2000, 1200]));
D.push(PB());

// ============================= CHƯƠNG 1 =============================
chapter(1);
D.push(H1("CHƯƠNG 1: TỔNG QUAN VỀ KIỂM THỬ PHẦN MỀM"));
D.push(...TOMTAT(1, "Chương này trình bày nền tảng lý thuyết của kiểm thử phần mềm: định nghĩa và mục tiêu, các nguyên lý cơ bản, phân biệt error – fault – failure, các mức kiểm thử ánh xạ với mô hình chữ V, các loại kiểm thử, và ba nhóm kỹ thuật hộp đen – hộp trắng – hộp xám. Đây là cơ sở để thiết kế và thực thi ca kiểm thử cho hệ thống AegisX ở các chương sau."));
D.push(H2("1.2. Kiểm thử phần mềm là gì?"));
D.push(P("Kiểm thử phần mềm (software testing) là quá trình thực thi một chương trình hoặc hệ thống với mục đích tìm ra lỗi, đồng thời cung cấp bằng chứng khách quan rằng phần mềm đáp ứng các yêu cầu đã đặt ra. Kiểm thử là một hoạt động đánh giá chất lượng: nó không tạo ra chất lượng mà đo lường và phơi bày các khiếm khuyết để nhóm phát triển khắc phục."));
D.push(P("Một quan niệm quan trọng là kiểm thử không thể chứng minh phần mềm “hoàn toàn không còn lỗi”. Với hầu hết chương trình, số lượng đầu vào khả dĩ là vô hạn hoặc quá lớn để thử hết; vì vậy kiểm thử chỉ có thể làm giảm rủi ro xuống mức chấp nhận được bằng cách chọn một tập hợp ca kiểm thử đại diện, có khả năng phát hiện lỗi cao. Mục tiêu của người kiểm thử do đó là thiết kế các ca “đáng giá” — mỗi ca nhắm tới một rủi ro cụ thể."));
D.push(P("Bảy nguyên lý kiểm thử thường được nhắc tới (theo ISTQB) gồm: (1) kiểm thử cho thấy sự hiện diện của lỗi chứ không chứng minh sự vắng mặt; (2) kiểm thử vét cạn là bất khả thi; (3) kiểm thử sớm tiết kiệm chi phí; (4) lỗi có xu hướng tụ cụm; (5) “nghịch lý thuốc trừ sâu” — ca kiểm thử lặp lại mãi sẽ mất hiệu quả; (6) kiểm thử phụ thuộc ngữ cảnh; (7) quan niệm “không còn lỗi” là sai lầm nếu phần mềm không đáp ứng nhu cầu người dùng."));
D.push(H2("1.3. Các loại lỗi trong kiểm thử phần mềm"));
D.push(P("Để trao đổi chính xác, cần phân biệt ba thuật ngữ thường bị dùng lẫn lộn:"));
D.push(...TABLE(["Thuật ngữ", "Ý nghĩa", "Ví dụ trong AegisX"], [
  ["Error (sai sót)", "Hành động sai của con người: lập trình viên hiểu hoặc viết sai.", "Hiểu nhầm con trỏ argv đọc được ở hook exec."],
  ["Fault / Defect (khiếm khuyết)", "Biểu hiện tĩnh của error trong mã nguồn: một dòng lệnh sai.", "Dùng bprm->p thay vì mm->arg_start."],
  ["Failure (thất bại)", "Khi fault được thực thi làm hệ thống cho kết quả sai so với kỳ vọng.", "argv đọc ra rỗng → bỏ sót tiến trình."],
], [2400, 3626, 3000], { caption: "Phân biệt error – fault – failure" }));
D.push(P("Chi phí sửa một khiếm khuyết tăng nhanh theo pha phát hiện: lỗi tìm thấy ở giai đoạn yêu cầu rẻ hơn nhiều so với lỗi lọt tới môi trường vận hành. Đây là lý do nguyên lý “kiểm thử sớm” được nhấn mạnh; trong đề tài này, phần lớn khiếm khuyết được phát hiện ngay bằng kiểm thử đơn vị tự động trước khi tích hợp."));
D.push(H2("1.4. Các mức kiểm thử"));
D.push(P("Kiểm thử được tổ chức theo nhiều mức, mỗi mức có đối tượng và mục tiêu riêng, ánh xạ với các pha phát triển theo mô hình chữ V. Nhánh trái của chữ V là các pha xây dựng (từ yêu cầu xuống lập trình), nhánh phải là các mức kiểm thử tương ứng (từ đơn vị lên chấp nhận); mỗi pha bên trái được kiểm chứng bởi mức kiểm thử ngang hàng bên phải."));
D.push(...FIG("02-mo-hinh-chu-v.png", "Mô hình chữ V – ánh xạ pha phát triển với mức kiểm thử trong AegisX"));
D.push(...TABLE(["Mức", "Đối tượng", "Mục tiêu", "Trong AegisX"], [
  ["Đơn vị (Unit)", "Hàm / lớp riêng lẻ", "Đúng logic nội tại", "severity_for_score, calculate_behavior_risk, từng luật"],
  ["Tích hợp (Integration)", "Nhiều thành phần ghép nối", "Đúng giao tiếp giữa các khối", "API + PostgreSQL (ingest → phát hiện → sự cố)"],
  ["Hệ thống (System)", "Toàn hệ thống qua giao diện ngoài", "Đúng hành vi đầu-cuối", "CLI aegisx scan / aegisx live, API qua HTTP"],
  ["Chấp nhận (Acceptance)", "Theo kịch bản người dùng", "Đáp ứng nhu cầu thực tế", "Demo chặn tái lập được (đóng băng, chặn tệp)"],
], [1800, 2400, 2200, 2626], { caption: "Các mức kiểm thử áp dụng cho AegisX" }));
D.push(H2("1.5. Các loại kiểm thử"));
D.push(P("Theo mục tiêu đánh giá, kiểm thử được chia thành nhiều loại bổ sung cho nhau:"));
D.push(BULLET("Kiểm thử chức năng: xác minh phần mềm làm đúng những gì đặc tả yêu cầu — ví dụ điểm số ánh xạ đúng mức severity, API trả đúng mã trạng thái."));
D.push(BULLET("Kiểm thử phi chức năng: đánh giá các thuộc tính như hiệu năng, độ tin cậy, bảo mật — trong AegisX là độ chính xác phát hiện (recall), tỉ lệ báo nhầm (false-positive) và độ trễ."));
D.push(BULLET("Kiểm thử cấu trúc (hộp trắng): dựa trên mã nguồn, đo độ bao phủ các dòng/nhánh đã được thực thi."));
D.push(BULLET("Kiểm thử liên quan đến thay đổi: kiểm thử lại (re-testing) xác nhận lỗi đã sửa, và kiểm thử hồi quy (regression) bảo đảm thay đổi không phá vỡ chức năng cũ — ở đây là chạy lại toàn bộ 1.124 ca pytest sau mỗi commit."));
D.push(H2("1.6. Các kỹ thuật thiết kế ca kiểm thử"));
D.push(H3("1.6.1. Kỹ thuật hộp đen"));
D.push(P("Kỹ thuật hộp đen (black-box) thiết kế ca chỉ dựa trên đặc tả đầu vào/đầu ra, không cần biết cấu trúc mã bên trong. Các kỹ thuật tiêu biểu dùng trong báo cáo:"));
D.push(BULLET("Phân vùng tương đương (Equivalence Partitioning): chia miền đầu vào thành các vùng mà phần mềm được kỳ vọng xử lý giống nhau, rồi chọn một đại diện cho mỗi vùng; giảm số ca mà vẫn giữ độ phủ."));
D.push(BULLET("Phân tích giá trị biên (Boundary Value Analysis): lỗi thường nằm ở biên giữa các vùng, nên chọn các giá trị ngay dưới, tại và ngay trên mỗi ngưỡng."));
D.push(BULLET("Bảng quyết định (Decision Table): liệt kê tổ hợp các điều kiện và hành động tương ứng; phù hợp với logic có nhiều điều kiện kết hợp như chính sách tổ hợp điểm rủi ro."));
D.push(H3("1.6.2. Kỹ thuật hộp trắng"));
D.push(P("Kỹ thuật hộp trắng (white-box) dựa trên cấu trúc mã. Các độ đo bao phủ thường dùng gồm bao phủ câu lệnh (statement), bao phủ nhánh (branch) và bao phủ đường đi (path). Báo cáo dùng công cụ pytest-cov để đo bao phủ câu lệnh cho các module lõi (Chương 7), qua đó phát hiện những nhánh mã chưa có ca kiểm thử chạm tới."));
D.push(H3("1.6.3. Kỹ thuật hộp xám"));
D.push(P("Kỹ thuật hộp xám (grey-box) kết hợp hai hướng trên: người kiểm thử hiểu một phần cấu trúc bên trong (ví dụ sơ đồ ràng buộc dữ liệu Pydantic của API) nhưng vẫn kiểm chứng qua giao diện bên ngoài (HTTP). Cách tiếp cận này giúp thiết kế ca API sát với các ràng buộc thực tế của hệ thống."));
D.push(P("Bảng dưới đây tóm tắt ba kỹ thuật hộp đen và vị trí áp dụng của chúng trong đề tài:"));
D.push(...TABLE(["Kỹ thuật", "Nguyên tắc", "Áp dụng trong AegisX"], [
  ["Phân vùng tương đương", "Chọn đại diện cho mỗi vùng xử lý giống nhau", "FN_003 — vùng độc / vùng lành của bộ nhận dạng dòng lệnh"],
  ["Phân tích giá trị biên", "Thử các giá trị tại và sát ngưỡng", "FN_001 — các ngưỡng mức severity 10/30/60/80"],
  ["Bảng quyết định", "Liệt kê tổ hợp điều kiện → hành động", "FN_002 — chính sách cộng điểm +10 đa chiều"],
], [2400, 3626, 3000], { caption: "Ba kỹ thuật hộp đen và vị trí áp dụng" }));
D.push(...KETLUAN("Chương 1 đã thống nhất thuật ngữ, các mức, loại và kỹ thuật kiểm thử. Các chương sau áp dụng trực tiếp: kiểm thử API (Chương 2), lựa chọn tự động hoá (Chương 3), và thiết kế – thực thi ca theo kỹ thuật hộp đen cùng đo bao phủ hộp trắng (Chương 6, 7)."));
D.push(PB());

// ============================= CHƯƠNG 2 =============================
chapter(2);
D.push(H1("CHƯƠNG 2: KIỂM THỬ API VỚI POSTMAN"));
D.push(...TOMTAT(1, "Chương này trình bày tổng quan về API và kiến trúc RESTful, lý do và cách tiếp cận kiểm thử API, bảng mã trạng thái HTTP, và công cụ Postman/Newman dùng để tự động hoá kiểm thử API của AegisX."));
D.push(H2("2.2. Tổng quan về API"));
D.push(P("API (Application Programming Interface) là tập hợp các quy ước cho phép các thành phần phần mềm giao tiếp với nhau mà không cần biết chi tiết cài đặt bên trong của nhau. Trong AegisX, agent đặt trên máy được giám sát gửi dữ liệu telemetry (sự kiện tiến trình, dòng lệnh) về máy chủ thông qua API web trên giao thức HTTP, dùng định dạng JSON."));
D.push(P("Mục đích của kiểm thử API là xác minh phần giao tiếp này: dữ liệu gửi lên được tiếp nhận, xác thực, xử lý và phản hồi đúng; các trường hợp lỗi (sai xác thực, dữ liệu không hợp lệ) được từ chối đúng cách. Vì nhiều lớp (mạng, xác thực, xử lý, cơ sở dữ liệu) nằm sau một lời gọi API, kiểm thử API cho phép đánh giá hành vi đầu-cuối của tầng dịch vụ."));
D.push(P("Cách API hoạt động tuân theo mô hình yêu cầu – phản hồi (request – response): bên gọi (client) gửi một yêu cầu gồm phương thức, đường dẫn, phần đầu (header) và phần thân (body); bên phục vụ (server) xử lý và trả về một phản hồi gồm mã trạng thái, header và body. Có nhiều phong cách API phổ biến như REST, SOAP, GraphQL và gRPC; AegisX dùng REST vì đơn giản, phổ biến và hợp với dữ liệu dạng tài nguyên."));
D.push(...TABLE(["Loại API", "Đặc điểm", "Ứng dụng tiêu biểu"], [
  ["REST", "Dựa trên tài nguyên + HTTP, dữ liệu JSON, đơn giản", "Dịch vụ web phổ biến (AegisX dùng)"],
  ["SOAP", "Dựa trên XML, hợp đồng chặt (WSDL)", "Hệ thống doanh nghiệp, ngân hàng"],
  ["GraphQL", "Client tự chọn trường cần lấy", "Ứng dụng cần truy vấn linh hoạt"],
  ["gRPC", "Nhị phân, hiệu năng cao, dựa trên HTTP/2", "Giao tiếp giữa các dịch vụ nội bộ"],
], [1500, 4526, 3000], { caption: "Các loại API phổ biến" }));
D.push(P("Về bảo mật, API thường được bảo vệ bằng cơ chế xác thực (authentication) và phân quyền (authorization). AegisX cấp cho mỗi thiết bị một token khi đăng ký; mọi yêu cầu gửi telemetry sau đó phải kèm token hợp lệ trong header Authorization dạng “Bearer”. Yêu cầu không có hoặc sai token bị từ chối với mã 401."));
D.push(P("Ưu điểm của API web REST là tách biệt client và server, dễ mở rộng, độc lập ngôn ngữ và nền tảng; nhược điểm là phụ thuộc thiết kế hợp đồng rõ ràng và cần quản lý phiên bản khi thay đổi. Trong AegisX, API cho phép nhiều agent trên nhiều máy gửi dữ liệu về một dịch vụ trung tâm một cách thống nhất."));
D.push(H2("2.3. RESTful API trong AegisX"));
D.push(P("REST (Representational State Transfer) là một phong cách kiến trúc dựa trên tài nguyên: mỗi tài nguyên có một đường dẫn (endpoint); thao tác trên tài nguyên dùng các phương thức HTTP (GET đọc, POST tạo, PUT/PATCH sửa, DELETE xoá). Một yêu cầu REST gồm đường dẫn, phương thức, header (loại nội dung, xác thực) và body JSON; phản hồi gồm mã trạng thái và body."));
D.push(P("Các endpoint của AegisX được kiểm thử trong báo cáo này:"));
D.push(...TABLE(["Endpoint", "Method", "Ý nghĩa", "Mã thành công"], [
  ["/health/live", "GET", "Kiểm tra dịch vụ còn sống", "200"],
  ["/health/ready", "GET", "Kiểm tra dịch vụ và cơ sở dữ liệu sẵn sàng", "200"],
  ["/api/v1/devices/register", "POST", "Đăng ký thiết bị, cấp token", "201"],
  ["/api/v1/telemetry/events", "POST", "Nhận lô sự kiện (cần Bearer token)", "202"],
], [3000, 1100, 3426, 1500], { caption: "Các endpoint API của AegisX" }));
D.push(P("Mã trạng thái HTTP phản ánh kết quả xử lý, được nhóm theo lớp:"));
D.push(...TABLE(["Nhóm", "Mã tiêu biểu", "Ý nghĩa"], [
  ["2xx – Thành công", "200 OK, 201 Created, 202 Accepted", "Yêu cầu được xử lý thành công"],
  ["4xx – Lỗi phía client", "400, 401 Unauthorized, 404, 422 Unprocessable", "Yêu cầu sai: thiếu xác thực, dữ liệu không hợp lệ"],
  ["5xx – Lỗi phía server", "500, 503 Service Unavailable", "Máy chủ gặp sự cố khi xử lý"],
], [2600, 3426, 3000], { caption: "Các nhóm mã trạng thái HTTP" }));
D.push(H2("2.4. Tổng quan kiểm thử API"));
D.push(P("Kiểm thử API là việc gửi các yêu cầu thật tới một dịch vụ đang chạy và khẳng định (assert) trên phản hồi: mã trạng thái, nội dung thân, thời gian đáp ứng. Khác với kiểm thử đơn vị vốn gọi trực tiếp hàm nội bộ, kiểm thử API đi qua toàn bộ lớp mạng, xác thực, tuần tự hoá dữ liệu và cơ sở dữ liệu thật, nên phản ánh hành vi gần với vận hành thực tế hơn."));
D.push(...TABLE(["Tiêu chí", "Kiểm thử API", "Kiểm thử đơn vị"], [
  ["Phạm vi", "Qua HTTP, nhiều lớp, DB thật", "Một hàm/lớp, cô lập"],
  ["Tốc độ", "Chậm hơn (có mạng, DB)", "Rất nhanh"],
  ["Phát hiện", "Lỗi tích hợp, hợp đồng, xác thực", "Lỗi logic nội tại"],
], [2400, 3626, 3000], { caption: "So sánh kiểm thử API và kiểm thử đơn vị" }));
D.push(P("Cách tiếp cận trong báo cáo: thiết kế ca cho cả luồng chuẩn (đăng ký → lấy token → gửi telemetry hợp lệ) và các nhánh lỗi (token sai/thiếu, dữ liệu không hợp lệ, vượt giới hạn lô), mỗi ca có khẳng định rõ ràng về mã trạng thái kỳ vọng."));
D.push(H2("2.5. Công cụ Postman và Newman"));
D.push(P("Postman là công cụ phổ biến để xây dựng và chạy kiểm thử API. Thành phần chính gồm: Collection (tập hợp các yêu cầu được tổ chức), Request (mô tả một lời gọi API), Environment/Variable (các biến cấu hình như địa chỉ máy chủ, token) và Script kiểm thử viết bằng JavaScript (pm.test, pm.expect) để khẳng định trên phản hồi."));
D.push(...TABLE(["Thành phần", "Vai trò"], [
  ["Collection", "Tập hợp các yêu cầu được tổ chức theo nhóm, có thể chạy hàng loạt"],
  ["Request", "Mô tả một lời gọi: method, URL, header, body"],
  ["Environment / Variable", "Lưu cấu hình (base_url, token) để tái dùng, tách khỏi request"],
  ["Pre-request / Test script", "Mã JavaScript chạy trước/sau request để chuẩn bị dữ liệu và khẳng định"],
  ["Newman", "Bộ chạy dòng lệnh để tự động hoá và tích hợp CI"],
], [2800, 6226], { caption: "Các thành phần chính của Postman" }));
D.push(P("Newman là bộ chạy dòng lệnh của Postman, cho phép thực thi một Collection tự động và kết xuất báo cáo, nhờ đó dễ dàng nhúng kiểm thử API vào quy trình tích hợp liên tục (CI). Báo cáo dùng Collection AegisX-API.postman_collection.json (thư mục docs/testing/postman/) và chạy bằng Newman; kết quả chi tiết trình bày ở Chương 6 và 7."));
D.push(...KETLUAN("Chương 2 đã xác định bề mặt API, bảng mã trạng thái và công cụ kiểm thử. Thiết kế ca cụ thể cho từng endpoint được trình bày ở mục 6.5 và kết quả chạy thật ở Chương 7."));
D.push(PB());

// ============================= CHƯƠNG 3 =============================
chapter(3);
D.push(H1("CHƯƠNG 3: KIỂM THỬ TỰ ĐỘNG (pytest VÀ KIỂM THỬ CLI THAY SELENIUM)"));
D.push(...TOMTAT(1, "Chương này trình bày tổng quan kiểm thử tự động (quy trình, các loại, ưu – nhược điểm, so sánh với thủ công), giải thích vì sao đề tài thay Selenium bằng pytest kết hợp kiểm thử CLI và Newman, và giới thiệu các thành phần của pytest."));
D.push(H2("3.2. Tổng quan về kiểm thử tự động"));
D.push(P("Kiểm thử tự động là việc dùng công cụ/phần mềm để thực thi ca kiểm thử, so sánh kết quả thực tế với kết quả kỳ vọng và báo cáo, thay cho thao tác thủ công của con người. Quy trình thường gồm: xác định ca cần tự động hoá, viết test script, chuẩn bị dữ liệu và môi trường, chạy, thu thập kết quả và phân tích."));
D.push(P("Theo đối tượng, kiểm thử tự động gồm nhiều loại: kiểm thử đơn vị tự động, kiểm thử API tự động, kiểm thử giao diện (UI) tự động, kiểm thử tải/hiệu năng. Ưu điểm của tự động hoá là tốc độ, khả năng lặp lại chính xác và phù hợp cho hồi quy; nhược điểm là chi phí viết và bảo trì script, và không thay thế hoàn toàn được đánh giá trực quan của con người."));
D.push(...TABLE(["Tiêu chí", "Kiểm thử tự động", "Kiểm thử thủ công"], [
  ["Tốc độ lặp lại", "Rất nhanh (1.124 test ≈ 28 giây)", "Chậm, tốn công"],
  ["Độ ổn định", "Chính xác, không mỏi", "Dễ sai sót khi lặp"],
  ["Hồi quy", "Chạy mỗi lần sửa mã", "Khó duy trì"],
  ["Phù hợp", "Logic ổn định, nhiều ca biên", "Khám phá, đánh giá trực quan, demo"],
], [2200, 3826, 3000], { caption: "So sánh kiểm thử tự động và thủ công" }));
D.push(H2("3.3. Vì sao thay Selenium bằng pytest và kiểm thử CLI"));
D.push(P("Bài mẫu dùng Selenium để tự động hoá thao tác trên giao diện web. Tuy nhiên AegisX không có giao diện web cho người dùng cuối — thư mục apps/web hiện chỉ có tài liệu README, chưa có màn hình. Sản phẩm vận hành qua giao diện dòng lệnh (CLI) và API. Do đó, việc dùng Selenium là không phù hợp với bản chất hệ thống. Thay vào đó, báo cáo dùng:"));
D.push(BULLET("pytest làm khung kiểm thử tự động cho engine (đơn vị) và tầng dịch vụ (tích hợp), đóng vai trò “bộ chạy test script” tương tự Selenium/IntelliJ trong bài mẫu;"));
D.push(BULLET("Newman để tự động hoá kiểm thử API (trình bày ở Chương 2, 6, 7);"));
D.push(BULLET("Kiểm thử CLI: chạy lệnh thật như aegisx scan, aegisx live và khẳng định trên đầu ra cùng mã thoát, thay cho thao tác nhấp chuột trên màn hình."));
D.push(P("Kiến nghị gửi giảng viên: do hệ thống không có giao diện web, xin phép thay yêu cầu Selenium bằng kiểm thử tự động CLI kết hợp API như trên. Nếu cần minh hoạ Selenium, có thể bổ sung một giao diện web mỏng ở giai đoạn sau và viết script Selenium cho nó.", { italics: true }));
D.push(H2("3.4. Khung kiểm thử pytest"));
D.push(P("pytest là khung kiểm thử phổ biến cho Python. Các thành phần và tính năng chính được dùng trong đề tài:"));
D.push(BULLET("assert thuần: dùng câu lệnh assert của Python, pytest tự diễn giải chi tiết khi thất bại."));
D.push(BULLET("fixture: chuẩn bị và dọn dẹp dữ liệu/môi trường dùng chung cho nhiều ca (ví dụ một phiên cơ sở dữ liệu, một client HTTP)."));
D.push(BULLET("parametrize: chạy cùng một hàm kiểm thử với nhiều bộ dữ liệu, rất phù hợp cho các ca biên và phân vùng."));
D.push(BULLET("marker và skip: gắn nhãn, bỏ qua có điều kiện (ví dụ 79 ca cần PostgreSQL riêng sẽ bị skip khi không cấu hình)."));
D.push(P("Việc đo độ bao phủ mã được thực hiện qua plugin pytest-cov, kết quả trình bày ở Chương 7. Báo cáo dùng thủ công cho các bản trình diễn chặn (đóng băng tiến trình, chặn tệp — tài liệu docs/blocking.md) và tự động cho engine cùng API."));
D.push(...KETLUAN("Chương 3 đã biện giải lựa chọn công cụ phù hợp với bản chất CLI/API của AegisX, giữ nguyên tinh thần tự động hoá của bài mẫu. Chương 4 giới thiệu hệ thống được kiểm thử."));
D.push(PB());

// ============================= CHƯƠNG 4 =============================
chapter(4);
D.push(H1("CHƯƠNG 4: GIỚI THIỆU HỆ THỐNG AEGISX"));
D.push(...TOMTAT(1, "Chương này mô tả bài toán, kiến trúc và các khối chức năng của AegisX nhằm xác định rõ đối tượng kiểm thử (System Under Test) và các chức năng sẽ được kiểm thử ở các chương sau."));
D.push(H2("4.2. Bài toán và ngữ cảnh"));
D.push(P("AegisX là hệ thống giám sát hành vi nhằm phát hiện dấu hiệu mã độc trên máy Linux theo hướng dựa trên bằng chứng (evidence-first). Hệ thống quan sát tiến trình và dòng lệnh, chấm điểm mức độ nguy hiểm theo bộ luật, tương quan các dấu hiệu thành chuỗi tấn công, cảnh báo và — khi được người dùng chủ động bật — thực hiện các biện pháp chặn có thể đảo ngược. Sơ đồ ngữ cảnh dưới đây mô tả ranh giới hệ thống và các bên liên quan."));
D.push(...FIG("01-ngu-canh-he-thong.png", "Sơ đồ ngữ cảnh hệ thống AegisX"));
D.push(H2("4.3. Kiến trúc và các khối chức năng"));
D.push(P("Về triển khai, AegisX gồm các thành phần chạy tại thiết bị và phía dịch vụ:"));
D.push(...FIG("02-trien-khai-he-thong.png", "Sơ đồ triển khai các thành phần của AegisX"));
D.push(BULLET("Agent và eBPF (Rust, components/ebpf-helper): bắt sự kiện thực thi (exec) ngay trong nhân, lấy đối số dòng lệnh tại điểm móc sched_process_exec nên không bị “đua” với các tiến trình ngắn."));
D.push(BULLET("API máy chủ (Python/FastAPI, apps/api): tiếp nhận telemetry, chạy bộ máy phát hiện, tương quan và tạo sự cố; lưu trữ trong PostgreSQL."));
D.push(BULLET("Bộ máy phát hiện (detection/): bộ luật dòng lệnh gồm 22 luật, ánh xạ điểm → mức severity (severity.py), tổ hợp rủi ro đa chiều (behavior_risk.py)."));
D.push(BULLET("Giao diện dòng lệnh (operator/): aegisx scan quét tĩnh tệp, aegisx live giám sát và phản hồi, scan-watch chặn tệp khi truy cập, notify cảnh báo trên màn hình."));
D.push(H2("4.4. Các chức năng được kiểm thử"));
D.push(P("Báo cáo tập trung kiểm thử các chức năng quyết định tính đúng đắn của hệ thống, đặt mã FN_001…FN_006 (xem chi tiết ở Chương 5 và Phụ lục A)."));
D.push(...KETLUAN("Đã khoanh vùng đối tượng kiểm thử và các chức năng trọng tâm. Chương 5 lập kế hoạch kiểm thử cho các chức năng này."));
D.push(PB());

// ============================= CHƯƠNG 5 =============================
chapter(5);
D.push(H1("CHƯƠNG 5: LẬP KẾ HOẠCH KIỂM THỬ"));
D.push(...TOMTAT(1, "Chương này xác định phạm vi (các chức năng FN_001–006), mục tiêu, quy trình và chiến lược kiểm thử, thứ tự ưu tiên, tiêu chuẩn hoàn thành, tài nguyên sử dụng và kết quả mong muốn."));
D.push(H2("5.2. Giới thiệu và phạm vi"));
D.push(P("Phạm vi kiểm thử gồm các chức năng cốt lõi, mã hoá FN:"));
D.push(...TABLE(["Mã", "Chức năng", "Thành phần", "Kỹ thuật kiểm thử"], [
  ["FN_001", "Ánh xạ điểm → mức severity", "detection/severity.py", "Giá trị biên (BVA)"],
  ["FN_002", "Tổ hợp rủi ro đa chiều (+10)", "detection/behavior_risk.py", "Bảng quyết định"],
  ["FN_003", "Nhận dạng dòng lệnh (22 luật)", "detection/rules/command_line.py", "Phân vùng tương đương"],
  ["FN_004", "API đăng ký thiết bị", "api/devices.py", "Kiểm thử API"],
  ["FN_005", "API nhận telemetry", "api/telemetry.py", "Kiểm thử API"],
  ["FN_006", "Health check", "api/health.py", "Kiểm thử API"],
], [1100, 3200, 3026, 1700], { caption: "Phạm vi chức năng kiểm thử và kỹ thuật áp dụng" }));
D.push(P("Mục tiêu: chứng minh logic chấm điểm đúng tại mọi biên mức; chính sách cộng điểm +10 đúng theo bảng quyết định; bộ nhận dạng khớp đúng ở vùng độc và không báo nhầm ở vùng lành; API trả đúng mã trạng thái cho cả luồng chuẩn và các ca lỗi."));
D.push(H2("5.3. Quy trình và chiến lược kiểm thử"));
D.push(P("Quy trình kiểm thử áp dụng gồm bốn bước, có vòng lặp sửa lỗi – kiểm lại khi phát hiện khiếm khuyết:"));
D.push(...FIG("01-quy-trinh-kiem-thu.png", "Quy trình kiểm thử bốn bước áp dụng cho AegisX"));
D.push(BULLET("Xây dựng ca: từ đặc tả (các dải severity, chính sách +10, hợp đồng HTTP) sinh ca bằng BVA, phân vùng tương đương và bảng quyết định."));
D.push(BULLET("Phương pháp: tester viết ca, tự động hoá bằng pytest (engine) và Newman (API), rồi kết xuất báo cáo PASS/FAIL và độ bao phủ."));
D.push(BULLET("Thứ tự ưu tiên: kiểm thử engine (lõi) trước, sau đó kiểm thử API, cuối cùng là demo mức hệ thống."));
D.push(BULLET("Tiêu chuẩn hoàn thành: phủ hết phạm vi; mọi khiếm khuyết từ mức trung bình trở lên đã được sửa và kiểm lại (xem Nhật ký lỗi, Phụ lục A)."));
D.push(BULLET("Điều kiện thành công: 100% ca đã thiết kế đạt PASS; độ bao phủ các module lõi đạt mục tiêu."));
D.push(BULLET("Điều kiện tái kiểm: chạy lại toàn bộ bộ kiểm thử sau mỗi lần thay đổi mã."));
D.push(P("Việc phân bổ số lượng ca tuân theo mô hình kim tự tháp kiểm thử — nhiều ca đơn vị ở đáy (nhanh, rẻ), ít ca hệ thống ở đỉnh (chậm, tốn kém):"));
D.push(...FIG("06-kim-tu-thap.png", "Kim tự tháp kiểm thử của AegisX"));
D.push(H2("5.4. Tài nguyên sử dụng"));
D.push(...TABLE(["Hoạt động", "Công cụ", "Nhà cung cấp"], [
  ["Khung kiểm thử tự động (engine)", "pytest 8.x", "pytest-dev"],
  ["Đo độ bao phủ mã", "pytest-cov / coverage 7.x", "nedbat"],
  ["Kiểm thử API", "Postman Collection + Newman", "Postman Inc."],
  ["Môi trường chạy API", "FastAPI + Uvicorn + PostgreSQL", "—"],
  ["Kiểm thử agent (eBPF)", "cargo test (Rust)", "Rust project"],
  ["Quản lý ca & test viewpoint", "Microsoft Excel (.xlsx)", "Microsoft"],
  ["Soạn thảo báo cáo", "Microsoft Word (.docx)", "Microsoft"],
], [3400, 3626, 2000], { caption: "Tài nguyên sử dụng trong kiểm thử" }));
D.push(H2("5.5. Môi trường kiểm thử"));
D.push(P("Kiểm thử được thực hiện trên môi trường phát triển thực tế của đề tài:"));
D.push(...TABLE(["Thành phần", "Cấu hình"], [
  ["Hệ điều hành", "Linux (Fedora, nhân 7.x)"],
  ["Ngôn ngữ/chạy", "Python 3.14 (API, engine), Rust (agent eBPF), Node.js (Newman)"],
  ["Cơ sở dữ liệu", "PostgreSQL (chạy cục bộ cho kiểm thử tích hợp và API)"],
  ["Máy chủ API", "FastAPI chạy bằng Uvicorn tại 127.0.0.1:8099"],
  ["Công cụ đo", "pytest, pytest-cov, cargo test, Newman"],
], [2600, 6426], { caption: "Môi trường kiểm thử" }));
D.push(H2("5.6. Kết quả mong muốn"));
D.push(P("Toàn bộ 44 ca kiểm thử thiết kế (36 ca engine + 8 ca API) đạt PASS; bộ hồi quy không hỏng; độ bao phủ các module lõi đạt từ 90% trở lên."));
D.push(...KETLUAN("Kế hoạch, chiến lược và tài nguyên đã sẵn sàng. Chương 6 thiết kế chi tiết từng ca kiểm thử theo các kỹ thuật đã chọn."));
D.push(PB());

// ============================= CHƯƠNG 6 =============================
chapter(6);
D.push(H1("CHƯƠNG 6: PHÂN TÍCH VÀ THIẾT KẾ CA KIỂM THỬ"));
D.push(...TOMTAT(1, "Chương này thiết kế ca kiểm thử cho engine lõi bằng ba kỹ thuật hộp đen (giá trị biên, bảng quyết định, phân vùng tương đương) và cho API. Mỗi chức năng được trình bày theo trình tự: mô tả đầu vào, phạm vi kiểm thử, bảng test viewpoint và bảng ca kiểm thử. Cột “Thực tế” là kết quả chạy thật bộ sinh dữ liệu docs/testing/gen_engine_testcases.py và Newman trên API đang chạy; bảng chi tiết dạng Excel đặt trong docs/testing/excel/."));

// 6.2 FN_001
D.push(H2("6.2. FN_001 — Giá trị biên cho severity_for_score"));
D.push(P("Mô tả đầu vào: hàm nhận một tham số score kiểu số nguyên và trả về mức severity tương ứng."));
D.push(...TABLE(["No.", "Item", "Type", "Required", "Miền hợp lệ", "Định dạng hợp lệ"], [
  ["1", "score", "int", "Có", "0 … 100", "Số nguyên thuần (không bool, không float)"],
], [700, 1800, 1300, 1400, 1800, 2026], { caption: "Mô tả đầu vào chức năng FN_001" }));
D.push(P("Phạm vi kiểm thử: ánh xạ điểm sang 5 mức theo các ngưỡng nửa mở informational [0,10), low [10,30), medium [30,60), high [60,80), critical [80,100]; đầu vào ngoài miền hoặc sai kiểu phải sinh lỗi ValueError. Phân tích giá trị biên chọn giá trị ngay dưới và ngay tại mỗi ngưỡng, cùng biên miền:"));
D.push(...FIG("03-gia-tri-bien.png", "Trục số minh hoạ các ngưỡng severity và điểm giá trị biên"));
D.push(...TABLE(["No.", "Mục lớn", "Mục trung", "Mục nhỏ (giá trị)", "Mục xác nhận"], [
  ["1", "Ánh xạ điểm→mức", "Tại/sát ngưỡng", "9, 10, 29, 30, 59, 60, 79, 80", "Đúng mức ở mỗi biên"],
  ["2", "Biên miền", "Hai đầu miền", "0, 100", "informational / critical"],
  ["3", "Ngoài miền", "Dưới/trên miền", "−1, 101", "ValueError"],
  ["4", "Sai kiểu", "Kiểu không hợp lệ", "True (bool), 59.9 (float)", "ValueError"],
], [600, 2000, 1900, 2600, 1926], { caption: "Test viewpoint cho FN_001" }));
D.push(...TABLE(["ID", "Đầu vào", "Kỳ vọng", "Thực tế", "Status"], [
  ["TC-SEV-01", "-1", "ValueError", "ValueError", "PASS"], ["TC-SEV-02", "0", "informational", "informational", "PASS"],
  ["TC-SEV-03", "9", "informational", "informational", "PASS"], ["TC-SEV-04", "10", "low", "low", "PASS"],
  ["TC-SEV-05", "29", "low", "low", "PASS"], ["TC-SEV-06", "30", "medium", "medium", "PASS"],
  ["TC-SEV-07", "59", "medium", "medium", "PASS"], ["TC-SEV-08", "60", "high", "high", "PASS"],
  ["TC-SEV-09", "79", "high", "high", "PASS"], ["TC-SEV-10", "80", "critical", "critical", "PASS"],
  ["TC-SEV-11", "100", "critical", "critical", "PASS"], ["TC-SEV-12", "101", "ValueError", "ValueError", "PASS"],
  ["TC-SEV-13", "True (bool)", "ValueError", "ValueError", "PASS"], ["TC-SEV-14", "59.9 (float)", "ValueError", "ValueError", "PASS"],
], [1600, 1800, 2313, 2313, 1000], { statusCol: 5, caption: "Ca kiểm thử giá trị biên cho severity_for_score — 14/14 PASS" }));

// 6.3 FN_002
D.push(H2("6.3. FN_002 — Bảng quyết định cho calculate_behavior_risk"));
D.push(P("Mô tả đầu vào: hàm nhận một danh sách phát hiện (mỗi phát hiện có rule_id và điểm). Điểm tổng hợp = giá trị lớn nhất theo từng chiều hành vi; nếu chiều mạnh nhất ≥ 80 và có từ hai chiều độc lập trở lên thì cộng thêm 10 (chặn trần 100). Bảng quyết định liệt kê các tổ hợp điều kiện:"));
D.push(...TABLE(["Quy tắc", "Đk1: mạnh nhất ≥ 80", "Đk2: ≥ 2 chiều độc lập", "Hành động"], [
  ["R1", "F", "—", "Trả giá trị lớn nhất"],
  ["R2", "T", "F (cùng một chiều)", "Trả giá trị lớn nhất (không +10)"],
  ["R3", "T", "T", "Trả min(100, lớn nhất + 10)"],
], [1200, 2900, 2900, 2026], { caption: "Bảng quyết định chính sách tổ hợp điểm rủi ro" }));
D.push(P("Từ bảng quyết định, test viewpoint xác định các nhóm cần kiểm: mỗi quy tắc R1–R3 và các trường hợp biên (chạm trần 100, điểm bị bỏ qua):"));
D.push(...TABLE(["No.", "Mục lớn", "Mục trung", "Mục nhỏ", "Mục xác nhận"], [
  ["1", "Tổ hợp điểm", "Một chiều", "yếu / mạnh", "Trả đúng max"],
  ["2", "Tổ hợp điểm", "Nhiều chiều độc lập", "mạnh nhất ≥ 80", "Cộng +10, chặn trần 100"],
  ["3", "Tổ hợp điểm", "Cùng một chiều", "hai phát hiện cùng chiều", "Không cộng +10"],
  ["4", "Dữ liệu bất thường", "Loại bỏ", "rule lạ / điểm ≤ 0", "Bỏ qua, không tính"],
], [600, 1900, 2200, 2400, 1926], { caption: "Test viewpoint cho FN_002" }));
D.push(...TABLE(["ID", "Điều kiện", "Kỳ vọng", "Thực tế", "Status"], [
  ["TC-RISK-01", "Rỗng (không có phát hiện)", "0", "0", "PASS"], ["TC-RISK-02", "1 chiều mạnh (shell 90)", "90", "90", "PASS"],
  ["TC-RISK-03", "1 chiều yếu (history 35)", "35", "35", "PASS"], ["TC-RISK-04", "2 chiều, mạnh nhất < 80 (35+60)", "60", "60", "PASS"],
  ["TC-RISK-05", "2 chiều độc lập ≥ 80 (shell 90 + audit 85)", "100", "100", "PASS"], ["TC-RISK-06", "2 phát hiện CÙNG chiều (90 + 95)", "95", "95", "PASS"],
  ["TC-RISK-07", "2 chiều độc lập, +10 chạm trần (95+85)", "100", "100", "PASS"], ["TC-RISK-08", "rule không thuộc chiều nào → bỏ", "0", "0", "PASS"],
  ["TC-RISK-09", "điểm ≤ 0 → bỏ", "0", "0", "PASS"], ["TC-RISK-10", "2 chiều độc lập, mạnh nhất = 80 (setuid 80 + fw 60)", "90", "90", "PASS"],
  ["TC-RISK-11", "CÙNG chiều defense_evasion (tamper 80 + fw 60)", "80", "80", "PASS"],
], [1500, 4026, 1250, 1250, 1000], { statusCol: 5, caption: "Ca kiểm thử bảng quyết định tổ hợp rủi ro — 11/11 PASS" }));

// 6.4 FN_003
D.push(H2("6.4. FN_003 — Phân vùng tương đương cho bộ nhận dạng dòng lệnh"));
D.push(P("Mô tả đầu vào: bộ nhận dạng nhận một sự kiện tiến trình chứa đối số dòng lệnh (argv) và đường dẫn tệp thực thi, rồi quyết định có khớp luật nguy hiểm nào không. Miền đầu vào được chia thành hai vùng tương đương: vùng độc (phải khớp đúng luật) và vùng lành (không được khớp luật nào, tránh báo nhầm). Vùng lành cố ý chứa các chuỗi “gần giống” để thử đánh lừa bộ nhận dạng."));
D.push(...FIG("04-phan-vung-tuong-duong.png", "Phân vùng tương đương vùng độc / vùng lành cho bộ nhận dạng dòng lệnh"));
D.push(...TABLE(["No.", "Mục lớn", "Mục trung", "Mục nhỏ", "Mục xác nhận"], [
  ["1", "Nhận dạng", "Vùng độc", "reverse shell, tải-chạy, vô hiệu hoá giám sát", "Khớp đúng luật tương ứng"],
  ["2", "Nhận dạng", "Vùng lành", "lệnh thường, chuỗi gần giống không redirect", "Không luật nào khớp (0 báo nhầm)"],
], [600, 1900, 1800, 2800, 1926], { caption: "Test viewpoint cho FN_003" }));
D.push(...TABLE(["ID", "Vùng", "Đầu vào (argv)", "Kỳ vọng", "Thực tế", "Status"], [
  ["TC-EP-01", "độc", "bash reverse shell /dev/tcp", "khớp BASH_SOCKET_SHELL_V1", "khớp", "PASS"],
  ["TC-EP-02", "độc", "nc -e /bin/sh", "khớp NETCAT_EXEC_SHELL_V1", "khớp", "PASS"],
  ["TC-EP-03", "độc", "python socket shell", "khớp PYTHON_SOCKET_SHELL_V1", "khớp", "PASS"],
  ["TC-EP-04", "độc", "curl … | sh", "khớp DOWNLOAD_PIPE_SHELL_V1", "khớp", "PASS"],
  ["TC-EP-05", "độc", "systemctl stop auditd", "khớp SECURITY_TOOL_TAMPER_V1", "khớp", "PASS"],
  ["TC-EP-06", "lành", "echo chuỗi chứa /dev/tcp (không redirect)", "không khớp", "không khớp", "PASS"],
  ["TC-EP-07", "lành", "nc host port (không -e)", "không khớp", "không khớp", "PASS"],
  ["TC-EP-08", "lành", "python in chuỗi (không dup2 + shell)", "không khớp", "không khớp", "PASS"],
  ["TC-EP-09", "lành", "curl -o file (không pipe shell)", "không khớp", "không khớp", "PASS"],
  ["TC-EP-10", "lành", "systemctl restart nginx", "không khớp", "không khớp", "PASS"],
  ["TC-EP-11", "lành", "git status", "không khớp", "không khớp", "PASS"],
], [1300, 900, 2626, 2100, 1100, 1000], { statusCol: 6, caption: "Ca kiểm thử phân vùng tương đương — 11/11 PASS (5 vùng độc khớp đúng, 6 vùng lành không báo nhầm)" }));

// 6.5 API
D.push(H2("6.5. FN_004–FN_006 — Ca kiểm thử API"));
D.push(P("Mô tả request đăng ký thiết bị (POST /api/v1/devices/register) — các trường và ràng buộc:"));
D.push(...TABLE(["Trường", "Kiểu", "Bắt buộc", "Ràng buộc"], [
  ["external_id", "string", "Có", "3–128 ký tự, khớp ^[A-Za-z0-9._:-]+$"],
  ["name", "string", "Có", "1–128 ký tự"],
  ["os", "string", "Có", "Giá trị cố định “Linux”"],
  ["os_version / kernel", "string", "Có", "1–128 ký tự"],
  ["architecture", "string", "Có", "1–64 ký tự"],
], [2100, 1300, 1400, 4226], { caption: "Mô tả request đăng ký thiết bị" }));
D.push(P("Mô tả request gửi telemetry (POST /api/v1/telemetry/events) — lô sự kiện kèm xác thực:"));
D.push(...TABLE(["Thành phần", "Kiểu", "Bắt buộc", "Ràng buộc"], [
  ["Header Authorization", "string", "Có", "“Bearer <token>” hợp lệ, nếu không → 401"],
  ["events", "mảng", "Có", "1–100 phần tử; vượt 100 → 422"],
  ["events[].pid", "int", "Có", "> 0; giá trị âm → 422"],
  ["events[].event_type", "string", "Có", "Thuộc tập loại sự kiện hợp lệ"],
], [2300, 1200, 1300, 4226], { caption: "Mô tả request gửi telemetry" }));
D.push(P("Luồng kiểm thử API: đăng ký thiết bị để nhận token, dùng token gửi telemetry hợp lệ, và kiểm các nhánh lỗi xác thực/ràng buộc dữ liệu:"));
D.push(...FIG("05-luong-api.png", "Luồng kiểm thử API và các nhánh mã trạng thái"));
D.push(...TABLE(["ID", "Mô tả", "Steps", "Kỳ vọng", "Thực tế", "Status"], [
  ["TC-API-01", "Health live", "GET /health/live", "200, status=ok", "HTTP 200, 2/2 assert", "PASS"],
  ["TC-API-02", "Health ready", "GET /health/ready", "200, status=ready", "HTTP 200, 2/2 assert", "PASS"],
  ["TC-API-03", "Đăng ký thiết bị", "POST /devices/register (payload hợp lệ)", "201 + token", "HTTP 201, 3/3 assert", "PASS"],
  ["TC-API-04", "Telemetry hợp lệ", "POST /telemetry/events + token", "202", "HTTP 202, 1/1 assert", "PASS"],
  ["TC-API-05", "Token sai", "POST + Bearer sai", "401", "HTTP 401", "PASS"],
  ["TC-API-06", "Thiếu Authorization", "POST không header", "401", "HTTP 401", "PASS"],
  ["TC-API-07", "pid âm (-5)", "POST data.pid = -5", "422", "HTTP 422", "PASS"],
  ["TC-API-08", "Lô 101 sự kiện (>100)", "POST 101 events", "422", "HTTP 422", "PASS"],
], [1300, 1900, 2426, 1200, 1200, 1000], { statusCol: 6, caption: "Ca kiểm thử API — 8 request / 12 assertion, 0 fail (TB 26ms)" }));
D.push(...KETLUAN("Đã thiết kế 44 ca bằng ba kỹ thuật hộp đen và kiểm thử API, mỗi ca có kỳ vọng rõ ràng và đã chạy thật. Chương 7 thực thi và tổng hợp kết quả."));
D.push(PB());

// ============================= CHƯƠNG 7 =============================
chapter(7);
D.push(H1("CHƯƠNG 7: THỰC THI VÀ BÁO CÁO"));
D.push(...TOMTAT(1, "Chương này trình bày việc thực thi tự động các ca đã thiết kế, bảng TEST REPORT tổng hợp và độ bao phủ mã đo được."));
D.push(H2("7.2. Thực thi kiểm thử"));
D.push(P("Thực thi tự động (engine): chạy lệnh python docs/testing/gen_engine_testcases.py để sinh và khẳng định 36 ca BVA, bảng quyết định và phân vùng tương đương trực tiếp trên engine → 36/36 PASS. Bộ hồi quy đầy đủ: pytest trên apps/api → 1.124 PASS, 79 SKIP (79 ca cần PostgreSQL riêng cho kiểm thử tích hợp); cargo test trên agent eBPF → 43 PASS, 1 ignored; launcher → 256 ca thu thập."));
D.push(P("Thực thi tự động (API): newman run collection trên API đang chạy → 8 request / 12 assertion, 0 fail, thời gian đáp ứng trung bình 26ms."));
D.push(P("Kết quả chi tiết theo từng nhóm chức năng:"));
D.push(BULLET("FN_001 (BVA severity): thiết kế 14 ca kiểm giá trị biên và biên miền; chạy tự động bằng bộ sinh dữ liệu trên engine; kết quả pass 14/14."));
D.push(BULLET("FN_002 (bảng quyết định tổ hợp rủi ro): thiết kế 11 ca phủ các quy tắc R1–R3 và trường hợp chạm trần/bỏ qua; pass 11/11."));
D.push(BULLET("FN_003 (phân vùng tương đương): thiết kế 11 ca gồm 5 vùng độc và 6 vùng lành; vùng độc khớp đúng luật, vùng lành không báo nhầm; pass 11/11."));
D.push(BULLET("FN_004–006 (API): thiết kế 8 ca gồm luồng chuẩn và nhánh lỗi (401, 422), chạy bằng Newman trên API live; pass 8/8 với 12/12 assertion."));
D.push(...FIG("07-ketqua-pass-fail.png", "Kết quả kiểm thử theo nhóm — 44/44 PASS"));
D.push(H2("7.3. Báo cáo tổng hợp (TEST REPORT)"));
D.push(...TABLE(["No.", "Sheet", "Chức năng", "Total", "Pass", "Fail", "Blocked", "Not run", "Auto", "Progress"], [
  ["1", "BVA-Severity", "FN_001", "14", "14", "0", "0", "0", "14", "100%"],
  ["2", "DecisionTable-Risk", "FN_002", "11", "11", "0", "0", "0", "11", "100%"],
  ["3", "Equivalence-Rules", "FN_003", "11", "11", "0", "0", "0", "11", "100%"],
  ["4", "Testcase API", "FN_004–006", "8", "8", "0", "0", "0", "8", "100%"],
  ["", "TỔNG", "", "44", "44", "0", "0", "0", "44", "100%"],
], [600, 1826, 1400, 700, 650, 650, 800, 800, 700, 900], { caption: "Báo cáo tổng hợp kết quả kiểm thử — tỉ lệ Pass 44/44 = 100%" }));
D.push(H2("7.4. Độ bao phủ mã (kiểm thử hộp trắng)"));
D.push(P("Độ bao phủ câu lệnh được đo bằng pytest-cov trên apps/api (dữ liệu thô: docs/testing/data/coverage.txt):"));
D.push(...FIG("08-do-bao-phu.png", "Độ bao phủ mã theo module"));
D.push(...TABLE(["Module", "Độ bao phủ", "Ghi chú"], [
  ["detection/severity.py", "100%", "Module ánh xạ mức — kiểm kỹ bằng BVA"],
  ["detection/behavior_risk.py", "100%", "Module tổ hợp điểm — kiểm bằng bảng quyết định"],
  ["detection/rules/command_line.py", "91%", "Bộ nhận dạng 22 luật"],
  ["operator/scan.py", "82%", "Quét tĩnh tệp"],
  ["operator/notify.py", "76%", "Cảnh báo desktop"],
  ["operator/scan_watch.py", "29%", "Mã fanotify cần quyền root — kiểm bằng demo thủ công"],
  ["TỔNG (aegisx_api)", "84%", "Toàn bộ gói API"],
], [3600, 1500, 3926], { caption: "Độ bao phủ mã các module chính" }));
D.push(P("Hai module quyết định tính đúng đắn của hệ thống an ninh (severity và behavior_risk) đạt bao phủ 100%. Phần thấp (scan_watch 29%) là mã fanotify yêu cầu quyền root và tương tác nhân, khó kiểm bằng kiểm thử đơn vị, nên được kiểm chứng bằng bản trình diễn mức hệ thống thủ công; điều này được nêu rõ như một hạn chế."));
D.push(...KETLUAN("Toàn bộ 44 ca thiết kế đạt PASS, bộ hồi quy ổn định, độ bao phủ tổng 84% với hai module quyết định đạt 100%. Kết quả đáp ứng các tiêu chuẩn đã đề ra ở Chương 5."));
D.push(PB());

// ============================= KẾT LUẬN =============================
chapter("KL");
D.push(H1("KẾT LUẬN VÀ KIẾN NGHỊ"));
D.push(H2("Kết quả đạt được"));
D.push(P("Đề tài đã thiết kế và chạy thật 44 ca kiểm thử bằng ba kỹ thuật hộp đen (giá trị biên, bảng quyết định, phân vùng tương đương) cho engine lõi và 8 ca kiểm thử API bằng Postman/Newman — tất cả đạt PASS (tỉ lệ 100%). Bộ hồi quy gồm 1.124 ca pytest (API), 43 ca cargo test (agent) và 256 ca (launcher) đều ổn định. Độ bao phủ mã tổng đạt 84%, trong đó hai module quyết định an ninh đạt 100%. Mọi số liệu đều tái lập được từ các script và dữ liệu thô kèm theo trong thư mục docs/testing/."));
D.push(P("Về mặt kiến thức, đề tài đã vận dụng được quy trình kiểm thử, các kỹ thuật thiết kế ca, kiểm thử API với Postman/Newman và đo độ bao phủ mã — đúng các nội dung trọng tâm của môn học."));
D.push(H2("Hạn chế"));
D.push(P("Hệ thống chưa có giao diện web nên không minh hoạ được kiểm thử tự động giao diện bằng Selenium. Một phần mã (fanotify, eBPF) cần quyền root và tương tác nhân nên độ bao phủ kiểm thử đơn vị thấp, phải bù bằng demo thủ công. Báo cáo cũng chưa thực hiện kiểm thử tải/hiệu năng cho API."));
D.push(H2("Hướng phát triển"));
D.push(P("Bổ sung một giao diện web mỏng và viết kiểm thử Selenium tương ứng; thêm kiểm thử tải API (Newman hoặc k6); mở rộng ca biên cho các luật dòng lệnh còn lại; và đưa toàn bộ bộ kiểm thử vào cổng kiểm soát CI để tự động chặn hồi quy."));
D.push(PB());

// ============================= TLTK =============================
D.push(H1("TÀI LIỆU THAM KHẢO"));
[
  "[1] ISTQB Foundation Level Syllabus — các mức, loại và kỹ thuật kiểm thử phần mềm.",
  "[2] Glenford J. Myers, “The Art of Software Testing”.",
  "[3] Pydantic và FastAPI documentation — ràng buộc dữ liệu và mã trạng thái HTTP.",
  "[4] Postman Learning Center — Collection, assertion và Newman.",
  "[5] Tài liệu nội bộ AegisX: docs/blocking.md, docs/validation/.",
].forEach((t) => D.push(P(t, { align: AlignmentType.LEFT, after: 80 })));
D.push(PB());

// ============================= PHỤ LỤC A =============================
chapter("A");
D.push(H1("PHỤ LỤC A: MÔ TẢ HỆ THỐNG VÀ NHẬT KÝ LỖI"));
D.push(H2("A.1. Chi tiết đầu vào các chức năng kiểm thử"));
D.push(...TABLE(["FN", "Đầu vào", "Ràng buộc"], [
  ["FN_001", "score: int", "0..100, số nguyên thuần (từ chối bool/float)"],
  ["FN_002", "danh sách phát hiện (rule_id, score)", "score > 0, rule_id phải thuộc một chiều hành vi"],
  ["FN_003", "Event(argv, executable, event_type)", "argv ≤ 256 phần tử, tổng ≤ 4096 ký tự"],
  ["FN_004", "external_id, name, os, os_version, kernel, architecture", "external_id khớp ^[A-Za-z0-9._:-]+$, os = Linux"],
  ["FN_005", "events[] + Bearer token", "≤ 100 sự kiện mỗi lô; token hợp lệ"],
  ["FN_006", "(không có tham số)", "—"],
], [1100, 4426, 3500], { caption: "Chi tiết đầu vào các chức năng kiểm thử" }));
D.push(H2("A.2. Nhật ký lỗi (Defect log) — lấy từ lịch sử phát triển thực tế"));
D.push(P("Mỗi khiếm khuyết đi theo chu trình: phát hiện → tìm nguyên nhân → sửa → kiểm lại → ghi nhận (commit)."));
D.push(...TABLE(["#", "Khiếm khuyết", "Nguyên nhân", "Cách sửa và kiểm lại", "Commit"], [
  ["D1", "Bắt exec ở userspace trễ ≈ 275ms, chỉ 9% tiến trình ngắn", "Đọc /proc sau khi tiến trình đã exec (đua)", "Lấy argv trong nhân tại sched_process_exec → recall 100% (80/80)", "c91f76d"],
  ["D2", "argv đọc ra rỗng lúc chạy thật", "Đọc bprm->p (đã cũ ở điểm móc đó)", "Đổi sang mm->arg_start..arg_end → argv đầy đủ", "c91f76d"],
  ["D3", "“bắt được 0,5%” — số liệu sai", "Cửa sổ đo 10 phút lẫn sự kiện cũ", "Đo lại trên cửa sổ sạch → 100%", "2d25371"],
  ["D4", "bash -c '…; sleep' bị exec-replace, mất mã đánh dấu", "Hiểu sai hành vi tối ưu của shell", "Fixture kết thúc bằng builtin (wait) → demo PASS", "93781b3"],
  ["D5", "Chặn (đóng băng) nhưng im lặng, không thông báo", "Thiếu kênh cảnh báo cho hành động", "Thêm notify_action (popup + log) → test PASS", "bb1e871"],
  ["D6", "Dịch vụ khởi động quét thư mục home bị chặn", "SELinux chặn service hệ thống exec tệp user_home_t", "Ghi nhận là hạn chế, tài liệu hoá", "44c1e4e"],
  ["D7", "Rust test cứng 320/384 byte sau khi mở rộng ABI", "ABI bản ghi đổi (thêm cmdline)", "Cập nhật test 584/648 → cargo test PASS", "6d26e7a"],
], [600, 2500, 2200, 2826, 900], { caption: "Nhật ký lỗi theo chu trình phát hiện → nguyên nhân → sửa → kiểm lại → commit" }));

// ===== điền DANH MỤC SƠ ĐỒ/HÌNH + BẢNG BIỂU =====
const dm = [H1("DANH MỤC SƠ ĐỒ, HÌNH ẢNH")];
figures.forEach((f) => dm.push(new Paragraph({ spacing: { after: 60 }, children: [run(f)] })));
dm.push(PB(), H1("DANH MỤC BẢNG BIỂU"));
tables.forEach((t) => dm.push(new Paragraph({ spacing: { after: 60 }, children: [run(t)] })));
dm.push(PB());
D.splice(DM_IDX, 0, ...dm);

// ============================= TÀI LIỆU =============================
const doc = new Document({
  features: { updateFields: true },
  styles: { default: {
    document: { run: { font: FONT, size: 26 } },
    heading1: { run: { font: FONT, size: 32, bold: true }, paragraph: { spacing: { before: 240, after: 120 }, keepNext: true } },
    heading2: { run: { font: FONT, size: 28, bold: true }, paragraph: { spacing: { before: 180, after: 100 }, keepNext: true } },
    heading3: { run: { font: FONT, size: 26, bold: true, italics: true }, paragraph: { spacing: { before: 140, after: 80 }, keepNext: true } },
  } },
  numbering: { config: [{ reference: "bullets", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
    style: { paragraph: { indent: { left: 460, hanging: 260 } } } }] }] },
  sections: [{
    properties: { page: { margin: { top: 1440, bottom: 1440, left: 1440, right: 1440 } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
      children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 22 })] })] }) },
    children: D,
  }],
});
Packer.toBuffer(doc).then((buf) => {
  const out = path.join(__dirname, "..", "BaoCao-KiemThu-AegisX.docx");
  fs.writeFileSync(out, buf);
  console.log("Wrote", out, buf.length, "bytes;", figures.length, "hình,", tables.length, "bảng");
});
