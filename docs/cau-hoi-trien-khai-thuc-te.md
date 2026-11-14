# Tổng quan và các vấn đề thực tế của AegisX

## 1. AegisX là hệ thống gì?

AegisX là hệ thống giám sát an ninh cho máy tính Linux. Hệ thống gồm một agent chạy trên máy cần giám sát và một backend nhận, lưu trữ, phân tích dữ liệu.

Agent hiện có thể:

- Nhận diện máy và đăng ký với backend.
- Thu thập thông tin hệ thống như kernel, uptime, CPU và RAM.
- Theo dõi process bắt đầu hoặc kết thúc.
- Theo dõi một số thay đổi của network listener và network connection.
- Đóng gói telemetry thành event và gửi theo batch về API.
- Lưu event tạm vào SQLite outbox khi chưa gửi được.
- Thử gửi lại dữ liệu khi mạng hoặc server hoạt động trở lại.

Backend hiện có thể:

- Xác thực agent và nhận các event có cấu trúc.
- Lưu telemetry vào PostgreSQL.
- Chạy các detection rule có tính xác định.
- Gom một số detection thành correlation candidate và incident foundation.
- Cung cấp terminal operator console cho môi trường phát triển.

AegisX hiện chưa phải antivirus, EDR hoàn chỉnh hoặc hệ thống ngăn chặn tấn công. Agent chủ yếu quan sát theo chu kỳ và gửi bằng chứng về backend; hệ thống không tự động chặn hoặc khắc phục máy bị tấn công.

## 2. Giới hạn phát hiện malware chạy quá nhanh

Agent hiện dùng polling và so sánh các lần chụp trạng thái. Vì vậy, malware có thể bắt đầu và kết thúc trước lần polling tiếp theo mà không để lại transition mà agent nhìn thấy.

Một malware có thể:

- Chạy trong thời gian ngắn hơn chu kỳ thu thập.
- Tạo process, mở kết nối hoặc thực hiện hành vi rồi tự xóa trước khi agent kịp quan sát.
- Tạo rất nhiều process hoặc network event trong thời gian ngắn, khiến agent không thể gửi hoặc xử lý toàn bộ ngay lập tức.
- Thay đổi hành vi theo thời điểm để tránh các lần lấy mẫu.
- Tấn công hoặc vô hiệu hóa agent trước khi dữ liệu được gửi lên server.

Do đó, việc agent không báo cảnh báo không đồng nghĩa với máy chắc chắn an toàn. Hệ thống hiện là giám sát dựa trên bằng chứng thu thập được, không phải cơ chế bắt được mọi hành vi độc hại.

## 3. Khối lượng event có thể tăng rất lớn

Một máy thật có thể tạo ra lượng process, network và system activity rất lớn, đặc biệt là máy chủ, máy build, máy chạy container hoặc máy có nhiều dịch vụ.

Nếu thu thập quá nhiều dữ liệu:

- CPU và RAM của agent có thể tăng đáng kể.
- Agent có thể cạnh tranh tài nguyên với ứng dụng thật trên máy khách.
- SQLite outbox có thể phình to khi mất mạng hoặc server chậm.
- Disk của máy khách có thể bị đầy vì queue, log và baseline.
- PostgreSQL có thể tăng dung lượng rất nhanh.
- Băng thông mạng giữa máy khách và server có thể bị tiêu tốn nhiều.
- API và database có thể quá tải khi nhiều agent đồng thời gửi dữ liệu.
- Việc lưu toàn bộ event có thể tạo ra một khối dữ liệu lớn nhưng ít giá trị điều tra.

Nếu giới hạn event quá chặt, hệ thống có thể bỏ mất bằng chứng quan trọng. Nếu không giới hạn, phần mềm giám sát có thể trở thành gánh nặng trên máy khách và server.

## 4. Phạm vi hệ điều hành

AegisX hiện tập trung vào Linux. Agent đang phụ thuộc vào các cơ chế đặc thù của Linux để đọc process, network socket và thông tin hệ thống.

Khi cần đưa phần mềm sang Windows hoặc macOS:

- Collector Linux không thể dùng nguyên trạng.
- Windows có Service, Event Log, ETW, WMI, UAC và Group Policy khác Linux.
- macOS có LaunchDaemon, Unified Logging, TCC và System Integrity Protection khác Linux.
- Cần viết lại collector và cơ chế chạy nền cho từng hệ điều hành.
- Dữ liệu thu được giữa các hệ điều hành có thể không tương đương.
- Detection hoạt động trên Linux có thể không có telemetry tương ứng trên Windows/macOS.
- Cần bộ cài riêng cho Linux, Windows và macOS.
- Windows và macOS có yêu cầu riêng về code signing, quyền riêng tư và cập nhật.
- Cần kiểm thử trên nhiều phiên bản hệ điều hành và kiến trúc x64/ARM64.

Nếu chỉ hỗ trợ Linux, phạm vi máy khách bị giới hạn. Nếu hỗ trợ cả Windows và macOS, phần agent, quyền, bộ cài, test và bảo trì sẽ phức tạp hơn nhiều.

## 5. Vị trí lưu dữ liệu

Hệ thống phải xử lý hai loại dữ liệu: dữ liệu tạm trên máy khách và dữ liệu phân tích lâu dài trên server.

Nếu lưu quá nhiều dữ liệu trên máy khách:

- SQLite outbox có thể trở thành một khối dữ liệu lớn.
- Máy mất mạng lâu ngày có thể hết dung lượng đĩa.
- Máy khách có thể trở thành nơi chứa dữ liệu nhạy cảm và bằng chứng điều tra.
- Khi máy hỏng hoặc bị xóa, dữ liệu cục bộ có thể mất.

Nếu gửi toàn bộ dữ liệu về server:

- Process, command line, user và network metadata có thể rời khỏi máy khách.
- Server trung tâm trở thành mục tiêu tấn công và điểm lỗi quan trọng.
- Database có thể tăng dung lượng rất nhanh.
- Nhiều khách hàng dùng chung server có nguy cơ lộ dữ liệu chéo nếu phân quyền sai.
- Một số tổ chức có thể không cho phép dữ liệu endpoint rời khỏi mạng nội bộ.

## 6. Mất mạng và realtime

Agent cần gửi dữ liệu từ máy khách về server nhưng không nên yêu cầu mở cổng từ Internet vào máy khách.

Các giới hạn thực tế:

- Mạng khách hàng có thể chặn kết nối outbound hoặc bắt buộc dùng proxy.
- Máy khách có thể mất mạng trong vài phút hoặc vài ngày.
- Khi mất mạng, event phải nằm trong outbox cục bộ và chiếm dung lượng.
- Khi queue đầy, hệ thống phải bỏ bớt dữ liệu hoặc làm agent chậm lại.
- Khi kết nối lại, nhiều agent có thể đồng thời gửi bù và làm server quá tải.
- Event có thể bị trùng, đến sai thứ tự hoặc đến sau khi incident đã được xử lý.
- Realtime từ agent đến server và realtime từ server đến giao diện là hai bài toán khác nhau.
- API hiện chưa hoàn thiện cơ chế đẩy incident/event realtime cho web UI.
- Polling khiến thời điểm phát hiện luôn có độ trễ và có thể bỏ sót hoạt động ngắn.

## 7. Quyền và khả năng quan sát trên máy khách

Agent cần đọc process, network và thông tin hệ thống, nhưng chạy toàn bộ bằng administrator/root sẽ làm tăng rủi ro nếu agent có lỗi hoặc bị chiếm quyền.

Ngược lại, chạy với quyền thấp có thể khiến agent không nhìn thấy:

- Process của user khác.
- Command line hoặc thông tin nhạy cảm.
- Network connection của process khác.
- Dữ liệu được bảo vệ bởi chính sách hệ điều hành.

Linux, Windows và macOS có mô hình quyền khác nhau. SELinux, AppArmor, Windows Defender, Group Policy, TCC và System Integrity Protection có thể làm cùng một collector hoạt động khác nhau trên từng máy.

Nếu thiếu quyền, hệ thống có thể có vùng mù nhưng người dùng vẫn tưởng rằng máy đang được giám sát đầy đủ.

## 8. Cài đặt và sử dụng bởi người không chuyên

Phiên bản hiện tại phù hợp với môi trường phát triển hơn là người dùng cuối. Việc sử dụng có thể liên quan đến Python, `uv`, Docker/Podman, PostgreSQL, systemd và cấu hình credential.

Các vấn đề thực tế:

- Người dùng không biết phải cài thành phần nào hoặc xử lý lỗi dependency ra sao.
- Máy khách có thể không có quyền administrator/root.
- Máy có thể không có Internet hoặc bị giới hạn bởi proxy và firewall.
- Chưa có bộ cài hoàn chỉnh cho các hệ điều hành mục tiêu.
- Chưa có quy trình đơn giản để enrollment, kiểm tra trạng thái và thu hồi thiết bị.
- Người dùng khó phân biệt máy không có bất thường với máy không gửi được dữ liệu.
- Các khái niệm telemetry, detection, correlation, evidence và confidence khó hiểu với người dùng phổ thông.
- Web UI cho onboarding, quản lý thiết bị và điều tra incident hiện chưa hoàn chỉnh.

## 9. Dữ liệu nhạy cảm và chi phí lưu trữ

Telemetry có thể chứa command line, tên user, tên process, đường dẫn file, địa chỉ mạng và lịch sử hoạt động của nhân viên.

Các vấn đề đáng lo:

- Khách hàng có thể không cho phép gửi các dữ liệu này ra ngoài.
- Database, backup, log và SQLite queue cục bộ đều có thể chứa dữ liệu nhạy cảm.
- Lưu dữ liệu quá lâu làm tăng chi phí, rủi ro lộ lọt và phạm vi ảnh hưởng khi bị tấn công.
- Xóa dữ liệu quá sớm có thể làm mất bằng chứng điều tra.
- Cần giới hạn ai được xem, xuất hoặc xóa evidence.
- Chính sách retention cần tính đến cả dung lượng database trung tâm và dung lượng queue trên từng máy.

## 10. Backup, nâng cấp và khôi phục

Khi triển khai thực tế, hệ thống phải tiếp tục hoạt động sau lỗi phần cứng, lỗi database, mất điện hoặc nâng cấp thất bại.

Các rủi ro gồm:

- Database lỗi hoặc đầy disk làm mất khả năng nhận telemetry.
- Migration lỗi có thể làm API không khởi động được.
- Agent và API khác phiên bản có thể không tương thích.
- Nâng cấp agent thất bại có thể làm mất khả năng giám sát máy khách.
- Khi server ngừng hoạt động, outbox chỉ giữ được dữ liệu trong giới hạn dung lượng.
- Khi server hoạt động lại, nhiều agent gửi bù cùng lúc có thể gây quá tải.
- Nếu backup không chứa đúng database, credential và cấu hình cần thiết, việc khôi phục sẽ không đưa hệ thống trở lại trạng thái hoạt động.

## 11. Khả năng mở rộng và độ tin cậy của kết quả

Một máy chạy được không có nghĩa là hệ thống hoạt động ổn định khi có hàng trăm hoặc hàng nghìn máy.

- Chưa xác định giới hạn số agent và số event mỗi giây.
- Chưa xác định tốc độ tăng dung lượng PostgreSQL theo ngày hoặc tháng.
- Chưa biết mức CPU, RAM, disk và network load chấp nhận được trên máy khách.
- Một agent bị lỗi hoặc bị chiếm quyền có thể gửi payload rất lớn hoặc dữ liệu bất thường.
- API hoặc database có thể vẫn trả lời health check nhưng không xử lý telemetry đúng.
- Detection có thể bỏ sót sự kiện do polling, thiếu quyền hoặc quá tải.
- Một rule có thể tạo false positive trên môi trường này nhưng không tạo trên môi trường khác.
- Cần phân biệt rõ “không phát hiện thấy bất thường” với “không thu thập đủ dữ liệu để kết luận”.

## 12. Các khoảng trống chính trước khi xem là sản phẩm hoàn chỉnh

- Chưa xác định rõ chỉ hỗ trợ Linux hay hỗ trợ thêm Windows và macOS.
- Chưa có agent đa nền tảng tương ứng với cơ chế thu thập và quyền của từng hệ điều hành.
- Chưa có giới hạn rõ ràng cho tốc độ event, dung lượng queue và dung lượng database.
- Chưa chứng minh agent không gây ảnh hưởng đáng kể đến máy thật khi telemetry tăng cao.
- Chưa có web UI hoàn chỉnh cho người không chuyên kỹ thuật.
- Chưa hoàn thiện realtime giữa backend và giao diện.
- Chưa hoàn thiện bộ cài, cập nhật và gỡ cài đặt cho người dùng cuối.
- Chưa hoàn thiện quy trình backup, restore, nâng cấp và rollback.
- Chưa xác định đầy đủ các vùng mù khi malware chạy nhanh hoặc agent thiếu quyền.
- Chưa hoàn thiện chính sách dữ liệu nhạy cảm, retention và phân quyền.
