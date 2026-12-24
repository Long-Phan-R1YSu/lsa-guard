# LSA Guard

Công cụ giám sát an ninh Windows và phát hiện hành vi đánh cắp thông tin xác thực trong môi trường lab.

LSA Guard thu thập, phân tích sự kiện bảo mật và đánh giá trạng thái bảo vệ của các máy Windows thông qua giao diện quản lý tập trung.

## Tính năng

- Giám sát tập trung nhiều máy Windows.
- Thu thập sự kiện Security, System và Sysmon.
- Phát hiện hành vi truy cập LSASS đáng ngờ.
- Phát hiện dấu hiệu SAM Dumping và NTLM Relay.
- Phân loại cảnh báo theo MITRE ATT&CK.
- Đánh giá LSA Protection, Credential Guard và SMB Signing.
- Theo dõi CPU, RAM và độ trễ truyền sự kiện của Agent.
- Xuất báo cáo PDF và CSV.
- Hỗ trợ giao diện sáng và tối.

## Kiến trúc

| Thành phần | Công nghệ |
|---|---|
| Agent | Go |
| Backend | Python, FastAPI |
| Dashboard | PySide6 |
| Cơ sở dữ liệu | SQLite |
| Nguồn sự kiện | Windows Event Log, Sysmon |

Windows Agent → Backend → Detection Engine → Database → Dashboard

## Khả năng phát hiện

| Kỹ thuật | MITRE ATT&CK |
|---|---|
| LSASS Dumping | T1003.001 |
| SAM Dumping | T1003.002 |
| Dấu hiệu NTLM Relay | T1557.001 |

Các quy tắc phát hiện được cấu hình tại `server/rules.json`.

## Cài đặt

### Máy chủ giám sát

Yêu cầu: Windows x64 và Python 3.14.

1. Giải nén `LSA-Guard-Phase08.zip`.
2. Chạy `Setup.cmd`.
3. Khởi động LSA Guard từ Desktop hoặc Start Menu.
4. Cấu hình địa chỉ Server, subnet và token xác thực trong Settings.

Backend tự động khởi động khi ứng dụng được cấu hình.

### Máy Windows cần giám sát

1. Giải nén `VM-Agent.zip` (hoặc `LSA-Guard-Agent.zip`).
2. Cấu hình địa chỉ Server, port và subnet trong `agent.json`.
3. Chạy `Start Agent.cmd` với quyền đọc nhật ký sự kiện phù hợp.
4. Nhập đúng giá trị **Settings → Authentication token** của Dashboard đang **Connected**. Chỉ nhập token, không thêm `Bearer`, dấu nháy hoặc khoảng trắng. Khi nhập, ký tự không hiện trên màn hình.

Nếu gặp **HTTP 401**, Agent hỏi lại token ngay trong console. Để chủ động nhập lại, dừng Agent bằng Ctrl+C và chạy `& ".\Start Agent.cmd" --set-token` trong PowerShell tại thư mục đã giải nén. Agent chỉ lưu token vừa nhập bằng DPAPI sau khi đăng ký thành công (HTTP 204). Bản lưu gắn với tài khoản Windows và địa chỉ Server, không sao chép giữa các máy.

Nếu đã đặt biến môi trường `LSA_TOKEN`, biến này có ưu tiên cao hơn DPAPI khi chạy bình thường. Hãy cập nhật hoặc bỏ biến cũ trước lần khởi động tiếp theo. Không đưa token vào `agent.json`, lệnh khởi chạy hoặc file ZIP.

Cài đặt Sysmon và kiểm tra cấu hình tại `sysmon/lsa-guard.xml` để mở rộng khả năng thu thập sự kiện.

## Build từ mã nguồn

Yêu cầu: Python 3.14 và Go 1.24 trở lên.

```powershell
.\Setup.cmd
go -C agent build -trimpath -ldflags="-s -w" -o ..\dist\lsa-guard-agent.exe .
.\.venv\Scripts\python.exe .\tools\package.py
```

Các gói triển khai được tạo trong thư mục `dist/`.

## Bảo mật và giới hạn

- Chỉ sử dụng trong môi trường lab cô lập và được cấp phép.
- Kết nối HTTP chưa được mã hóa.
- Token lưu trên máy được bảo vệ bằng Windows DPAPI.
- Khả năng phát hiện phụ thuộc vào nguồn sự kiện, cấu hình audit và quyền của Agent.
- Cảnh báo phản ánh hành vi đáng ngờ, không khẳng định hệ thống đã bị xâm nhập.
- Sự kiện có thể bị mất khi hàng đợi đầy hoặc kết nối gián đoạn.
- Không tự động ngăn chặn tấn công hoặc thay đổi cấu hình bảo mật.

## Trạng thái dự án

Các chức năng chính đã được triển khai. Dự án đang trong giai đoạn kiểm thử thực nghiệm và đánh giá hiệu năng trên VMware.
