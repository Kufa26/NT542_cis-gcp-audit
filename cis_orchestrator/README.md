# CIS GCP Audit Orchestrator

**Mục đích:** Chạy **18 tiêu chí trong một lệnh**, thu thập chứng cứ, đánh giá và xuất cả kết quả đầy đủ lẫn báo cáo PASS-only. Đã tích hợp khắc phục cho **18 mã bằng 7 playbook**, trong đó **14 mã mới** sử dụng kế hoạch thay đổi cụ thể để xem trước, phê duyệt và xác minh lại trước khi thực thi. Phạm vi hỗ trợ, điều kiện cấu hình và giới hạn được mô tả trong [REMEDIATION.md](REMEDIATION.md).

## Cài đặt trong Google Cloud Shell

Dùng terminal đã xác thực `gcloud`, với Python 3.10+ và (nếu định khắc phục) `ansible-playbook` đã cài.

```bash
cd ~/cis-gcp-audit
unzip -o ~/NT542_Remediation18.zip
python3 -m unittest discover -s cis_orchestrator/tests -v
python3 cis_orchestrator/main.py --mode audit
```

Gói cập nhật chứa mã nguồn và playbook, bao gồm các tệp lab ở thư mục gốc; sao lưu các chỉnh sửa riêng trước khi giải nén đè. Gói không chứa các thư mục kết quả, bằng chứng hoặc thông tin xác thực. Python audit/planner chỉ dùng thư viện chuẩn; thực thi playbook cần Ansible trên Cloud Shell.

**Lưu ý:** 18 mục này là **danh sách tiêu chí từng đạt PASS trong quá trình kiểm tra trước**, không có nghĩa kỳ chạy mới sẽ luôn PASS. Bất kỳ sai lệch nào cũng được ghi lại thành FAIL/REVIEW/ERROR, không che giấu kết quả.

## Đầu ra

Mỗi lần chạy sẽ tạo thư mục độc lập:

```
cis_orchestrator/runs/20261113T101500Z_1234/audit/
  results.csv            # tất cả 18 kết quả, kể cả FAIL/REVIEW/ERROR
  pass_only.csv          # chỉ các dòng PASS
  PASS_ONLY_REPORT.md    # báo cáo tự động, chỉ liệt kê PASS
  summary.json           # thông tin đếm, timestamp và Project
  evidence/              # JSON bằng chứng từ GCP, nếu CLI thành công
```

Lệnh trả exit code `0` nếu tất cả 18 PASS, `3` nếu có mục chưa PASS; cả hai trường hợp đều xuất báo cáo. `2` nếu phát hiện mismatch Project hoặc lỗi CLI/thiết lập. **Không ghi đè** các thư mục `before/`, `after/`, `report/` đã có.

## Giới hạn kiểm tra

- IAM 1.5 vẫn FAIL khi còn user-managed key, kể cả key đã disable. IAM 1.6 phát hiện Owner, Editor và predefined role có tên chứa admin; custom role của Service Account cần REVIEW. IAM 1.6/1.7 chỉ kiểm tra binding trực tiếp cấp Project, chưa chứng nhận quyền kế thừa hoặc chính sách ở từng service account.
- Monitoring 2.5–2.10 kiểm tra metric, alert và notification channel đang bật. Cấu hình mặc định mới bật `enforce_managed_filters`: filter phải khớp mẫu của công cụ và threshold phải có các tham số dự kiến; mẫu khác được ghi FAIL để xem xét trước khi sửa. Chưa kiểm thử nhận thông báo thực tế hoặc chứng minh mẫu bắt đủ mọi sự kiện. Tắt cờ này sẽ dùng kiểm tra hiện diện/filter không rỗng như bản cũ.
- Firewall 3.6/3.7 kiểm tra VPC Firewall Rules ở Project; không bao gồm đầy đủ hierarchical firewall policies.
- 4.8 áp dụng theo CIS v5 (vTPM và integrity monitoring bắt buộc; Secure Boot không bắt buộc).
- Storage 5.1 kiểm tra IAM cấp Bucket và Project, và yêu cầu Uniform Bucket-Level Access để tránh bỏ sót object ACL. Nếu thiếu quyền đọc hoặc UBLA chưa bật, chương trình trả ERROR/REVIEW; chưa kiểm tra toàn bộ chính sách kế thừa từ Organization.
- Audit **không tự thay đổi Cloud**. Cloud Logging/Monitoring khi đã được bật trong Project có thể phát sinh phí; thao tác Audit không tự bật các dịch vụ này.
- File chứng cứ IAM có thể chứa danh tính/địa chỉ email; **không đăng public thư mục `runs/`**.

## Khắc phục bằng Ansible

Chạy xem danh sách playbook an toàn được cho phép:

```bash
python3 cis_orchestrator/main.py --mode remediate
python3 cis_orchestrator/main.py --mode remediate --control 2.13
```

Chế độ trên **không thay đổi gì**. Nếu một tiêu chí được xác nhận FAIL và chủ Project phê duyệt thao tác tương ứng:

```bash
python3 cis_orchestrator/main.py --mode remediate --control 2.13 --apply --reason "Chu project phe duyet thay doi DNS"
```

Công cụ sẽ yêu cầu nhập chính xác một câu xác nhận, chạy Audit trước khi sửa, syntax-check Ansible, chạy playbook được cho phép, rồi Re-audit. **Không chạy nếu tiêu chí hiện không FAIL** hoặc playbook không tìm thấy. Chương trình chỉ cho phép **một tiêu chí mỗi lần**, không hỗ trợ `--apply` hàng loạt hoặc bỏ qua hỏi xác nhận. Các playbook có sẵn từ bước làm lab trước phải nằm trong `~/cis-gcp-audit/`: `remediate_dns_213.yml`, `remediate_214.yml`, `remediate_firewall_36_37.yml`. Hãy kiểm tra phạm vi tác động của chúng vì playbook 3.6 và 3.7 cùng tắt hai rule.

Các mã **1.5–1.7, 2.5–2.10, 4.3, 4.8, 4.9, 5.1, 5.2** nay đã có khắc phục. Trước khi áp dụng, điền danh sách tài nguyên, binding hoặc notification channel trong `remediation` của `config.json`. Danh sách mặc định để trống và không tự chọn toàn bộ tài nguyên. Lệnh xem trước thu thập cấu hình thật nhưng chỉ ghi tệp kế hoạch cục bộ:

```bash
python3 cis_orchestrator/main.py --mode remediate --control 4.3
python3 cis_orchestrator/main.py --mode remediate --control 4.3 --apply --reason "Chu Project phe duyet chan project SSH keys tren VM da chon"
```

Đọc [hướng dẫn khắc phục](REMEDIATION.md) trước khi điền cấu hình. Trong các luồng mới, kế hoạch chứa từng câu lệnh và payload JSON; khi nhập xác nhận phải kèm mã kế hoạch hiển thị. Nếu cấu hình hoặc trạng thái tài nguyên thay đổi trong lúc xem xét, chương trình dừng và yêu cầu lập lại kế hoạch. Sau thực thi, kết quả chỉ được báo thành công khi re-audit PASS.

## Kiểm thử mà không truy cập GCP

```bash
python3 -m unittest discover -s cis_orchestrator/tests -v
```

Các bài kiểm thử dùng dữ liệu giả lập và mock, không gọi Cloud APIs hoặc tạo tài nguyên. Chúng kiểm tra audit, từng nhóm khắc phục và luồng lập kế hoạch/phê duyệt; chưa thay thế việc kiểm thử Ansible và gcloud trên Cloud Shell.

## Tự động theo lịch

Chưa bật Cloud Scheduler hoặc Cloud Run Jobs ở bản thử nghiệm này, để tránh phát sinh phí hoặc tạo resource trong Project chung. Có thể triển khai sau khi xác minh tính đúng đắn của kết quả chạy một lệnh và xin phép chủ Project.
