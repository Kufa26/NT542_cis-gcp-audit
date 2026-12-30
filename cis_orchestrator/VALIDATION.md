# Kiểm chứng bản mở rộng khắc phục

Kết quả kiểm tra cục bộ ngày 11/12/2026:

- **81/81 bài kiểm thử thành công**, 0 failure, 0 error; Python 3.11.
- Toàn bộ mã Python trong `cis_orchestrator/` phân tích cú pháp thành công.
- Bốn playbook mới và tệp task dùng chung: YAML hợp lệ; 23 biểu thức/template Jinja phân tích thành công.
- `git diff --check` thành công.
- Mapping `config.json` có đủ 18 mã và các đường dẫn playbook đều tồn tại.

Các bài test bao phủ dữ liệu audit, lỗi quyền đọc, Owner/Editor/admin role, key đã disable, IPv6, từng nhóm khắc phục, bảo toàn IAM condition/etag, phạm vi tài nguyên, các trường hợp dừng, kế hoạch bị sửa hoặc lỗi thời, hủy xác nhận và re-audit. Chúng dùng fixture/mock; không gọi API GCP hoặc thực thi thay đổi thật.

Đã đối chiếu tài liệu chính thức cho lệnh tạo/cập nhật alert policy, cập nhật metric qua config file và trạng thái xác minh notification channel. **Chưa thực hiện `ansible-playbook --syntax-check` bằng Ansible thực tế hoặc kiểm thử thay đổi GCP trên Cloud Shell** trong phiên làm việc này. Việc phân tích YAML/Jinja cục bộ không thay thế các bước đó.

Khi chạy `--apply` trên Cloud Shell, Orchestrator tự thực hiện syntax-check trước Ansible và re-audit sau thực thi. Chỉ ghi nhận một mã đã khắc phục trên GCP khi có bằng chứng của lần chạy thực tế tương ứng. Kết quả 18/18 PASS và 8/8 test trong slide cũ thuộc phiên bản trước; cần chạy lại và cập nhật số liệu khi dùng bản mở rộng.
