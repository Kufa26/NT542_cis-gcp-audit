# NT542 – CIS GCP Audit và Remediation

Công cụ Python/gcloud kiểm tra 18 mã cấu hình bảo mật GCP và điều phối khắc phục có phê duyệt bằng Ansible. Bản cập nhật tích hợp khắc phục cho cả 18 mã bằng 7 playbook, bao gồm 14 mã bổ sung về IAM, Logging, Compute Engine và Cloud Storage.

- [Cài đặt và chạy Orchestrator](cis_orchestrator/README.md)
- [Phạm vi, cấu hình và cách chạy khắc phục](cis_orchestrator/REMEDIATION.md)

```bash
python3 -m unittest discover -s cis_orchestrator/tests -v
python3 cis_orchestrator/main.py --mode audit
python3 cis_orchestrator/main.py --mode remediate
```

Các lệnh audit/remediate chạy trên Google Cloud Shell đã xác thực đúng Project. Điền target và cấu hình liên quan trong `cis_orchestrator/config.json` trước khi xem trước khắc phục một mã; chế độ mặc định không thay đổi tài nguyên.

Thư mục `cis_orchestrator/tests/` sử dụng dữ liệu giả lập và mock. Kết quả kiểm thử cục bộ không thay thế minh chứng chạy thực tế trên GCP. Các script và `README.txt` ở thư mục gốc thuộc những bước lab trước; entry point hiện tại là `cis_orchestrator/main.py`.
