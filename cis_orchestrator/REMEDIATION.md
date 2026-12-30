# Khắc phục 18 mã CIS trong Orchestrator

Orchestrator đã có mapping khắc phục cho cả 18 mã audit. Bốn mã cũ tiếp tục dùng ba playbook ở thư mục gốc; 14 mã mới dùng bốn playbook theo nhóm, mỗi lần chỉ áp dụng một mã. Việc có mapping không có nghĩa mọi cấu hình GCP đều được sửa tự động: các trường hợp không đáp ứng điều kiện bên dưới sẽ dừng với giải thích cụ thể.

## Phạm vi đã xây dựng

| Mã | Thao tác hỗ trợ | Điều kiện chính |
| --- | --- | --- |
| 1.5 | Xóa các user-managed key đã chọn; tùy chọn disable để giảm thiểu tạm thời | Chọn từng resource key, hành động và xác nhận ảnh hưởng; disable vẫn chưa đạt tiêu chí không còn key |
| 1.6 | Bỏ binding Owner, Editor hoặc predefined admin role cấp trực tiếp cho Service Account | Chọn chính xác role/member/condition; không tự cấp quyền thay thế; bảo vệ grant của caller hiện tại |
| 1.7 | Bỏ binding Service Account User/Token Creator trực tiếp cấp Project | Chọn chính xác role/member/condition; bảo vệ caller |
| 2.5–2.10 | Tạo/cập nhật metric và alert riêng cho mã được chọn | Có channel đang bật, loại monitored resource được xác định rõ; tài nguyên cũ cần được chọn để nhận quản lý khi có thay đổi |
| 2.13 | Tạo DNS Logging Policy cho hai VPC của lab | Playbook cũ; trạng thái policy và danh sách VPC phải đúng phạm vi lab |
| 2.14 | Bật Cloud Asset Inventory API | Playbook cũ; đúng Project |
| 3.6, 3.7 | Disable hai rule SSH/RDP mặc định | Playbook cũ dùng chung; kiểm tra phạm vi, VPC và VM trước khi chạy |
| 4.3 | Bật `block-project-ssh-keys=TRUE` ở metadata của VM được chọn | Xác nhận đã có cách đăng nhập phù hợp; không tự bật OS Login hoặc cấp IAM |
| 4.8 | Bật vTPM và integrity monitoring | VM đã dừng và hỗ trợ Shielded VM; không tự dừng/khởi động lại, giữ nguyên Secure Boot |
| 4.9 | Gỡ access config IPv4 ngoài ở VM được chọn | Xác nhận tác động mạng; IPv6 ngoài cần xử lý riêng, chương trình dừng |
| 5.1 | Bỏ `allUsers`/`allAuthenticatedUsers` khỏi IAM của bucket/Project đã chọn | UBLA bật ở các bucket; giữ grant khác, condition và etag; không sửa quyền kế thừa Organization |
| 5.2 | Bật Uniform Bucket-Level Access trên bucket đã chọn | Xem xét ứng dụng dùng ACL; UBLA không thể tắt sau 90 ngày liên tục |

Các playbook mới nằm trong `cis_orchestrator/playbooks/`: `remediate_iam.yml`, `remediate_logging.yml`, `remediate_compute.yml`, `remediate_storage.yml`. Chúng gọi bộ lập/thực thi kế hoạch Python qua `ansible.builtin.command` với `argv`, không dùng shell. Tổng cộng có **7 playbook cho 18 mã**.

## Chạy trên Cloud Shell

Giải nén gói cập nhật ở thư mục dự án, giữ đủ cả các tệp gốc và `cis_orchestrator/`. Dùng Python 3.10+ và `ansible-playbook` đã cài:

```bash
cd ~/cis-gcp-audit
python3 -m unittest discover -s cis_orchestrator/tests -v
python3 cis_orchestrator/main.py --mode remediate
```

Lệnh cuối chỉ liệt kê mapping. Các ví dụ dưới sử dụng cấu hình mặc định `cis_orchestrator/config.json`; có thể sao chép thành tệp riêng và truyền `--config /duong/dan/config.json`.

### 1. Chọn đối tượng trong cấu hình

Cấu hình mặc định để trống tài nguyên, notification channel và các xác nhận tác động. Đây là các lựa chọn phụ thuộc môi trường thật, không được suy ra chỉ từ tên tài nguyên trong slide.

Ví dụ thêm VM của lab để chuẩn bị khắc phục 4.3:

```json
"compute": {
  "instances": [{"name": "nt542-iap-vm", "zone": "us-central1-a"}],
  "acknowledge_ssh_access_change": true,
  "acknowledge_external_ip_removal": false
}
```

Chỉ bật xác nhận tương ứng sau khi xem xét tác động. Một danh sách chọn không tự gây thay đổi; vẫn cần bước apply và nhập câu xác nhận. Các target đang vi phạm nhưng chưa được chọn sẽ được in thành blocker, và cả kế hoạch của mã đó dừng.

### 2. Xem trước kế hoạch

```bash
python3 cis_orchestrator/main.py --mode remediate --control 4.3
```

Với 14 mã mới, chương trình đọc cấu hình và ghi `runs/<run-id>/remediation_plan/`:

- `plan.json`: Project, mã CIS, từng lệnh gcloud, blocker, lưu ý và mã băm kế hoạch.
- `payloads/`: IAM/alert policy JSON sẽ được gửi, nếu có.
- `observations.json`, `evidence/`: dữ liệu đầu vào để lập kế hoạch; có thể chứa danh tính và cấu hình nội bộ.

Đây là thay đổi tệp cục bộ; bước xem trước không thực hiện lệnh ghi lên GCP. Nếu chỉ liệt kê mapping mà không chọn `--control`, không thu thập cấu hình tài nguyên.

### 3. Áp dụng khi tiêu chí đang FAIL

```bash
python3 cis_orchestrator/main.py --mode remediate --control 4.3 --apply --reason "Chu Project phe duyet chan project SSH keys tren VM da chon"
```

Chương trình audit trước, lập kế hoạch mới và hiển thị lệnh cụ thể. Đọc kế hoạch này rồi nhập nguyên câu được yêu cầu, có dạng:

```text
APPLY 4.3 PROJECT_ID 12_KY_TU_DAU_MA_KE_HOACH
```

Không dùng nguyên placeholder ở trên. Sau xác nhận, chương trình kiểm tra cú pháp Ansible. Bộ thực thi lập lại kế hoạch từ các lần đọc mới, so sánh với kế hoạch đã phê duyệt và kiểm tra trạng thái FAIL trước khi gọi các lệnh thay đổi. Nếu state, etag, payload hoặc cấu hình đã khác, nó dừng và yêu cầu xem xét lại.

Sau khi Ansible kết thúc, Orchestrator re-audit để kết luận. Nếu một tác vụ lỗi giữa chừng, những tác vụ đã hoàn tất được ghi trong `execution.json`; các bước còn lại dừng, Orchestrator vẫn thử audit lại. Không tự rollback vì xóa key, gỡ IP hoặc thay IAM có thể không khôi phục được bằng cách đảo ngược lệnh.

## Cấu hình IAM

### 1.5 – User-managed key

Chọn resource name đúng như dữ liệu audit, ví dụ:

```json
"iam": {
  "key_names": ["projects/PROJECT_ID/serviceAccounts/SA_EMAIL/keys/KEY_ID"],
  "key_action": "delete",
  "acknowledge_key_delete": true,
  "acknowledge_key_disable": false,
  "remove_bindings": []
}
```

`delete` xóa key đã chọn, nên phải chuyển workload sang cơ chế xác thực phù hợp trước. Chế độ `key_action: "disable"` với `acknowledge_key_disable: true` chỉ là giảm thiểu tạm thời: key vẫn tồn tại và audit 1.5 vẫn FAIL. Khi tất cả key đều đã disable, không có tác vụ disable mới để chạy; cần chọn delete nếu mục tiêu là hoàn tất tiêu chí không còn user-managed key. Không đụng tới system-managed key.

### 1.6 / 1.7 – Bỏ grant trực tiếp

```json
"remove_bindings": [
  {
    "role": "roles/editor",
    "member": "serviceAccount:SA_EMAIL",
    "condition": null
  }
]
```

Nếu binding có condition, chép nguyên object condition thay cho `null`. Chương trình giữ nguyên member khác, condition khác, auditConfigs, etag và version khi ghi policy. Không tự thu hồi grant của tài khoản gcloud đang chạy hoặc danh tính đang được impersonate. Group membership, custom role và quyền kế thừa cần xem xét riêng.

## Cấu hình Logging 2.5–2.10

```json
"logging": {
  "enforce_managed_filters": true,
  "notification_channel": "projects/PROJECT_ID/notificationChannels/CHANNEL_ID",
  "resource_types": {
    "2.8": ["gce_firewall_rule"]
  },
  "existing_metrics": {"2.8": "cis_28_firewall_change_count"},
  "existing_alerts": {"2.8": "projects/PROJECT_ID/alertPolicies/POLICY_ID"}
}
```

Ví dụ resource type ở trên cần được đối chiếu với dữ liệu log/metric thực tế của Project. Có thể chọn một chuỗi hoặc danh sách loại tài nguyên; chương trình không tự mặc định tất cả là `global`. Các loại không được chọn sẽ không khớp filter alert, dù metric có thể nhận các log đó.

`existing_metrics` và `existing_alerts` cho phép nhận quản lý các tài nguyên có sẵn. Nếu metric cũ có filter khác, phải chọn rõ trước khi cập nhật. Policy mới có nhãn `nt542_cis`; không tự nhận quản lý alert bất kỳ chỉ vì có cùng tên hiển thị. Policy có nhiều condition sẽ dừng để tránh ghi đè logic ngoài phạm vi.

Channel phải thuộc đúng Project, có `enabled=true` và không ở trạng thái `UNVERIFIED`. `VERIFICATION_STATUS_UNSPECIFIED` được chấp nhận theo ý nghĩa API dành cho loại không cần xác minh hoặc được miễn. Không tạo mới channel, tự bật lại channel hoặc gửi email xác minh trong luồng này.

Các filter mẫu bắt thay đổi Owner, audit config, custom role, firewall, route và VPC. Vẫn cần kiểm chứng filter với log thật, time series và việc nhận cảnh báo; audit cấu hình không chứng minh toàn bộ chuỗi cảnh báo hoạt động. Với metric tạo mới, dữ liệu/descriptor có thể cần thời gian xuất hiện; lỗi API được ghi lại để kiểm tra và chạy lại.

`enforce_managed_filters=true` trong cấu hình mặc định yêu cầu metric khớp filter mẫu do chương trình quản lý và kiểm tra các tham số threshold cơ bản. Filter cũ khác mẫu sẽ FAIL với lý do không khớp mẫu để người quản trị xem trước/cập nhật; đây là đối chiếu với đặc tả của bộ công cụ, không phải bộ phân tích chứng minh mọi biểu thức tương đương hay bao phủ toàn bộ sự kiện CIS. Nếu tắt cờ này, audit quay về kiểm tra cấu hình hiện diện như phiên bản cũ và có thể không phát hiện filter sai nhưng không rỗng.

## Cấu hình Compute và Storage

```json
"compute": {
  "instances": [{"name": "VM_NAME", "zone": "ZONE"}],
  "acknowledge_ssh_access_change": true,
  "acknowledge_external_ip_removal": true
},
"storage": {
  "buckets": ["BUCKET_NAME"],
  "remove_project_public_bindings": false,
  "acknowledge_public_access_removal": true,
  "acknowledge_ubla_enable": true
}
```

- **4.3:** Xác minh cách đăng nhập thay thế trước khi chặn project SSH keys. Metadata và key riêng ở instance được giữ nguyên.
- **4.8:** Dừng VM theo quy trình bảo trì rồi mới apply. Chương trình không tạo downtime bằng cách tự dừng VM.
- **4.9:** Gỡ IPv4 ngoài có thể mất phiên kết nối và Internet egress; cần xem IAP, NAT hoặc đường truy cập phù hợp. Không xóa reservation của IP tĩnh. IPv6 ngoài chưa tự chuyển đổi.
- **5.1:** Nếu cần xóa public binding ở Project, bật riêng `remove_project_public_bindings`. Chỉ chọn bucket là chưa phê duyệt thay đổi IAM cấp Project. Nếu UBLA chưa bật, xử lý 5.2 trước sau khi đánh giá quyền ACL.
- **5.2:** Bật UBLA làm ACL không còn quyết định quyền truy cập; không tự chuyển ACL thành IAM. Sau 90 ngày liên tục, UBLA không thể tắt.

## Kiểm chứng và giới hạn của bản cập nhật

Các kiểm thử cục bộ không gọi GCP: chúng kiểm tra kết quả audit, phạm vi từng lệnh, giữ IAM condition/etag, chọn target, các trường hợp dừng, hash kế hoạch/payload và luồng re-audit. Kết quả test cụ thể được ghi trong bản tổng kết phát hành.

Các lệnh gcloud cho Monitoring đã được đối chiếu tài liệu chính thức. Thực thi Ansible trên Cloud Shell và thay đổi trên GCP cần được kiểm chứng riêng trong môi trường lab đã được phê duyệt. Không suy ra rằng 14 mã mới đã được chạy thành công trên cloud từ các bài test dùng mock.

Tài liệu tham khảo:

- https://cloud.google.com/sdk/gcloud/reference/monitoring/policies/create
- https://cloud.google.com/sdk/gcloud/reference/monitoring/policies/update
- https://cloud.google.com/monitoring/api/ref_v3/rest/v3/projects.notificationChannels
- https://cloud.google.com/storage/docs/uniform-bucket-level-access

## Câu có thể dùng trong bài thuyết trình sau khi cập nhật code

> Hệ thống đã tích hợp khắc phục cho 18 mã bằng 7 playbook. Mỗi lần xử lý một mã, người quản trị xem kế hoạch thay đổi và phê duyệt trước khi thực thi. Các thao tác có điều kiện về tài nguyên, quyền và phạm vi hỗ trợ; sau thực thi, chương trình re-audit để xác minh kết quả. Phần bổ sung đã được kiểm thử cục bộ; minh chứng chạy trên GCP được ghi nhận riêng theo từng mã.

Số lượng kiểm thử và kết quả cloud trên slide phải cập nhật theo lần chạy thực tế; không dùng số 8/8 cũ để mô tả toàn bộ bộ kiểm thử mới.
