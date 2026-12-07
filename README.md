# IT4409 · Fullstack RBAC

IAM Portal quản lý tài khoản, vai trò, tập quyền và nhật ký kiểm toán. Giao diện HTML/CSS/JavaScript dùng Fetch. Backend dùng Cloudflare Workers và một Durable Object với cơ sở dữ liệu SQLite. Mã xử lý API cũng chạy trên Node.js 24 với SQLite để phát triển và kiểm thử.

- [Frontend GitHub Pages](https://dunglq0902.github.io/ex3-fullstack-rbac/)
- [Tên miền dunglq09](http://www.dunglq09.id.vn/rbac/) tải giao diện trực tiếp từ GitHub Pages. Đăng nhập yêu cầu chứng chỉ HTTPS hợp lệ.
- [Postman T01–T24](postman/rbac.postman_collection.json)

## Chạy cục bộ

1. Cài Node.js 24 và chạy `npm ci`.
2. Sao chép `.dev.vars.example` thành `.dev.vars`. Các giá trị mẫu dành cho máy cục bộ.
3. Chạy `npm start`. Mở [http://127.0.0.1:8794](http://127.0.0.1:8794). Hoặc dùng `npm run dev` để chạy bằng Wrangler trên các máy hỗ trợ workerd.
4. Đăng nhập bằng `gv.admin@iam.example`, `gv.manager@iam.example`, `gv.auditor@iam.example` hoặc `gv.member@iam.example` với mật khẩu tương ứng trong `.dev.vars`. CSDL khởi tạo tài khoản khi trống. Đổi biến seed sau đó không đổi mật khẩu đã lưu.

## Kiểm thử

`npm test` tạo CSDL tạm và chạy T01–T24 cùng các kiểm tra bổ sung về CORS, cookie refresh, đổi mật khẩu và giới hạn đăng nhập. Bộ kiểm thử dùng các tài khoản riêng khi tạo hoặc xóa dữ liệu. Để chạy Postman online, đặt `baseUrl` thành URL backend có đuôi `/api/v1` và khai báo bốn biến mật khẩu trong một môi trường riêng. Chạy cả thư mục chuẩn bị phiên trước T01–T24.

## Triển khai

Tạo tệp JSON riêng ngoài phạm vi theo dõi của Git, với `ADMIN_PASSWORD`, `MANAGER_PASSWORD`, `AUDITOR_PASSWORD`, `MEMBER_PASSWORD` và `PASSWORD_PEPPER`. Dùng mật khẩu mạnh riêng cho từng tài khoản và pepper ngẫu nhiên ít nhất 24 ký tự. Sau khi kết nối tài khoản Cloudflare, chạy `npx wrangler deploy --secrets-file <private-file>`. Cấu hình tự tạo Durable Object SQLite và tải thư mục `public/`. Dùng `GET /api/v1/health` để kiểm tra bản triển khai. Bản preview phải được nhận quyền sở hữu trong thời hạn hiển thị bởi Wrangler.

GitHub Pages phục vụ HTML, CSS và JavaScript. Backend và SQLite chạy trên Cloudflare Workers. Dùng `npm run pages:build -- https://<worker-host>/api/v1` để tạo thư mục `test-results/pages` và công bố nội dung thư mục trên GitHub Pages. Đặt `BROWSER_TOKEN_ORIGINS` trên Worker thành danh sách origin HTTPS của giao diện, phân cách bằng dấu phẩy. Giao diện tách origin giữ token trong bộ nhớ của tab và yêu cầu đăng nhập lại sau khi tải lại trang. Worker vẫn dùng cookie HttpOnly SameSite=Strict khi phục vụ giao diện cùng origin. Máy khách CORS bổ sung dùng `CORS_ORIGINS`.

## Hợp đồng API

- URI gốc `/api/v1`. Các nhóm tài nguyên gồm `auth`, `me`, `users`, `roles`, `permissions` và `audit-logs`.
- Dữ liệu trả trong `data`. Danh sách dùng `page`, `limit` và `meta`. Lỗi dùng `error.code`, `message`, `details` và `requestId`.
- Access token có thời hạn 15 phút. Cookie refresh HttpOnly có thời hạn tối đa 7 ngày và được xoay sau mỗi lần làm mới. CSDL dùng SHA-256 cho token và PBKDF2-SHA256 với salt và pepper cho mật khẩu.
- Server tính quyền theo vai trò hiện tại trên từng yêu cầu. Các thay đổi quyền và audit được lưu trong cùng giao dịch. Dữ liệu người dùng, phiên và nhật ký dùng `Cache-Control: no-store`.
- PUT gán vai trò trả 204 ở cả lần đầu và lần lặp. Quyền xem và sửa hồ sơ cá nhân dựa trên phiên đã xác thực. Các quyền quản trị của MEMBER rỗng.
