# Cẩm Nang Bảo Mật GameCore Security + Obfuz (Bấm 1 Nút — Không Cần Nhớ Bước)

[English](DOCS_WORKFLOW.md) · **Tiếng Việt**

Tài liệu tra cứu nhanh 10 giây dành cho lập trình viên khi làm game bằng **GameCore Framework + `com.gamecore.security` + Obfuz**.

---

## 1. Phân biệt nhanh 2 lớp bảo mật

| Thành phần | Chức năng chính | Chặn công cụ nào? |
|---|---|---|
| **`com.gamecore.security`** *(Cái két sắt)* | • Mã hóa bundle Addressables (`GCSB`)<br>• Chống hack RAM (`ProtectedInt/Float/Long`)<br>• Chống sửa Save (`GCA2` AES+HMAC)<br>• Bắt clone đổi `Package Name`<br>• Giấu key trong code (`GameCoreSecurityKeyVault.cs`) | AssetRipper, UABE, AssetStudio, GameGuardian, Cheat Engine, APK Repack |
| **`Obfuz`** *(Áo tàng hình cho code)* | • Xóa tên class/hàm/biến (`\u0024m`, `\u0024KC`)<br>• Mã hóa hằng số & mảng byte key bằng VM<br>• Làm rối luồng `libil2cpp.so` | Il2CppDumper, IDA Pro, Ghidra, AssetRipper (tab Scripts) |

> **Tại sao cần CẢ HAI?**
> `com.gamecore.security` khóa **Ảnh/Nhạc/Scene/RAM/Save**, còn **Obfuz** giấu kín **chìa khóa và thuật toán giải mã** trong `libil2cpp.so`.

---

## 2. Quy trình 1-Click (Mở 1 cửa sổ duy nhất)

Mở menu Unity: **`GameCore -> Security -> Setup & Build Wizard (1-Click)`**

### A. Làm 1 LẦN DUY NHẤT khi tạo dự án mới
1. Nếu chưa cài Obfuz → bấm nút vàng **`1-Click Install Obfuz (UPM)`** (đợi Unity tải xong).
2. Nhập/bấm **`Auto-Detect Game Assemblies`** để chọn các assembly code game muốn làm rối.
3. Bấm nút xanh to nhất: **`1-CLICK SETUP ALL (Vault + Encrypted Addressables + Obfuz + link.xml)`**.
   - Tự tạo `GameCoreSecurityConfig.asset` + `Assets/Generated/GameCoreSecurityKeyVault.cs` (không lưu key rõ trong `Resources/`).
   - Tự bật `EncryptedBuildScriptPackedMode` + tạo group `Encrypted_GameAssets`.
   - Tự tạo `Assets/link.xml`.
   - Tự cấu hình Obfuz + sinh `GeneratedEncryptionVirtualMachine.cs` + Secret Key + `Assets/Obfuz/ObfuzBootstrap.cs`.
4. Chọn từng thư mục tài nguyên (`Art/`, `Audio/`, `Prefabs/`, `Scenes/`...) trên cửa sổ Project → bấm **`Add Selected Folder -> 'Encrypted_GameAssets'`**.

### B. Code hằng ngày trong Unity Editor
- **Cứ code & bấm Play bình thường** — KHÔNG cần tắt hay gỡ gì cả!
- Chỉ nhớ **3 thói quen code**:
  1. Tiền / Vàng / Kim cương / Điểm / Máu → dùng `ProtectedInt`, `ProtectedFloat`, `ProtectedLong`.
  2. Trong script khởi động game (`Bootstrapper`), gọi `AppIntegrityGuard.VerifyPackageOnBoot();` và đăng ký `SecurityEvents.OnViolationDetected += ...;`.
  3. Để AssetRipper không bóc được tài nguyên:
     - `Build Settings` chỉ để **1 Scene trống `Boot.unity`**.
     - Toàn bộ Scene gameplay, UI Prefab, Art, Audio để trong `Encrypted_GameAssets` và load qua `Core.Scene` / `Core.Assets`.
     - Các class SaveData/Config JSON nhớ gắn `[Obfuz.ObfuzIgnore]` (hoặc đặt tên kết thúc bằng `SaveData`/`Config`/`Dto`/`Model`).

### C. Build cho QA test nội bộ (Dev Build)
- Mở Wizard → bấm **`Build DEV (Fast • Obfuz OFF • Readable Logs)`**
  - Tool tự tắt Obfuz, bật Development Build, xuất file vào `Builds/Dev/` — build nhanh, lỗi crash hiện rõ tên hàm & dòng code.

### D. Build phát hành lên Store (Release v1.0, v1.1, v1.2...)
- Mở Wizard → kiểm tra mục **4. Live Release Security Checklist** đã xanh `[OK]` hết chưa (dòng nào đỏ `[!]` thì bấm nút **`Fix`** ngay cạnh nó).
- Nếu up Google Play thì tích thêm ô **`Android Release as .aab (Play Store)`**.
- Bấm nút xanh dương: **`Build RELEASE (IL2CPP + GCSB + Obfuz + Backup Map)`**.
  - Tool tự động làm đủ 6 việc:
    1. Bật `IL2CPP + ARM64 + Stripping >= Medium`.
    2. Đồng bộ `GameCoreSecurityKeyVault` + `Encrypted Addressables` + `Assets/link.xml`.
    3. Bật **Obfuz = ON** (tự sinh VM/Bootstrap nếu thiếu).
    4. Build toàn bộ Addressables mã hóa header **`GCSB`**.
    5. Build file `.apk` / `.aab` vào `Builds/Release/`.
    6. **Tự động sao lưu `symbol-mapping.xml`** vào `ReleaseSymbols/v<Version>_<NgayGio>/` để sau này dịch ngược log crash từ Google Play Console / Firebase Crashlytics!

---

## 3. Quy tắc sống còn khi làm Update (v1.0 → v1.1)

1. **KHÔNG bấm `Regenerate Bundle Key`** nếu game dùng Remote CDN Hotfix cùng phiên bản (khóa save được lưu riêng trong `GameCoreSecurityKeyVault.cs` nên không bị đổi theo; hãy giữ file này trong version control); và **TUYỆT ĐỐI KHÔNG đổi `Save Encryption Key`** (trong `StorageService`) sau khi đã lên Store — đổi là người chơi cũ mất sạch file save!
2. **Thêm tài nguyên mới ở v1.1?** Chọn thư mục mới → bấm **`Add Selected Folder -> 'Encrypted_GameAssets'`**.
3. **Luôn giữ thư mục `ReleaseSymbols/`** (cất lên Google Drive/NAS nội bộ của team, không đẩy lên git public) để giải mã stacktrace `$m.$KC()` khi có crash ngoài thực tế.
4. **Luôn test 1 bản Release Staging** (cài đè v1.1 lên v1.0 trên điện thoại thật) trước khi bấm Publish lên Store để chắc chắn file Save cũ load ngon và không có class JSON nào bị Obfuz đổi nhầm tên.

---

## 4. Xử lý sự cố thường gặp (Troubleshooting)

| Triệu chứng | Nguyên nhân | Cách sửa nhanh |
|---|---|---|
| AssetRipper vẫn thấy ảnh/UI/âm thanh | Asset đang nằm trong `Resources/` hoặc bị kéo thả trực tiếp vào Scene trong `Build Settings` (`level0`, `sharedassets0.assets`) | Chuyển sang `Boot.unity` trống + đưa toàn bộ Scene gameplay & Asset vào `Encrypted_GameAssets`. |
| Mở Dummy DLL vẫn thấy tên class của assembly khác | Assembly đó chưa có trong mục `Assemblies to Obfuscate` của Obfuz | Mở Wizard → mục 3 → bấm **`Auto-Detect Game Assemblies`** → **`Apply & Generate VM/Keys`**. |
| Bản Release bị crash khi đọc JSON / SaveData | Obfuz đổi tên trường trong class DTO JSON | Gắn `[Obfuz.ObfuzIgnore]` lên class DTO đó, hoặc bấm **`Regenerate Obfuz Whitelist & link.xml`**. |
| Crashlytics hiện lỗi `$a.$b.$KC()` không đọc được | Stacktrace từ bản Release có Obfuz | Mở `ReleaseSymbols/v<version>/symbol-mapping.xml` tương ứng để tra ngược về tên hàm gốc. |
| Người chơi cài v1.1 bị mất Save cũ | Đổi Save Encryption Key giữa 2 bản | Giữ nguyên Save Key cũ xuyên suốt tất cả các bản update! |
