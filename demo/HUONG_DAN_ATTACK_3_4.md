# Hướng dẫn demo Tấn công 3 và Tấn công 4

Script: `demo/attack_3_4_demo.py` (người phụ trách: Trí, phần slide 27 tới 32)

| Tấn công | Trudy làm gì | Cách chặn | File chặn |
|---|---|---|---|
| 3 | Tráo public key của Bob (man in the middle) | Alice so fingerprint qua điện thoại **trước khi** mã hoá | `hybridcrypto/keyInfo.py` |
| 4 | Giả làm Alice gửi thư cho Bob | Bob kiểm chữ ký bằng public key của **Alice** trước khi giải mã | `digitalSignature/signature.py` |

Mỗi tấn công chạy 2 lần: **không có phòng thủ** (Trudy thắng) rồi **có phòng thủ** (Trudy bị chặn). Nếu kết quả khác mong đợi, script dừng và in `DEMO ERROR`.


## 1. Cài đặt (làm 1 lần)

Mở terminal ở thư mục gốc của repo:

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Những lần sau chỉ cần chạy lại `source .venv/bin/activate`.


## 2. Lệnh chạy

```bash
# chạy cả 2 tấn công
python3 demo/attack_3_4_demo.py

# chỉ Tấn công 3
python3 demo/attack_3_4_demo.py attack3

# chỉ Tấn công 4
python3 demo/attack_3_4_demo.py attack4

# demo live: dừng sau mỗi bước, bấm Enter để đi tiếp
python3 demo/attack_3_4_demo.py pause
python3 demo/attack_3_4_demo.py attack3 pause
```

Mỗi lần chạy, script tạo mới 3 cặp khoá RSA 3072 bit cho Alice, Bob, Trudy (mất dưới 1 giây). Tất cả file được ghi vào `demo/out_3_4/`. Thư mục này có `.gitignore` là `*`, nên private key không bao giờ bị commit lên GitHub.


## 3. Tấn công 3: Trudy tráo public key của Bob

```mermaid
flowchart LR
    B[Bob gửi public key] --> T{Trudy chặn giữa đường}
    T -->|đưa key của Trudy| A[Alice nhận key giả]
    A --> N[Không kiểm fingerprint]
    A --> Y[Có kiểm fingerprint]
    N --> N1[Alice mã hoá bằng key giả]
    N1 --> N2[Trudy mở ra đọc]
    N2 --> N3[Trudy mã hoá lại bằng key thật của Bob và gửi tiếp]
    N3 --> N4[Bob đọc bình thường, không ai biết]
    Y --> Y1[Bob đọc fingerprint qua điện thoại]
    Y1 --> Y2[Alice so với key mình nhận]
    Y2 --> Y3[Không khớp: bỏ key, không mã hoá gì]
```

| Bước | Chuyện gì xảy ra | File code |
|---|---|---|
| 0 | Tạo khoá cho Alice, Bob, Trudy | `hybridcrypto/rsa_oaep.py` |
| 1 | Trudy tráo: Alice cầm `bob_public_received.pem` nhưng thật ra là key của Trudy | (copy file) |
| 2 | Không phòng thủ: Alice mã hoá bằng key giả | `hybridcrypto/crypto.py` (encrypt_file) |
| 3 | Trudy mở bằng private key của Trudy | `hybridcrypto/crypto.py` (decrypt_file) |
| 4 | Trudy mã hoá lại bằng public key thật của Bob, Bob vẫn đọc được | `hybridcrypto/crypto.py` |
| 5 | Có phòng thủ: tính fingerprint 2 key rồi so | `hybridcrypto/keyInfo.py` (fingerprint_file, keyCompare) |

Kết quả mong đợi:

```
[RESULT] Trudy read everything, and Bob got a normal message. Nobody noticed.
[RESULT] Fingerprints do not match. Alice throws this key away and encrypts nothing.
[RESULT] Fingerprints match. Only now does Alice encrypt for Bob.
```

Ý chính để nói: kiểm fingerprint phải làm **trước khi** mã hoá. Trudy sửa được file trên mạng, nhưng không giả được giọng Bob qua điện thoại.


## 4. Tấn công 4: Trudy giả làm Alice

```mermaid
flowchart LR
    T[Trudy viết thư giả ký tên Alice] --> E[Mã hoá bằng public key của Bob]
    E --> S[Ký bằng private key của TRUDY]
    S --> N[Bob không kiểm chữ ký]
    S --> Y[Bob kiểm chữ ký bằng public key của ALICE]
    N --> N1[Giải mã được, Bob tin là Alice gửi]
    Y --> Y1[Chữ ký không khớp: bỏ file, không giải mã]
    R[Alice thật gửi file có chữ ký] --> R1[Chữ ký khớp: Bob giải mã]
```

| Bước | Chuyện gì xảy ra | File code |
|---|---|---|
| 1 | Trudy mã hoá thư giả bằng public key của Bob | `hybridcrypto/crypto.py` |
| 2 | Trudy ký file bằng private key của Trudy | `digitalSignature/signature.py` (sign_file) |
| 3 | Không phòng thủ: Bob giải mã được và tin là thật | `hybridcrypto/crypto.py` |
| 4 | Có phòng thủ: Bob kiểm chữ ký bằng public key của Alice | `digitalSignature/signature.py` (verify_file) |
| 5 | So sánh: Alice thật ký đúng, Bob kiểm khớp rồi mới giải mã | `signature.py`, `crypto.py` |

Kết quả mong đợi:

```
[RESULT] The file decrypts fine, so Bob believes Alice sent it.
[RESULT] Signature is NOT Alice's. Bob rejects the file without decrypting it.
[RESULT] Signature is valid, so Bob decrypts it: Hello Bob, this is really Alice. See you at 7pm.
```

Ý chính để nói: mã hoá chỉ giấu nội dung. Chữ ký mới chứng minh ai là người gửi, vì chỉ Alice có private key để ký.


## 5. Xem lại các file sau khi chạy

```
demo/out_3_4/
  alice/  message.txt, bob_public_received.pem (key giả), to_bob.hyb, real.txt, real.hyb, real.hyb.sig
  bob/    received.txt (thư Trudy chuyển tiếp), fake_read.txt (thư giả), real_read.txt
  trudy/  stolen.txt (thư đọc trộm), forward_to_bob.hyb, fake.txt, fake.hyb, fake.hyb.sig
  (mỗi thư mục còn có private.pem và public.pem của người đó)
```

Mở `trudy/stolen.txt` để cho thấy Trudy thật sự đọc được thư khi không có phòng thủ.


## 6. Lỗi thường gặp

| Lỗi | Cách sửa |
|---|---|
| `ModuleNotFoundError: No module named 'cryptography'` | Chưa bật venv. Chạy `source .venv/bin/activate` rồi chạy lại |
| `ModuleNotFoundError: No module named 'hybridcrypto'` | Đang đứng sai thư mục. `cd` về thư mục gốc của repo |
| `DEMO ERROR: ...` | Kết quả khác mong đợi. Chạy `python3 -m pytest` để xem code có bị sửa hỏng không |
