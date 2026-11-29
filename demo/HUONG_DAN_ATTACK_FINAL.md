# Hướng dẫn demo 4 tấn công của Trudy

Script: `demo/attack_final_demo.py` (nhánh `attack_final`). Code Attack 1, 2 của Khôi, Attack 3, 4 của Trí.

| Tấn công | Trudy làm gì | Bị chặn ở đâu | File chặn | Slide |
|---|---|---|---|---|
| 1 | Sửa 1 byte của file `.hyb` trên đường đi | Tag GCM không khớp (hoặc không mở được key bọc nếu sửa phần key) | `aes_gcm.py`, `rsa_oaep.py` | 21 tới 26 |
| 2 | Dùng private key của Trudy để mở file | AES key bị khoá bằng public key của Bob | `rsa_oaep.py` | 21 tới 26 |
| 3 | Tráo public key của Bob (man in the middle) | Alice so fingerprint qua điện thoại **trước khi** mã hoá | `keyInfo.py` | 27 tới 32 |
| 4 | Giả làm Alice gửi thư cho Bob | Bob kiểm chữ ký bằng public key của **Alice** trước khi giải mã | `signature.py` | 27 tới 32 |

Mỗi bước in ra chuyện gì đang xảy ra. Nếu kết quả khác mong đợi, script dừng và in `DEMO ERROR`. Cuối cùng có bảng tóm tắt 4 tấn công.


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
# chạy cả 4 tấn công (khoảng 2 giây)
python3 demo/attack_final_demo.py

# chỉ 1 tấn công (attack1, attack2, attack3 hoặc attack4)
python3 demo/attack_final_demo.py attack3

# vài tấn công cùng lúc
python3 demo/attack_final_demo.py attack1 attack2

# demo live: dừng sau mỗi bước, bấm Enter để đi tiếp
python3 demo/attack_final_demo.py pause
python3 demo/attack_final_demo.py attack3 attack4 pause
```

Mỗi lần chạy, script tạo mới 3 cặp khoá RSA 3072 bit cho Alice, Bob, Trudy. Tất cả file được ghi vào `demo/out_attack/`. Thư mục này có `.gitignore` là `*`, nên private key không bao giờ bị commit lên GitHub.

Gợi ý khi demo live: chạy `attack1 attack2 pause` sau phần của Long, rồi `attack3 attack4 pause` sau phần của Trí. Hoặc để cuối buổi chạy một lần `pause` cho cả 4.


## 3. File `.hyb` trong demo

Tin nhắn `Hi Bob, the safe code is 2468. Don't tell anyone! Alice` dài 55 byte, sau khi mã hoá thành file 474 byte:

| Vị trí byte | Phần | Dài |
|---|---|---|
| 0 tới 6 | Header (`HYBR`, version, độ dài key) | 7 |
| 7 tới 390 | AES key đã bọc bằng RSA OAEP | 384 |
| 391 tới 402 | Nonce | 12 |
| 403 tới 457 | Tin nhắn đã mã hoá | 55 |
| 458 tới 473 | Tag GCM (con tem niêm phong) | 16 |


## 4. Tấn công 1: Trudy sửa file trên đường đi

```mermaid
flowchart LR
    A[Alice mã hoá cho Bob] --> H[message.hyb 474 byte]
    H --> T{Trudy sửa 1 byte}
    T -->|byte 413, phần tin nhắn| M[Bob giải mã]
    M --> M1[Tag GCM không khớp: dừng, không ghi file]
    T -->|byte 100, phần key bọc| K[Bob giải mã]
    K --> K1[RSA OAEP không mở được: dừng, không ghi file]
    H -->|file gốc không ai đụng| B[Bob giải mã: đọc được tin nhắn]
```

| Bước | Chuyện gì xảy ra | File code |
|---|---|---|
| 1 | Alice mã hoá tin nhắn bằng public key của Bob | `crypto.py` (encrypt_file) |
| 2 | Trudy đổi byte 413, Bob giải mã, tag không khớp nên dừng | `aes_gcm.py` (InvalidTag) |
| 3 | Trudy đổi byte 100, Bob giải mã, dừng ở bước mở key | `rsa_oaep.py` (unwrap_key) |
| 4 | So sánh: file gốc mở bình thường | `crypto.py` (decrypt_file) |

```
[RESULT] Bob's program stops and writes no file. Trudy's change is caught.
[RESULT] Stopped again, this time at the RSA OAEP step (rsa_oaep.py).
[RESULT] Untouched file opens normally.
```

Ý chính: Trudy không đọc được, và sửa lén cũng không được. Đổi 1 byte ở bất kỳ phần nào là chương trình dừng và không ghi ra file nào.


## 5. Tấn công 2: Trudy dùng private key của mình

```mermaid
flowchart LR
    A[Alice mã hoá cho Bob] --> H[message.hyb]
    H --> T1[Trudy dùng private key của Trudy]
    T1 --> X1[Không mở được AES key: dừng]
    H --> T2[Trudy đoán AES key ngẫu nhiên 1000 lần]
    T2 --> X2[0 lần đúng, có 2^256 khả năng]
    H --> B[Bob dùng private key của Bob]
    B --> B1[Đọc được tin nhắn]
```

| Bước | Chuyện gì xảy ra | File code |
|---|---|---|
| 1 | Alice mã hoá, AES key bị khoá bằng public key của Bob | `crypto.py`, `rsa_oaep.py` |
| 2 | Trudy mở bằng private key của Trudy, thất bại | `rsa_oaep.py` (unwrap_key) |
| 3 | Trudy đoán 1000 AES key ngẫu nhiên, không cái nào đúng | `aes_gcm.py` (decrypt) |
| 4 | So sánh: Bob mở bằng private key của Bob | `crypto.py` (decrypt_file) |

```
[RESULT] Trudy's key does not fit Bob's lock. She gets nothing.
[RESULT] There are 2^256 (about 1.2 x 10^77) possible AES keys. Guessing is hopeless.
[RESULT] Only Bob's private key opens the file.
```

Ý chính: Trudy có private key thật, nhưng là của Trudy. Chỉ private key của Bob mở được AES key.


## 6. Tấn công 3: Trudy tráo public key của Bob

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
| 1 | Trudy tráo: Alice cầm `bob_public_received.pem` nhưng thật ra là key của Trudy | (copy file) |
| 2 | Không phòng thủ: Alice mã hoá bằng key giả, Trudy mở ra đọc | `crypto.py` |
| 3 | Trudy mã hoá lại bằng key thật của Bob, Bob vẫn đọc được | `crypto.py` |
| 4 | Có phòng thủ: tính fingerprint 2 key rồi so | `keyInfo.py` (fingerprint_file, keyCompare) |

```
[RESULT] Trudy read everything, and Bob got a normal message. Nobody noticed.
[RESULT] Fingerprints do not match. Alice throws this key away and encrypts nothing.
[RESULT] Fingerprints match. Only now does Alice encrypt for Bob.
```

Ý chính: kiểm fingerprint phải làm **trước khi** mã hoá. Trudy sửa được file trên mạng, nhưng không giả được giọng Bob qua điện thoại.


## 7. Tấn công 4: Trudy giả làm Alice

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
| 1 | Trudy mã hoá thư giả bằng public key của Bob và ký bằng key của Trudy | `crypto.py`, `signature.py` (sign_file) |
| 2 | Không phòng thủ: Bob giải mã được và tin là thật | `crypto.py` |
| 3 | Có phòng thủ: Bob kiểm chữ ký bằng public key của Alice | `signature.py` (verify_file) |
| 4 | So sánh: Alice thật ký đúng, Bob kiểm khớp rồi mới giải mã | `signature.py`, `crypto.py` |

```
[RESULT] The file decrypts fine, so Bob believes Alice sent it.
[RESULT] Signature is NOT Alice's. Bob rejects the file without decrypting it.
[RESULT] Signature is valid, so Bob decrypts it: Hi Bob, this is really Alice. See you at 7pm.
```

Ý chính: mã hoá chỉ giấu nội dung. Chữ ký mới chứng minh ai gửi, vì chỉ Alice có private key để ký.


## 8. Bảng tóm tắt cuối cùng

```
SUMMARY: every attack was stopped
  Attack 1: Trudy changes the file on the way    blocked by aes_gcm.py (tag) and rsa_oaep.py
  Attack 2: Trudy uses her own private key       blocked by rsa_oaep.py
  Attack 3: Trudy swaps Bob's public key         blocked by keyInfo.py (fingerprint)
  Attack 4: Trudy pretends to be Alice           blocked by signature.py
```


## 9. Xem lại các file sau khi chạy

```
demo/out_attack/
  keys/     alice/, bob/, trudy/ (mỗi người 1 private.pem và 1 public.pem)
  attack1/  message.hyb (gốc), changed_message.hyb (sửa byte 413), changed_key.hyb (sửa byte 100), bob_reads.txt
  attack2/  message.hyb, bob_reads.txt (không có file nào của Trudy, vì Trudy không mở được)
  attack3/  bob_public_received.pem (key giả), trudy_stolen.txt (thư đọc trộm), forward_to_bob.hyb, bob_reads.txt
  attack4/  fake.hyb, fake.hyb.sig, bob_reads_fake.txt, real.hyb, real.hyb.sig, bob_reads_real.txt
```


## 10. Lỗi thường gặp

| Lỗi | Cách sửa |
|---|---|
| `ModuleNotFoundError: No module named 'cryptography'` | Chưa bật venv. Chạy `source .venv/bin/activate` rồi chạy lại |
| `ModuleNotFoundError: No module named 'hybridcrypto'` | Đang đứng sai thư mục. `cd` về thư mục gốc của repo |
| `DEMO ERROR: ...` | Kết quả khác mong đợi. Chạy `python3 -m pytest` để xem code có bị sửa hỏng không |
