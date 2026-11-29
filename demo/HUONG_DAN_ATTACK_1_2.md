# Hướng dẫn demo Tấn công 1 và Tấn công 2

Script: `demo/attack_1_2_demo.py` (người phụ trách: Khôi, phần slide 21 tới 26)

| Tấn công | Trudy làm gì | Bị chặn ở đâu | File chặn |
|---|---|---|---|
| 1 | Sửa 1 byte của file `.hyb` trên đường đi | Tag GCM không khớp (hoặc không mở được khoá bọc nếu sửa phần key) | `hybridcrypto/aes_gcm.py`, `hybridcrypto/rsa_oaep.py` |
| 2 | Dùng private key của Trudy để mở file của Alice | Không mở được AES key vì nó được khoá bằng public key của Bob | `hybridcrypto/rsa_oaep.py` |

Mỗi tấn công chạy theo thứ tự: Trudy thử, chuyện gì xảy ra, rồi so sánh với Bob mở file thật. Nếu kết quả khác mong đợi, script dừng và in `DEMO ERROR`.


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
python3 demo/attack_1_2_demo.py

# chỉ Tấn công 1
python3 demo/attack_1_2_demo.py attack1

# chỉ Tấn công 2
python3 demo/attack_1_2_demo.py attack2

# demo live: dừng sau mỗi bước, bấm Enter để đi tiếp
python3 demo/attack_1_2_demo.py pause
python3 demo/attack_1_2_demo.py attack1 pause
```

Mỗi lần chạy, script tạo mới 3 cặp khoá RSA 3072 bit cho Alice, Bob, Trudy (khoảng 1 giây). Tất cả file được ghi vào `demo/out_1_2/`. Thư mục này có `.gitignore` là `*`, nên private key không bao giờ bị commit lên GitHub.


## 3. File `.hyb` trong demo trông như thế nào

Tin nhắn `Hi Bob, the safe code is 2468. Don't tell anyone! Alice` dài 55 byte, sau khi mã hoá thành file 474 byte:

| Vị trí byte | Phần | Dài |
|---|---|---|
| 0 tới 6 | Header (`HYBR`, version, độ dài key) | 7 |
| 7 tới 390 | AES key đã bọc bằng RSA OAEP | 384 |
| 391 tới 402 | Nonce | 12 |
| 403 tới 457 | Tin nhắn đã mã hoá | 55 |
| 458 tới 473 | Tag GCM (con tem niêm phong) | 16 |

Tấn công 1 sửa byte 413 (nằm trong phần tin nhắn) và byte 100 (nằm trong phần key bọc).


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
| 0 | Tạo khoá cho Alice, Bob, Trudy | `hybridcrypto/rsa_oaep.py` |
| 1 | Alice mã hoá tin nhắn bằng public key của Bob | `hybridcrypto/crypto.py` (encrypt_file) |
| 2 | Trudy đổi byte 413 | (script tự sửa byte) |
| 3 | Bob giải mã, tag không khớp, dừng | `hybridcrypto/aes_gcm.py` (InvalidTag) |
| 4 | Trudy đổi byte 100, Bob giải mã, dừng ở bước mở key | `hybridcrypto/rsa_oaep.py` (unwrap_key) |
| 5 | So sánh: file gốc mở bình thường | `hybridcrypto/crypto.py` (decrypt_file) |

Kết quả mong đợi:

```
[RESULT] Bob's program stops and writes no file. Trudy's change is caught.
[RESULT] Stopped again, this time at the RSA OAEP step (rsa_oaep.py).
[RESULT] Untouched file opens normally.
```

Ý chính để nói: Trudy không đọc được file, và sửa lén cũng không được. Chỉ cần đổi 1 byte ở bất kỳ phần nào, chương trình của Bob dừng lại và không ghi ra file nào.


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
| 1 | Alice mã hoá, AES key bị khoá bằng public key của Bob | `hybridcrypto/crypto.py`, `hybridcrypto/rsa_oaep.py` |
| 2 | Trudy mở bằng private key của Trudy, thất bại | `hybridcrypto/rsa_oaep.py` (unwrap_key) |
| 3 | Trudy đoán 1000 AES key ngẫu nhiên, không cái nào đúng | `hybridcrypto/aes_gcm.py` (decrypt) |
| 4 | So sánh: Bob mở bằng private key của Bob | `hybridcrypto/crypto.py` (decrypt_file) |

Kết quả mong đợi:

```
[RESULT] Trudy's key does not fit Bob's lock. She gets nothing.
[RESULT] There are 2^256 (about 1.2 x 10^77) possible AES keys. Guessing is hopeless.
[RESULT] Only Bob's private key opens the file.
```

Ý chính để nói: Trudy có private key thật, nhưng là của Trudy. AES key được khoá bằng public key của Bob, nên chỉ private key của Bob mới mở được. Đoán thẳng AES key cũng vô vọng.


## 6. Xem lại các file sau khi chạy

```
demo/out_1_2/
  alice/  message.txt, message.hyb (file gốc 474 byte)
  bob/    message.txt (tin nhắn Bob đọc được từ file gốc)
  trudy/  changed_message.hyb (sửa byte 413), changed_key.hyb (sửa byte 100)
  (mỗi thư mục còn có private.pem và public.pem của người đó)
```

Không có file nào Bob đọc ra từ file bị sửa, và không có file nào Trudy đọc trộm được. Đó chính là bằng chứng chương trình đã chặn.


## 7. Lỗi thường gặp

| Lỗi | Cách sửa |
|---|---|
| `ModuleNotFoundError: No module named 'cryptography'` | Chưa bật venv. Chạy `source .venv/bin/activate` rồi chạy lại |
| `ModuleNotFoundError: No module named 'hybridcrypto'` | Đang đứng sai thư mục. `cd` về thư mục gốc của repo |
| `DEMO ERROR: ...` | Kết quả khác mong đợi. Chạy `python3 -m pytest` để xem code có bị sửa hỏng không |
