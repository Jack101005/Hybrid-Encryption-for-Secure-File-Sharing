"""Demo for Attack 1 and Attack 2.

Owner: Khoi

Attack 1: Trudy changes the file on the way (tampering).
Attack 2: Trudy uses her own private key to open Alice's file.

For each attack the script shows what Trudy tries, what happens, and then
compares with Bob, who opens the real file normally. If a result is not what
we expect, the script stops with "DEMO ERROR".

Run from the repo root:
    python3 demo/attack_1_2_demo.py                 both attacks
    python3 demo/attack_1_2_demo.py attack1         only attack 1
    python3 demo/attack_1_2_demo.py attack2         only attack 2
    python3 demo/attack_1_2_demo.py pause           wait for Enter between steps (live demo)

All files go to demo/out_1_2/ (ignored by git, so no private key is ever committed).
"""
import secrets
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from cryptography.exceptions import InvalidTag

from hybridcrypto import aes_gcm, container, crypto, rsa_oaep

WORK = REPO / "demo" / "out_1_2"
MESSAGE = b"Hi Bob, the safe code is 2468. Don't tell anyone! Alice"
PAUSE = False


def step(text):
    if PAUSE:
        input("\n(press Enter) ")
    print(f"\n  {text}")


def expect(condition, what):
    if not condition:
        print(f"\nDEMO ERROR: {what}")
        sys.exit(1)


def setup():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    (WORK / ".gitignore").write_text("*\n")
    for name in ("alice", "bob", "trudy"):
        (WORK / name).mkdir()
        priv, pub = rsa_oaep.generate_keypair(3072)
        rsa_oaep.save_private_key(priv, str(WORK / name / "private.pem"))
        rsa_oaep.save_public_key(pub, str(WORK / name / "public.pem"))
    print("[SETUP] Generated an RSA 3072 keypair for Alice, Bob and Trudy.")


def try_decrypt(hyb, priv, out):
    """Run the real decrypt_file. Return (plaintext, None) or (None, reason)."""
    out = Path(out)
    try:
        crypto.decrypt_file(str(hyb), str(out), str(priv))
        return out.read_bytes(), None
    except InvalidTag:
        return None, "InvalidTag: the GCM tag (the seal) does not match, the file was changed"
    except ValueError:
        return None, "ValueError: could not unwrap the AES key (wrong private key, or the wrapped key was changed)"


def alice_sends():
    """Alice encrypts the message for Bob. Returns the path of the .hyb file."""
    alice, bob = WORK / "alice", WORK / "bob"
    (alice / "message.txt").write_bytes(MESSAGE)
    hyb = alice / "message.hyb"
    crypto.encrypt_file(str(alice / "message.txt"), str(hyb), str(bob / "public.pem"))
    return hyb


def flip_byte(src, dst, index):
    data = bytearray(Path(src).read_bytes())
    old = data[index]
    data[index] ^= 0x01
    Path(dst).write_bytes(bytes(data))
    return old, data[index]


def attack1():
    print("\n" + "=" * 70)
    print("[ATTACK 1] Trudy changes the file on the way")
    print("=" * 70)
    bob, trudy = WORK / "bob", WORK / "trudy"

    step("Alice encrypts her message for Bob with Bob's public key.")
    hyb = alice_sends()
    size = hyb.stat().st_size
    print(f"    message.txt: {len(MESSAGE)} bytes  ->  message.hyb: {size} bytes")
    print("    Layout: header 7 | wrapped AES key 384 | nonce 12 | encrypted message 55 | tag 16")

    step("Trudy catches the file. She cannot read it, so she changes ONE byte of the encrypted message.")
    old, new = flip_byte(hyb, trudy / "changed_message.hyb", 413)
    print(f"    byte 413: 0x{old:02x} -> 0x{new:02x}   (inside the encrypted message part)")

    step("Bob receives the changed file and decrypts it (aes_gcm.py checks the tag).")
    got, why = try_decrypt(trudy / "changed_message.hyb", bob / "private.pem", bob / "from_changed_message.txt")
    expect(got is None, "the changed file should NOT decrypt")
    expect(not (bob / "from_changed_message.txt").exists(), "no output file should be written")
    print(f"    {why}")
    print("    [RESULT] Bob's program stops and writes no file. Trudy's change is caught.")

    step("Trudy tries again and changes ONE byte of the wrapped AES key instead.")
    old, new = flip_byte(hyb, trudy / "changed_key.hyb", 100)
    print(f"    byte 100: 0x{old:02x} -> 0x{new:02x}   (inside the wrapped AES key part)")
    got, why = try_decrypt(trudy / "changed_key.hyb", bob / "private.pem", bob / "from_changed_key.txt")
    expect(got is None, "the file with a changed key should NOT decrypt")
    expect(not (bob / "from_changed_key.txt").exists(), "no output file should be written")
    print(f"    {why}")
    print("    [RESULT] Stopped again, this time at the RSA OAEP step (rsa_oaep.py).")

    step("For comparison: Bob decrypts the ORIGINAL file that nobody touched.")
    got, why = try_decrypt(hyb, bob / "private.pem", bob / "message.txt")
    expect(got == MESSAGE, "the original file should decrypt")
    print(f"    Bob reads: {got.decode()}")
    print("    [RESULT] Untouched file opens normally.")


def attack2():
    print("\n" + "=" * 70)
    print("[ATTACK 2] Trudy uses her own private key")
    print("=" * 70)
    bob, trudy = WORK / "bob", WORK / "trudy"

    step("Alice encrypts her message for Bob with Bob's public key.")
    hyb = alice_sends()
    print("    The AES key inside message.hyb is locked with BOB's public key.")

    step("Trudy steals message.hyb and tries to open it with HER private key.")
    got, why = try_decrypt(hyb, trudy / "private.pem", trudy / "stolen.txt")
    expect(got is None, "Trudy's private key should NOT open the file")
    expect(not (trudy / "stolen.txt").exists(), "no output file should be written")
    print(f"    {why}")
    print("    [RESULT] Trudy's key does not fit Bob's lock. She gets nothing.")

    step("Trudy tries to guess the AES key instead: 1,000 random 32 byte keys.")
    c = container.unpack(hyb.read_bytes())
    hits = 0
    for _ in range(1000):
        try:
            aes_gcm.decrypt(secrets.token_bytes(32), c.nonce, c.ciphertext)
            hits += 1
        except InvalidTag:
            pass
    expect(hits == 0, "a random AES key should never work")
    print(f"    Keys that worked: {hits} out of 1,000")
    print("    [RESULT] There are 2^256 (about 1.2 x 10^77) possible AES keys. Guessing is hopeless.")

    step("For comparison: Bob opens the same file with HIS private key.")
    got, why = try_decrypt(hyb, bob / "private.pem", bob / "message.txt")
    expect(got == MESSAGE, "Bob should be able to decrypt")
    print(f"    Bob reads: {got.decode()}")
    print("    [RESULT] Only Bob's private key opens the file.")


if __name__ == "__main__":
    args = [a.lower() for a in sys.argv[1:]]
    PAUSE = "pause" in args
    run1 = "attack1" in args or "attack2" not in args
    run2 = "attack2" in args or "attack1" not in args
    setup()
    if run1:
        attack1()
    if run2:
        attack2()
    print("\nDemo finished. Files are in demo/out_1_2/")
