def encrypt(data: bytes) -> str:
    key = b"DCIPHER2026"
    out = []
    for i, b in enumerate(data):
        c = ((b ^ key[i % len(key)]) + (i * 7)) & 0xFF
        out.append(f"{c:02x}")
    return "".join(out)


if __name__ == "__main__":
    with open("flag.txt", "rb") as f:
        flag = f.read().strip()
    with open("output.txt", "w", encoding="utf-8") as f:
        f.write(encrypt(flag) + "\n")
