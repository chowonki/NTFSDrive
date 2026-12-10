import os, shutil, sys
V = sys.argv[1]
ok = True
def check(cond, msg):
    global ok
    print(("ok   " if cond else "FAIL ") + msg)
    ok = ok and cond

# 1) rm -rf of a directory with many entries (directory cookies must survive deletions)
d = os.path.join(V, "many")
os.makedirs(d)
for i in range(1500):
    open(os.path.join(d, f"file-{i:05d}-한글.txt"), "wb").write(b"x" * (i % 50))
shutil.rmtree(d)
check(not os.path.exists(d), "rmtree of 1500 entries")

# 2) open, unlink, then reuse the record with a new file; writes through the old fd must not
#    land in the new file
a = os.path.join(V, "victim.bin")
with open(a, "wb") as f: f.write(b"A" * 100)
fd = os.open(a, os.O_RDWR)
os.unlink(a)
b = os.path.join(V, "newcomer.bin")
with open(b, "wb") as f: f.write(b"B" * 100)
try:
    os.pwrite(fd, b"Z" * 50, 0)
    os.fsync(fd)
except OSError as e:
    print("     write to unlinked file:", e)
os.close(fd)
check(open(b, "rb").read() == b"B" * 100, "new file untouched by stale handle")

# 3) case-only rename and NFD/NFC lookups
p = os.path.join(V, "case.txt"); open(p, "w").write("c")
os.rename(p, os.path.join(V, "CASE.txt"))
check("CASE.txt" in os.listdir(V), "case-only rename")
nfd = "étude.txt"
open(os.path.join(V, nfd), "w").write("n")
check(open(os.path.join(V, "étude.txt")).read() == "n", "NFC lookup of file created with NFD name")

# 4) rename over an existing file (safe-save pattern)
t = os.path.join(V, "doc.txt"); tmp = os.path.join(V, "doc.tmp")
open(t, "w").write("old"); open(tmp, "w").write("new")
os.rename(tmp, t)
check(open(t).read() == "new" and not os.path.exists(tmp), "rename over existing file")

# 5) grow a tiny file with a write far past EOF
g = os.path.join(V, "grow.bin")
open(g, "wb").write(b"hi")
with open(g, "r+b") as f: f.seek(8_000_000); f.write(b"end")
data = open(g, "rb").read()
check(len(data) == 8_000_003 and data[:2] == b"hi" and data[-3:] == b"end" and data[2:8_000_000].count(0) == 7_999_998, "sparse-style growth reads back zeros")
print("ALL OK" if ok else "SOME FAILED")

if os.environ.get("NOFILL"): sys.exit(0 if ok else 1)
# 6) fill the disk, then deleting must still work
fill = os.path.join(V, "fill"); os.makedirs(fill)
i = 0
try:
    while True:
        with open(os.path.join(fill, f"f{i:05d}.bin"), "wb") as f: f.write(os.urandom(200_000))
        i += 1
except OSError as e:
    print("     disk full after", i, "files:", e.strerror)
for n in sorted(os.listdir(fill))[::3]:
    os.remove(os.path.join(fill, n))
shutil.rmtree(fill)
check(not os.path.exists(fill), "delete everything on a full disk")
print("ALL OK" if ok else "SOME FAILED")
