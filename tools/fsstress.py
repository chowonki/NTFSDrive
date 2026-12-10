import os, random, shutil, sys
# Random ops applied both to the mounted volume (MNT) and a plain mirror dir (MIR).
MNT=sys.argv[1]; MIR=sys.argv[2]; N=int(sys.argv[3]); random.seed(int(sys.argv[4]))
shutil.rmtree(MIR, ignore_errors=True); os.makedirs(MIR)
dirs=[""]; files=[]
names=["a","B","파일","테스트 문서","x"*80,"Ünïcode","data","로그","한글이름이꽤긴파일"]
def nm(): return random.choice(names)+f"-{random.randint(0,99999)}"
def both(fn):
    for root in (MNT, MIR): fn(root)
for i in range(N):
    op=random.choices(["mk","put","rm","mv","trunc","rmdir","patch","append","mvdir"],[2,6,3,2,1,1,2,2,1])[0]
    if op=="mk":
        p=random.choice(dirs)+"/"+nm(); both(lambda r: os.makedirs(r+p)); dirs.append(p)
    elif op=="put":
        p=random.choice(dirs)+"/"+nm()+".bin"; data=os.urandom(random.choice([0,5,300,900,5000,70000,400000,3000000][:int(os.environ.get("SIZES","8"))]))
        def w(r):
            with open(r+p,"wb") as f: f.write(data)
        both(w); files.append(p)
    elif op=="rm" and files:
        p=files.pop(random.randrange(len(files))); both(lambda r: os.remove(r+p))
    elif op=="mv" and files:
        k=random.randrange(len(files)); p=files[k]; q=random.choice(dirs)+"/"+nm()+".mv"
        both(lambda r: os.rename(r+p,r+q)); files[k]=q
    elif op=="trunc" and files:
        p=random.choice(files); s=random.choice([0,10,2000,100000,1000000]); both(lambda r: os.truncate(r+p,s))
    elif op=="patch" and files:
        p=random.choice(files); off=random.randint(0,max(0,os.path.getsize(MIR+p)+5000)); data=os.urandom(random.choice([1,100,4096,20000]))
        def w(r):
            with open(r+p,"r+b") as f: f.seek(off); f.write(data)
        both(w)
    elif op=="append" and files:
        p=random.choice(files); data=os.urandom(random.choice([1,700,9000]))
        def w(r):
            with open(r+p,"ab") as f: f.write(data)
        both(w)
    elif op=="rmdir" and len(dirs)>1:
        d=random.choice(dirs[1:])
        if not any(x.startswith(d+"/") for x in files+dirs):
            both(lambda r: os.rmdir(r+d)); dirs.remove(d)
    elif op=="mvdir" and len(dirs)>1:
        d=random.choice(dirs[1:]); t=random.choice(dirs)
        if t==d or t.startswith(d+"/"): continue
        q=t+"/"+nm()
        both(lambda r: os.rename(r+d,r+q))
        dirs=[q+x[len(d):] if x==d or x.startswith(d+"/") else x for x in dirs]
        files=[q+x[len(d):] if x.startswith(d+"/") else x for x in files]
print("ops done", len(files),"files",len(dirs),"dirs")
