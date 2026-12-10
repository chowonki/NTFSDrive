import os, random, subprocess, shutil, sys
import os; B=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".build", "debug", "ntfscli")
W=sys.argv[1]; MIR=sys.argv[2]; N=int(sys.argv[3]); seed=int(sys.argv[4])
random.seed(seed)
shutil.rmtree(MIR, ignore_errors=True); os.makedirs(MIR)
tmp=os.path.join(os.path.dirname(MIR),"payload.bin")
def run(*a):
    r=subprocess.run([B,W]+list(a),capture_output=True)
    if r.returncode: raise SystemExit(f"FAIL {a}: {r.stderr.decode()}")
dirs=[""]; files=[]
names=["a","B","파일","테스트 문서","x"*80,"Ünïcode","data","로그","한글이름이꽤긴파일"]
def nm(): return random.choice(names)+f"-{random.randint(0,99999)}"
for i in range(N):
    op=random.choices(["mk","put","put","rm","mv","trunc","rmdir"],[2,6,0,3,2,1,1])[0]
    if op=="mk":
        p=random.choice(dirs)+"/"+nm(); run("mkdir",p); os.makedirs(MIR+p); dirs.append(p)
    elif op=="put":
        p=random.choice(dirs)+"/"+nm()+".bin"; size=random.choice([0,5,300,900,5000,70000,400000])
        data=os.urandom(size); open(tmp,"wb").write(data); run("put",tmp,p); open(MIR+p,"wb").write(data); files.append(p)
    elif op=="rm" and files:
        p=files.pop(random.randrange(len(files))); run("rm",p); os.remove(MIR+p)
    elif op=="mv" and files:
        i2=random.randrange(len(files)); p=files[i2]; q=random.choice(dirs)+"/"+nm()+".mv"
        run("mv",p,q); os.rename(MIR+p,MIR+q); files[i2]=q
    elif op=="trunc" and files:
        p=random.choice(files); s=random.choice([0,10,2000,100000]); run("truncate",p,str(s)); os.truncate(MIR+p,s)
    elif op=="rmdir" and len(dirs)>1:
        d=random.choice(dirs[1:])
        if not any(x.startswith(d+"/") for x in files+dirs):
            run("rm",d); os.rmdir(MIR+d); dirs.remove(d)
print("ops done", len(files),"files",len(dirs),"dirs")
