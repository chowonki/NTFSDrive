import os, random, subprocess, shutil, sys
import os; B=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".build", "debug", "ntfscli"); W=sys.argv[1]; MIR=sys.argv[2]
random.seed(7); shutil.rmtree(MIR, ignore_errors=True); os.makedirs(MIR+"/big")
def run(*a):
    r=subprocess.run([B,W]+list(a),capture_output=True)
    if r.returncode: raise SystemExit(f"FAIL {a}: {r.stderr.decode()}")
run("mkdir","/big"); tmp=os.path.join(os.path.dirname(MIR),"p.bin"); open(tmp,"wb").write(b"x")
names=[("긴이름" if i%3==0 else "longname")+"_"+("%05d"%random.randint(0,99999))+"_"+"y"*random.randint(20,90) for i in range(2500)]
names=list(dict.fromkeys(names))
for n in names: run("put",tmp,"/big/"+n); open(MIR+"/big/"+n,"wb").write(b"x")
print("created",len(names))
for n in random.sample(names,len(names)-150): run("rm","/big/"+n); os.remove(MIR+"/big/"+n)
print("left",len(os.listdir(MIR+"/big")))
