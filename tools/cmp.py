import os, sys, unicodedata, hashlib
def tree(root):
    out={}
    for dp,dn,fn in os.walk(root):
        rel=os.path.relpath(dp,root)
        for d in dn: out[unicodedata.normalize("NFC",os.path.join(rel,d))]="dir"
        for f in fn: out[unicodedata.normalize("NFC",os.path.join(rel,f))]=hashlib.md5(open(os.path.join(dp,f),"rb").read()).hexdigest()
    return out
a,b=tree(sys.argv[1]),tree(sys.argv[2])
diff=[k for k in set(a)|set(b) if a.get(k)!=b.get(k)]
print("entries",len(a),len(b),"mismatches",len(diff)); [print(" ",k,a.get(k),b.get(k)) for k in diff[:10]]
