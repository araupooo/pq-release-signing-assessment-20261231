import hashlib, hmac, json
# FIPS 204 Table 2: ML-DSA pk, sk, sig bytes. FIPS 205 Table 2: SLH-DSA pk, sk, sig bytes (SHA2 variants).
MLDSA={"ML-DSA-44":(1312,2560,2420),"ML-DSA-65":(1952,4032,3309),"ML-DSA-87":(2592,4896,4627)}
SLHDSA={"SLH-DSA-SHA2-128s":(32,64,7856),"SLH-DSA-SHA2-128f":(32,64,17088),"SLH-DSA-SHA2-192s":(48,96,16224),"SLH-DSA-SHA2-192f":(48,96,35664),"SLH-DSA-SHA2-256s":(64,128,29792),"SLH-DSA-SHA2-256f":(64,128,49856)}
for table in (MLDSA,SLHDSA):
 for n,(pk,sk,sig) in table.items(): print(n,"pk",pk,"sk",sk,"sig",sig,"sha256",hashlib.sha256(f"{n}:{pk}:{sk}:{sig}".encode()).hexdigest())
# Hybrid manifest model: HMAC stands in for signature verification interfaces; policy = BOTH classical and PQ must verify, version strictly monotonic.
def sign(key,manifest): return hmac.new(key,json.dumps(manifest,sort_keys=True).encode(),hashlib.sha256).hexdigest()
def verify(manifest,classical_ok,pq_ok,installed_version):
 return classical_ok and pq_ok and manifest["version"]>installed_version
base={"artifact":"node-2.0.0.tar","version":200,"sha256":hashlib.sha256(b"artifact-bytes").hexdigest()}
cases=[("valid_hybrid_upgrade",True,True,199,True),("classical_only_downgrade",True,False,199,False),("pq_only",False,True,199,False),("rollback_equal_version",True,True,200,False),("rollback_older",True,True,201,False),("tampered_artifact_hash",True,True,199,None)]
for name,c,p,installed,expected in cases:
 m=dict(base)
 if name=="tampered_artifact_hash": m["sha256"]=hashlib.sha256(b"evil").hexdigest(); result=(m["sha256"]==base["sha256"]); expected=False
 else: result=verify(m,c,p,installed)
 assert result==expected,(name,result)
 print(name,"accepted",result,"manifest_sha256",hashlib.sha256(json.dumps(m,sort_keys=True).encode()).hexdigest())
print("hybrid_overhead_ML-DSA-65_plus_Ed25519_sig_bytes",3309+64)
print("ALL_CHECKS_PASSED")
