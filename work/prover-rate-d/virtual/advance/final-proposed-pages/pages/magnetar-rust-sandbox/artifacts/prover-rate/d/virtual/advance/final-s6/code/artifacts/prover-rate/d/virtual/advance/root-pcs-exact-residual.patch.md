```diff
--- a/crates/mprove/src/pcs.rs
+++ b/crates/mprove/src/pcs.rs
@@ -386,11 +386,19 @@
     code: u32,
     pt_len: usize,
 ) -> Result<usize, String> {
-    codes
-        .iter()
-        .zip(comp_lens.iter())
-        .position(|(&cc, &cl)| cc == code && cl == pt_len)
-        .ok_or_else(|| format!("stage claim on unknown component {code} (pt len {pt_len})"))
+    // Diagnostic exact-subcube residual label, constructed only from a
+    // sealed receipt and verifier-owned marith layout. Never read from proof.
+    if code & 0x80000000 != 0 {
+        let index=(code & 0x7fffffff) as usize;
+        if index >= codes.len() || comp_lens[index] != pt_len {
+            return Err("exact residual component shape".into());
+        }
+        return Ok(index);
+    }
+    let matches:Vec<_>=codes.iter().zip(comp_lens).enumerate()
+        .filter(|(_,(&cc,&cl))| cc==code && cl==pt_len).map(|(i,_)|i).collect();
+    if matches.len()!=1 {return Err("legacy residual component missing or ambiguous".into());}
+    Ok(matches[0])
 }
 
 pub struct PcsProof {
```
