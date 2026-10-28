```diff
diff --git a/linux-user/elfload.c b/linux-user/elfload.c
index ea21410..b90ae10 100644
--- a/linux-user/elfload.c
+++ b/linux-user/elfload.c
@@ -3404,6 +3404,18 @@ static void load_elf_image(const char *image_name, const ImageSource *src,
         }
     }
 
+    /* Magnetar ABI adapter: zero-filled data RAM; no instruction changes. */
+    if (getenv("MAGNETAR_ZERO_MEMORY") && pinterp_name != NULL) {
+        abi_long ram = target_mmap(0x10000, 0xffff0000ULL,
+                                  PROT_READ | PROT_WRITE,
+                                  MAP_PRIVATE | MAP_ANON | MAP_NORESERVE | MAP_FIXED,
+                                  -1, 0);
+        if (ram == -1) {
+            perror("Magnetar zero RAM");
+            exit(EXIT_FAILURE);
+        }
+    }
+
     /*
      * Reserve address space for all of this.
      *
@@ -3430,7 +3442,8 @@ static void load_elf_image(const char *image_name, const ImageSource *src,
 
     load_addr = target_mmap(load_addr, align_size, PROT_NONE,
                             MAP_PRIVATE | MAP_ANON | MAP_NORESERVE |
-                            (ehdr->e_type == ET_EXEC ? MAP_FIXED_NOREPLACE : 0),
+                            (ehdr->e_type == ET_EXEC ?
+                             (getenv("MAGNETAR_ZERO_MEMORY") ? MAP_FIXED : MAP_FIXED_NOREPLACE) : 0),
                             -1, 0);
     if (load_addr == -1) {
         goto exit_mmap;
```
