# Task 1 — Hooking Native Functions in Android

## Objective
Analyze `Apk_task1` (`task1_d.apk`), locate the native function `getSecretMessage`
exposed via JNI, and extract the flag it computes but never displays in the app UI.

## Target Overview
- **Package name:** `com.holberton.task2_d`
- **Main class:** `com.holberton.task2_d.MainActivity`
- **Native library:** `libnative-lib.so` (present for `armeabi-v7a`, `arm64-v8a`, `x86`, `x86_64`)
- **Native method declaration (from decompiled Java):**
  ```java
  public final native String getSecretMessage();
  static { System.loadLibrary("native-lib"); }
  ```

## Step 1 — App Behavior Analysis
Decompiling the app (`apktool` + `jadx`) showed the button's `onClick` handler
does **not** call `getSecretMessage()`. It only sets a decoy message:
```java
message$delegate.setValue("Nah you need to get that from native ^^");
```
This confirms the flag is intentionally hidden from normal UI interaction and must
be retrieved by manually invoking or observing the native method.

## Step 2 — Locating the Native Library
```bash
apktool d task1_d.apk -o task1_decoded
find task1_decoded -name "*.so"
```
Result: four ABI variants of `libnative-lib.so` were found under `lib/<abi>/`.

## Step 3 — Identifying the Target Export
```bash
readelf -sW lib/x86_64/libnative-lib.so | grep -i secret
```
Output:
```
FUNC GLOBAL DEFAULT  13  Java_com_holberton_task2_1d_MainActivity_getSecretMessage
```
This confirms the JNI-exported symbol name (package/class dots become `_1` under
standard JNI name-mangling rules) and its address (`0x860`) and size (225 bytes).

## Step 4 — Dynamic Hooking Approach (Frida)
Since the method is never invoked automatically, a live instance of `MainActivity`
must be grabbed and the method called manually. This is done at the **Java layer**
rather than raw `Interceptor.attach()` on the native export, because Frida
automatically marshals the JNI `jstring` return value into a usable JS string when
hooking through `Java.use()` / `Java.choose()` — avoiding manual JNI string decoding.

```javascript
// hook_native.js
Java.perform(function () {
    var MainActivity = Java.use("com.holberton.task2_d.MainActivity");
    MainActivity.onCreate.overload('android.os.Bundle').implementation = function (bundle) {
        this.onCreate(bundle);
        try {
            var secret = this.getSecretMessage();
            console.log("[+] Decrypted flag: " + secret);
        } catch (e) {
            console.log("[!] Error calling getSecretMessage: " + e);
        }
    };
});
```

Run with:
```bash
frida -U -f com.holberton.task2_d -l hook_native.js --no-pause
```

This spawns the app, hooks `onCreate`, and calls the native method as soon as the
activity is created — printing the decrypted flag to the Frida console the moment
the app launches, without needing any UI interaction.

**Alternative (if the app is already running instead of spawned fresh):**
```javascript
Java.perform(function () {
    Java.choose("com.holberton.task2_d.MainActivity", {
        onMatch: function (instance) {
            console.log("[+] Decrypted flag: " + instance.getSecretMessage());
        },
        onComplete: function () {}
    });
});
```
```bash
frida -U -n com.holberton.task2_d -l hook_native.js
```

## Step 5 — Static Reverse Engineering (cross-verification)
To confirm the dynamic result independently, the native function was disassembled
directly:
```bash
objdump -d --start-address=0x860 --stop-address=0x941 lib/x86_64/libnative-lib.so
```
Logic recovered:
1. `memcpy`s a 49-byte obfuscated literal from `.rodata` (offset `0x5f0`) onto the stack.
2. For each byte at index `i`, calls a helper function `lit(i % 10)` and **subtracts**
   the result from that byte in place.
3. Passes the modified buffer to `JNIEnv->NewStringUTF` (via the JNI function table,
   offset `0x538`) and returns the resulting `jstring`.

The helper `lit` (disassembled at `0x7e0`) is a plain iterative **Fibonacci
function**: `fib(0)=0, fib(1)=1, fib(n)=fib(n-1)+fib(n-2)`.

Reimplementing this in Python and applying it to the raw bytes extracted from
`.rodata` at `0x5f0`:
```python
def fib(n):
    if n <= 1:
        return n
    a, b = 0, 1
    for _ in range(2, n + 1):
        a, b = b, a + b
    return b

decoded = bytearray()
for i, b in enumerate(encoded):
    if b == 0:
        break
    decoded.append((b - fib(i % 10)) & 0xFF)

print(decoded.decode('latin-1'))
```
produced the same flag as the Frida hook, confirming the result.

## Result
```
Holberton{native_hooking_is_no_different_at_all}
```

## Key Takeaways
- A `native` Java method declaration is a reliable static-analysis anchor even
  when the actual logic lives entirely in compiled C/C++ — the JNI export name
  (`Java_<package>_<Class>_<method>`, with `_1` replacing underscores in the
  original names) can always be located via `readelf -sW` or `nm -D`.
- Hooking at the **Java wrapper level** (`Java.use()` / `Java.choose()`) is
  simpler than hooking the raw native export with `Interceptor.attach()`,
  because Frida handles `jstring` ↔ JS string conversion automatically.
- The obfuscation itself (byte-wise subtraction keyed by a Fibonacci sequence)
  is trivial once the decompiled disassembly reveals the pattern — native code
  is not inherently more secure than Java/Kotlin, just more tedious to read.
