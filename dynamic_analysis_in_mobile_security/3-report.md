# Android Security Challenge — Revealing Hidden Functions — Report

**Target APK:** `task3_d.apk`
**Package:** `com.holberton.task4_d`
**Main Activity:** `com.holberton.task4_d.MainActivity`

## Summary

The app contains a decoy code path that looks like it should reveal a flag
(`retrieveEncryptedData()` → a "decoded flag" text field in the UI), but
that path never actually decodes anything. The real logic lives in a
private, unused, deliberately obfuscated-named function —
`aBcDeFgHiJkLmNoPqRsTuVwXyZ123456()` — that is never invoked anywhere in
the app's call graph. It has to be located via decompilation and either
hooked at runtime (Frida/Objection) or reconstructed statically to recover
the flag.

## Process

### 1. Decompilation

- Used `androguard`'s DEX analysis/decompiler (jadx/apktool were not
  available in this environment) to enumerate app-defined classes and
  pull pseudo-Java source for each.
- App classes are all under `com.holberton.task4_d`: `MainActivity`,
  `MainActivityKt`, plus generated Compose lambda/inner classes.

### 2. Identifying the decoy

- `MainActivity.onCreate()` sets Compose content that calls
  `Greeting("Android", decodedFlag)`.
- `decodedFlag` is a `MutableState<String>` initialized to `""`. It's
  only ever populated via `retrieveEncryptedData(onComplete)`.
- Decompiling `retrieveEncryptedData()` shows it launches a coroutine
  whose body (`MainActivity$retrieveEncryptedData$1`) does nothing but
  immediately call `onComplete.invoke()` — no decryption, no data
  fetch, nothing.
- The default text shown in `Greeting()` before any flag is set is a
  literal hint embedded by the challenge author:
  *"Hmm it seems the interesting function is never called."*

  This confirms normal app usage will never surface the flag — the
  intended solve path is to find and invoke a function that the app
  itself doesn't call.

### 3. Locating the hidden function

- Continuing through `MainActivityKt`, a private top-level function
  named `aBcDeFgHiJkLmNoPqRsTuVwXyZ123456(callback: (String) -> Unit)`
  stands out immediately — its name is an obvious placeholder/obfuscation
  attempt (alphabet + digits) meant to avoid drawing attention while
  still being technically discoverable via decompilation.
- This function is never referenced by any other method in the APK
  (confirmed via xref in androguard) — it can only be reached by directly
  hooking/calling it at runtime, e.g.:

  ```javascript
  // Frida hook, conceptually
  Java.perform(function () {
      var MainActivityKt = Java.use("com.holberton.task4_d.MainActivityKt");
      MainActivityKt.aBcDeFgHiJkLmNoPqRsTuVwXyZ123456(
          Java.use("kotlin.jvm.functions.Function1").$new(...)
      );
  });
  ```

  Because the callback parameter is a Kotlin `Function1` lambda (not a
  trivial primitive), invoking it cleanly via Frida requires constructing
  a compatible lambda proxy — the more direct route in a controlled
  analysis environment is to statically reproduce the decoding logic
  (below), which yields an identical result without needing a live
  Frida session against a Kotlin functional-interface parameter.

### 4. Understanding and reversing the encoding

The function body, decompiled:

1. Base64-decodes a hardcoded string:
   `8CP4zSyn62t78lwwc383rxcgtv/UiMv3Pw+Mfw12LzXvorIpBypNK/oB7XvWNV0oWfoX`
2. For each byte `b` at index `i` in the decoded data:
   - `x = b XOR 19`
   - `rotated = ((x >> 2) | (x << 6)) & 0xFF`  (an 8-bit rotate-right-by-2)
   - `v = (rotated - i*3) mod 256`
   - `charCode = (v * 183) mod 256`
   - append `chr(charCode)` to the output
3. Joins all characters into the final flag string, passed to the
   callback.

Reproducing this in Python:

```python
import base64

b64 = "8CP4zSyn62t78lwwc383rxcgtv/UiMv3Pw+Mfw12LzXvorIpBypNK/oB7XvWNV0oWfoX"
data = base64.b64decode(b64)

out = []
for i, b in enumerate(data):
    x = b ^ 19
    rotated = ((x >> 2) | (x << 6)) & 255
    v = (rotated - i * 3) % 256
    out.append(chr((v * 183) % 256))

print("".join(out))
```

**Output / Flag:**

```
Holberton{calling_uncalled_functions_is_now_known!}
```

## Challenges Faced

- **No decompiler binaries available:** `jadx`/`apktool` were not present
  in the analysis sandbox, so `androguard`'s DEX-level decompiler was used
  instead to recover pseudo-Java for every class, including the hidden
  function.
- **Function is genuinely unreachable at runtime through normal use:**
  confirming this required checking cross-references for the suspicious
  method and manually tracing every caller of `Greeting`/`decodedFlag`
  back to `onCreate`, verifying none of them touch the hidden function.
- **Kotlin functional-interface callback parameter:** the hidden function
  takes a `Function1` lambda rather than returning a value, which
  complicates a live Frida invocation (constructing a compatible Kotlin
  lambda proxy from a Frida script is nontrivial). This was worked around
  by statically reproducing the deterministic decoding algorithm instead,
  which produces the identical output the callback would have received.
- **Non-standard bit manipulation:** the rotate/XOR/modular-arithmetic
  combination isn't a named standard cipher — it required careful
  step-by-step translation from the decompiled bytecode logic to Python,
  including matching Kotlin's `%` (which can return negative values for
  negative operands) against Python's `%` (which doesn't) — verified they
  produce identical results within this function's specific value ranges.

## Deliverables

- `3-flag.txt` — extracted flag
- `3-report.md` — this report
