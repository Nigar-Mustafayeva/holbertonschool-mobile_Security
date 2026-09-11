# Android Cryptography Challenge — Report

**Target APK:** `app-release-task2.apk`
**Package:** `com.holberton.task3`
**Main Activity:** `com.holberton.task3.MainActivity`

## Summary

Despite the challenge brief pointing toward network interception (Burp Suite /
mitmproxy) and RSA/AES, this build does not perform any remote HTTP
communication. The relevant logic — a custom obfuscation/decryption
routine — is entirely local, embedded in the Jetpack Compose UI code. The
flag is recovered through static analysis and reproducing the app's own
decryption algorithm rather than through traffic interception.

## Process

### 1. Environment setup

- Confirmed the APK's package name and main activity using `androguard`
  (`AnalyzeAPK`), since `jadx`/`apktool` were not available in this
  environment. Androguard's built-in DEX-to-Java-like decompiler was used
  as a substitute for source recovery.
- No emulator/device interception was needed once static analysis revealed
  there is no server call involved in producing the flag (see Challenges
  below).

### 2. Static analysis of the APK

- Listed all app-defined classes (filtering out AndroidX/Compose
  framework classes) and found a single app package:
  `com.holberton.task3`, containing `MainActivity` and `MainActivityKt`.
- The Compose screen is named `FibonacciDecryptionScreen`, and its UI
  shows a status string: *"performing heavy computation and decrypting
  the flag..."* — a strong hint that decryption depends on a slow
  computation rather than a network response.
- Decompiling `MainActivityKt` revealed three key functions:

  - **`performslowDecryption()`**
    Base64-decodes a hardcoded string:
    `cVZaW1dDQllZTFdRW1xeUlBbX21CWFtHalRZXUJFRFhNX1ZcbllGQ15cUUNSRFpcVks=`
    and passes the decoded bytes (interpreted as a UTF-8 string) into
    `xorDecrypt`, along with `String.valueOf(slowRecursive(150))` as the
    key.

  - **`slowRecursive(n: Int): Long`**
    A naive, unmemoized recursive Fibonacci implementation:
    `fib(n) = fib(n-1) + fib(n-2)`, base case `fib(0)=0, fib(1)=1`.
    Calling this with `n=150` is intentionally expensive (exponential
    time) — this is the "encryption key," derived at runtime rather than
    stored anywhere in the APK.

  - **`xorDecrypt(encryptedFlag, key)`**
    Standard repeating-key XOR: each character of the encrypted string is
    XORed with `key[i % key.length]`.

### 3. Reproducing the decryption

Rather than waiting for the (very slow) unmemoized recursion inside the
app, the recurrence was reproduced in Python with memoization — the
*value* of `fib(150)` is identical either way, only the runtime differs:

```python
import base64
from functools import lru_cache

@lru_cache(maxsize=None)
def fib(n):
    return n if n <= 1 else fib(n - 1) + fib(n - 2)

key = str(fib(150))  # "9969216677189303386214405760200"

encoded = "cVZaW1dDQllZTFdRW1xeUlBbX21CWFtHalRZXUJFRFhNX1ZcbllGQ15cUUNSRFpcVks="
encrypted_flag = base64.b64decode(encoded).decode("utf-8")

def xor_decrypt(enc, key):
    return "".join(chr(ord(key[i % len(key)]) ^ ord(c)) for i, c in enumerate(enc))

print(xor_decrypt(encrypted_flag, key))
```

**Output / Flag:**

```
Holberton{fibonacci_slow_computation_optimization}
```

## Challenges Faced

- **No network traffic to intercept:** the challenge instructions describe
  a Burp Suite / mitmproxy workflow, but this build of the app performs no
  HTTP requests related to the flag — the entire decryption routine is
  local. Time was initially spent confirming this (checked manifest
  permissions and app classes for any networking library usage) before
  pivoting fully to static analysis.
- **Decompiler availability:** `jadx` and `apktool` were not present in
  the analysis environment, so `androguard`'s DEX analysis and built-in
  decompiler were used instead to recover readable pseudo-Java from
  `classes.dex`.
- **Runtime cost of the key derivation:** `slowRecursive(150)` as written
  in the app is deliberately exponential-time and impractical to run
  directly; the fix was recognizing it's a pure function of `n` and
  computing the identical value with a memoized equivalent instead of
  executing the app's slow version.

## Deliverables

- `2-flag.txt` — extracted flag
- `2-report.md` — this report
