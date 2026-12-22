# eccsi-sakke-core Cross-Platform Build Guide

eccsi-sakke-core is a cross-platform C++ project designed for easy building on Windows and other environments using CMake Presets.

---

## 1. Overview

eccsi-sakke-core is a C++ project implementing the RFC 6507 and 6508 standards, providing easy cross-platform builds and execution using CMake presets.  
This project uses OpenSSL for cryptographic functions and includes a demo program for testing with RFC vectors.

> **Note:** This project is a C++ port and restructuring of the ECCSI-SAKKE library (https://github.com/jim-b/ECCSI-SAKKE, Copyright 2015 Jim Buller).  
> The original work was referenced and adapted in compliance with the Apache License 2.0.

---

## 2. Requirements

- **CMake 3.21 or later** (required by `CMakePresets.json`); the MSVC presets need **CMake 4.2 or later**
- **OpenSSL** (required for cryptographic operations)

---

## 3. Tested Environment

This project has been built and tested in the following environments:

- **Windows**: Visual Studio 2022, 2026 (MSVC, x64)
- **Windows**: MSYS2 MinGW-w64 (GCC 15, 16, x64)
- **Linux**: Ubuntu 24.04 (GCC 13, x64)
- **Android**: NDK r27, r30 (Clang, arm64-v8a), with the RFC test vectors verified on a physical device

---

## 4. Build Preset Structure

The `CMakePresets.json` file provides presets for each platform and build type (Debug/Release):

- Windows (MSVC, MinGW)
- Linux (GCC)
- Android (NDK, arm64-v8a)
- iOS (Xcode, arm64)

> ⚠️ **Note:** Windows (MSVC, MinGW), Linux (GCC) and Android (NDK arm64-v8a) have been built and tested.
> The iOS presets are provided for reference only.

---

## 5. Build and Run Instructions

The following commands work on all supported platforms.  
Please replace `<preset-name>` with the appropriate preset for your environment and purpose.

```cmd
cmake --preset <preset-name>
cmake --build --preset <preset-name>-build
```

For example, `cmake --preset windows-mingw-debug` followed by `cmake --build --preset windows-mingw-debug-build`.

The MSVC presets use the Visual Studio 2026 generator, which requires CMake 4.2 or later. To build with Visual Studio 2022, add `-G "Visual Studio 17 2022"` to the first command.

---

### Linux (GCC)

The Linux presets use Ninja. On Ubuntu, install the build tools and OpenSSL first:

```bash
sudo apt install cmake ninja-build g++ libssl-dev

cmake --preset linux-gcc-debug
cmake --build --preset linux-gcc-debug-build
./build/linux/gcc/debug/test_demo
```

---

### Android (NDK)

```bash
# Configure (requires ANDROID_NDK_HOME environment variable)
cmake --preset android-arm64-debug

# Build
cmake --build build/android/arm64/debug

# Push and run on a connected device
adb push build/android/arm64/debug/test_demo /data/local/tmp/
adb shell chmod +x /data/local/tmp/test_demo
adb shell /data/local/tmp/test_demo

# Check output via logcat
adb logcat -s ECCSI-SAKKE/APP ECCSI-SAKKE/ECCSI ECCSI-SAKKE/SAKKE
```

Prebuilt OpenSSL static libraries for Android (arm64-v8a) should be placed in `external/openssl-android-arm64-v8a/`.

---

## 6. OpenSSL Integration

This project requires the OpenSSL library to enable cryptographic and security features.  
**Before building**, make sure that OpenSSL is either installed on your system (and recognized by CMake), or that prebuilt OpenSSL binaries are placed in the `external/openssl` directory within the project.

The files currently under `external/openssl` are placeholders, not real libraries. If CMake does not find an installed OpenSSL, replace the whole `bin`, `include` and `lib` contents with a real OpenSSL build; otherwise the build fails. To point CMake to an installed OpenSSL, add `-DOPENSSL_ROOT_DIR=<path>` to the configure command.

You can download the official OpenSSL source or binaries from the [OpenSSL website](https://www.openssl.org/).

---

## 7. Example Usage

After building the project, you can run the demo program to verify the implementation and compare the output with the RFC documents.
Run the demo with the following command (the executable name may differ depending on your platform):

```cmd
test_demo.exe
```

The log ends with the extracted SSV, which must match the RFC 6508 test vector:

- SAKKE Extract SSV: 123456789abcdef0123456789abcdef0

Intermediate secret values are not logged by default. To compare them with the RFC documents, define the `ECCSI_SAKKE_DEBUG_SECRETS` macro at compile time (with GCC or Clang, add `-DCMAKE_CXX_FLAGS=-DECCSI_SAKKE_DEBUG_SECRETS` to the configure command). Never define it in a production build. The log then also contains lines such as:

- extractsakke mask :  9BD4EA1E801D37E62AD2FAB0D4F5BBF7
- extractsakke SSV result: 123456789abcdef0123456789abcdef0

---

## 8. Performance

This project focuses on RFC 6507/6508 conformance and a readable code structure, and its algorithms are not optimized for performance.
In particular, SAKKE encapsulation (SED generation) and SSV extraction rely on pairing computations and elliptic-curve point multiplications, so they may be too slow for mobile devices or for environments that process many messages.

Extracting an SSV costs a full pairing even when the payload is forged. Verify the ECCSI signature of the message first, so that unauthenticated messages cannot consume CPU time.

Performance optimization is intentionally left to each user. Optimize the implementation to fit your platform and requirements, and after any change, run the demo program (`test_demo`) to confirm that the RFC test vector results are unchanged.

---

## 9. License

This project is provided under the **Apache License 2.0**.  
Please refer to the NOTICE and LICENSE files for more information.

This project is a C++ port derived from the ECCSI-SAKKE library (https://github.com/jim-b/ECCSI-SAKKE, Copyright 2015 Jim Buller), reused and adapted in compliance with the Apache License 2.0.
