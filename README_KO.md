# eccsi-sakke-core Cross-Platform Build Guide

eccsi-sakke-core는 Windows 환경에서 CMake Presets로 손쉽게 빌드할 수 있는 프로젝트입니다.

---

## 1. 프로젝트 개요

eccsi-sakke-core는 RFC 6507, 6508 표준을 구현하는 C++ 프로젝트로, 다양한 플랫폼에서 손쉽게 빌드하고 실행할 수 있도록 CMake 프리셋을 제공합니다.  
이 프로젝트는 보안 기능을 위해 OpenSSL을 사용하며, RFC 벡터를 테스트하는 데모 프로그램을 포함하고 있습니다.

> **본 프로젝트는 ECCSI-SAKKE(https://github.com/jim-b/ECCSI-SAKKE, Copyright 2015 Jim Buller) 라이브러리를 C++로 포팅·재구조화한 것입니다.  
> 원본을 참고 및 변환하였으며, Apache License 2.0의 조건을 준수합니다.**

---

## 2. 요구 사항

- **CMake 3.21 이상** (`CMakePresets.json`에 필요). MSVC 프리셋은 **CMake 4.2 이상** 필요
- **OpenSSL** (암호화 작업을 위해 필수)

---

## 3. 테스트 환경

이 프로젝트는 아래 환경에서 빌드 및 테스트하였습니다.

- **Windows**: Visual Studio 2022, 2026 (MSVC, x64)
- **Windows**: MSYS2 MinGW-w64 (GCC 15, 16, x64)
- **Linux**: Ubuntu 24.04 (GCC 13, x64)
- **Android**: NDK r27, r30 (Clang, arm64-v8a), 실제 기기에서 RFC 테스트 벡터 검증 완료

---

## 4. 빌드 프리셋 구조

`CMakePresets.json`에는 아래와 같이 각 플랫폼과 빌드 타입(디버그/릴리즈)별 프리셋이 정의되어 있습니다.

- Windows (MSVC, MinGW)
- Linux (GCC)
- Android (NDK, arm64-v8a)
- iOS (Xcode, arm64)

> ⚠️ **참고:** Windows (MSVC, MinGW), Linux (GCC), Android (NDK arm64-v8a) 환경에서 빌드 및 테스트하였으며,
> iOS 프리셋은 참고용으로만 제공합니다.

---

## 5. 빌드/실행 방법

아래 명령어는 모든 플랫폼에서 동일하게 동작합니다.  
프리셋 이름은 각 환경과 목적에 맞게 변경하여 사용하세요.

```cmd
cmake --preset <preset-name>
cmake --build --preset <preset-name>-build
```

예를 들어 `cmake --preset windows-mingw-debug`를 실행한 뒤 `cmake --build --preset windows-mingw-debug-build`를 실행합니다.

MSVC 프리셋은 CMake 4.2 이상이 필요한 Visual Studio 2026 생성기를 사용합니다. Visual Studio 2022로 빌드하려면 첫 번째 명령에 `-G "Visual Studio 17 2022"`를 추가하세요.

---

### Linux (GCC)

Linux 프리셋은 Ninja를 사용합니다. Ubuntu에서는 빌드 도구와 OpenSSL을 먼저 설치하세요.

```bash
sudo apt install cmake ninja-build g++ libssl-dev

cmake --preset linux-gcc-debug
cmake --build --preset linux-gcc-debug-build
./build/linux/gcc/debug/test_demo
```

---

### Android (NDK)

```bash
# 구성 (ANDROID_NDK_HOME 환경변수 필요)
cmake --preset android-arm64-debug

# 빌드
cmake --build build/android/arm64/debug

# 연결된 기기에 전송 및 실행
adb push build/android/arm64/debug/test_demo /data/local/tmp/
adb shell chmod +x /data/local/tmp/test_demo
adb shell /data/local/tmp/test_demo

# logcat으로 출력 확인
adb logcat -s ECCSI-SAKKE/APP ECCSI-SAKKE/ECCSI ECCSI-SAKKE/SAKKE
```

Android용 OpenSSL 정적 라이브러리(arm64-v8a)는 `external/openssl-android-arm64-v8a/`에 배치해야 합니다.

---

## 6. OpenSSL 사용

본 프로젝트는 OpenSSL 라이브러리를 활용하여 암호화 및 보안 관련 기능을 구현합니다. 빌드 이전에, OpenSSL이 시스템에 사전 설치되어 있거나, 외부 경로인 'external/openssl' 폴더에 미리 빌드된 라이브러리가 위치해야 합니다.

현재 `external/openssl`에 있는 파일은 실제 라이브러리가 아니라 자리표시 파일입니다. CMake가 설치된 OpenSSL을 찾지 못하면 `bin`, `include`, `lib`의 내용을 실제 OpenSSL 빌드로 모두 교체해야 하며, 교체하지 않으면 빌드가 실패합니다. 설치된 OpenSSL의 위치를 지정하려면 구성 명령에 `-DOPENSSL_ROOT_DIR=<경로>`를 추가하세요.

OpenSSL 라이브러리는 [공식 웹사이트](https://www.openssl.org/)에서 다운로드 가능합니다.

---

## 7. 사용 예시

프로젝트를 빌드하고 데모 프로그램을 실행하면 RFC 문서와 비교할 수 있는 데이터를 로그로 표시합니다.
데모 실행 방법은 아래와 같으며, 실행 파일 이름은 플랫폼에 따라 다를 수 있습니다.

```cmd
test_demo.exe
```

로그 마지막에 추출한 SSV가 표시되며, 이 값은 RFC 6508 테스트 벡터와 일치해야 합니다.

- SAKKE Extract SSV: 123456789abcdef0123456789abcdef0

중간 비밀값은 기본적으로 로그에 남기지 않습니다. RFC 문서와 비교하려면 컴파일할 때 `ECCSI_SAKKE_DEBUG_SECRETS` 매크로를 정의하세요(GCC, Clang은 구성 명령에 `-DCMAKE_CXX_FLAGS=-DECCSI_SAKKE_DEBUG_SECRETS` 추가). 운영 빌드에서는 정의하지 마세요. 정의하면 아래와 같은 로그도 표시됩니다.

- extractsakke mask :  9BD4EA1E801D37E62AD2FAB0D4F5BBF7
- extractsakke SSV result: 123456789abcdef0123456789abcdef0

---

## 8. 성능

본 프로젝트는 RFC 6507/6508 준수와 읽기 쉬운 코드 구조에 중점을 두었으며, 알고리즘 최적화는 적용하지 않았습니다.
특히 SAKKE 캡슐화(SED 생성)와 SSV 추출은 페어링 연산과 타원곡선 점 곱셈을 사용하므로, 모바일 기기나 많은 메시지를 처리하는 환경에서는 성능 이슈가 발생할 수 있습니다.

위조된 페이로드라도 SSV 추출에는 페어링 연산 전체가 필요합니다. 인증되지 않은 메시지가 CPU를 소모하지 못하도록 메시지의 ECCSI 서명을 먼저 검증하시기 바랍니다.

성능 최적화는 각 사용자에게 맡깁니다. 사용 환경과 요구 사항에 맞게 최적화하시고, 변경 후에는 데모 프로그램(`test_demo`)으로 RFC 테스트 벡터 결과가 그대로인지 확인하시기 바랍니다.

---

## 9. 라이선스

이 프로젝트는 **Apache License 2.0** 하에 제공됩니다.

- 본 프로젝트는 ECCSI-SAKKE(https://github.com/jim-b/ECCSI-SAKKE, Copyright 2015 Jim Buller) 라이브러리를 C++로 포팅·파생한 것이며, Apache License 2.0의 조건을 따릅니다.
- 자세한 사항은 NOTICE, LICENSE 파일을 참고하십시오.
