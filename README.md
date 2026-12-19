# Technical Audit: Fingerprinting & Telemetry by the Shuzilm SDK in HelloTalk (`com.hellotalk`)

## Executive Summary

Dynamic analysis of **HelloTalk** (`com.hellotalk`, v6.4.60 / `versionCode: 11876`) on Android 15 reveals that the application initializes the third-party **Shuzilm** (Shumeng) SDK (`cn.shuzilm.core.*` / `libdu.so` v8.9.8) immediately upon cold launch, before any user interaction, login, or registration, and with **zero runtime permissions granted (`QVn = 0`)**. Across clean reinstalls and after clearing app data/cache on both Android and iOS, no privacy policy consent pop-up or opt-in checkbox was observed prior to or during cold launch while telemetry was already being collected and transmitted.

Within **3.7 seconds** of `Main.init()`, the SDK executes extensive native JNI device fingerprinting, enumerates user-installed applications, scans the local LAN ARP table, probes rival SDK identifiers, and transmits **6 obfuscated/encrypted HTTP POST requests** (\~16.6 KB of plaintext JSON, \~10.3 KB compressed/encrypted) to `global-auni.checktrustworthiness.com`.

Additionally, the application provides **no opt-in checkbox** for its Privacy Policy (stating at the end of its policy that users accept it merely by logging in or registering).

---

## 1. Test Environment & Methodology

* **Target App:** HelloTalk (`com.hellotalk`), version `6.4.60` (`versionCode: 11876`), `Application` class `NihaotalkApplication`
* **Target SDK:** Shuzilm (`cn.shuzilm.core.*`), native library `libdu.so` (`v8.9.8`, MD5: `5c194d8a0ab6a7381876b6770ffde77d`)
* **Environment:** Android 15 for WSA (`WSA-Next`, API 35), clean install, zero runtime permissions (`QVn = 0`)
* **Audit Method:**
  * Live Java/JNI instrumentation hooking `cn.shuzilm.core.Main` (17 methods), `DUHelper` (54 Java / 16 native methods), `cn.shuzilm.core.a`, `cn.shuzilm.core.b`, Android framework APIs, and outgoing HTTP connections.
  * Native **PLT/GOT hooking** on `libdu.so`'s `compress()` import (`libz.so`), capturing all 6 JSON payloads in plaintext immediately before compression.

---

## 2. Explicit Host App Configuration

Upon cold launch, `NihaotalkApplication` initializes the SDK and **explicitly enables all invasive collection modules** via `Main.setConfig()` before any UI or consent flow is presented:

```text
Main.init(NihaotalkApplication, <RSA SPKI public key>, false)
Main.setData("wk", "<redacted>")
Main.setConfig("imei", "1")
Main.setConfig("bluetooth", "1")
Main.setConfig("location", "1")
Main.setConfig("wifi", "1")
Main.setConfig("storage", "1")
Main.setConfig("pkglist", "1")
Main.setConfig("operation", "1")
Main.getQueryID(NihaotalkApplication, "google", "", true, Listener)
Main.getNetCode(NihaotalkApplication, Listener)
```

---

## 3. Execution Timeline

| Phase | Component / Thread | Activity |
| :--- | :--- | :--- |
| **T+0.0s** | `Main` / `DUHelper` | `Main.init()`, `setData()`, and 7 `setConfig(..., "1")` calls executed on startup. |
| **T+0.01s** | `Runtime` | Native library `libdu.so` loaded (`Runtime.loadLibrary0(du)`). |
| **T+0.35s** | `DUHelper.query[native]` | Native fingerprinting routine invoked with full config JSON. |
| **T+0.4s–1.3s** | `native-jni` | Wave 1 harvesting: `KeyStore` aliases, `MediaDrm` Widevine ID, `ANDROID_ID`, `AccessibilityManager`, `TelephonyManager`, `ConnectivityManager`, `Settings.Global/Secure` (including `oaid`/`pps_oaid`). |
| **T+1.5s** | `NATIVE-ZLIB` / `HTTP` | **POST #1** to `/a/mdna/report` (2,252 B plaintext → 1,424 B XOR+zlib; 78 keys). |
| **T+1.6s–2.0s** | `native-jni` | Wave 2 harvesting: cross-SDK IDs (Shumei, Baidu), OEM IDs, 15+ system settings, 3 hardware sensors, and targeted package probes (WeChat, Alipay, QQ, GMS, WebView). |
| **T+2.0s–2.5s** | `NATIVE-ZLIB` / `HTTP` | **POST #2–#6** to `/a/d2api/report`, `/a/dcc2/request`, `/a/dai/report`, `/a/audd/valid`, `/a/daa/report` (14,335 B plaintext → 8,991 B compressed/encrypted). |

---

## 4. Data Harvested Without Consent

### A. `/a/mdna/report` - Core Device & Filesystem Fingerprint (78 Top-Level Keys)

* **Persistent & Cross-App Identifiers:**
  * Widevine DRM `deviceUniqueId` (`6yY` via `MediaDrm.getPropertyByteArray`)
  * `Settings.Secure.ANDROID_ID` (`foO`, 1 char dropped) + checksum (`sfOo`)
  * Derived MAC / cross-app identifier (`AYk`, `P1J` via `SHA1(ANDROID_ID)`)
  * Local SDK `boot_uuid` (`dLH` in `com.hellotalk_prefs`), Linux kernel `boot_id` (`mIS`), undocumented secondary UUID (`vuS`), and Ad-ID collection metadata (`za7`)
* **Deep Hardware, Graphics & Filesystem Fingerprinting:**
  * Canvas rendering MD5 (`zvW`: 64×64 gradient + CJK/Arabic text)
  * `/system/fonts` filename list MD5 (`w91`) and system library hashes (`5Tv` `libcutils.so`, `gEd` `libc/ril`)
  * 10 system path `inode:dev` pairs (`52J`), root partition `statfs(/)` metadata (`ibF`), and nanosecond directory timestamps (`Bos`, `IAI`, `IJK`, `KyU`, `QNw`, `aFw`, `ura`)
  * RAM/storage capacity (`G8U`), boot timestamp (`UOv`), manufacturer/model/OS/locale (`R37`, `R3d`, `R41`, `SAN`, `fPV`)
* **Invasive Environment & App Probing:**
  * Enabled Accessibility Services (`yzW` via `AccessibilityManager.getEnabledAccessibilityServiceList(-1)`)
  * `PackageManager` probing of **63 third-party packages** (18 hook/virtualization apps `LAh`, 31 auto-clicker/script tools `nur`, 14 root managers `tth`)
  * Plaintext read of `/system/etc/hosts` (`YWu`)
  * Root/Magisk/Xposed (`90P`, `QgA`), VPN (`ZZA`), ADB (`c2O`, `R63`), `ro.debuggable` (`R53`), SELinux (`S6e`), TLS/Camera/Telephony hook checks (`5mZ`, `D32`, `bzt`)
* **Network & Telephony:**
  * Active IPv4/IPv6 addresses (`Zne`), DNS servers (`MCN`), interface names (`txo`), bandwidth (`8tS`, `Hsz`), and SIM/network operator MCC+MNC (`JPd`, `bf7`)

### B. Payloads #2–#6 - Uncovered via Native `compress()` Hook

Intercepting `libz.so`'s `compress()` function before encryption exposed five additional JSON payloads containing significantly more invasive data:

* **Installed User App Inventory (`/a/dai/report` → `tcc`):**
  * Exfiltrates total package count (`zdH: 56`), system package count (`1uK: 53`), and user-installed app count (`9qW: 3`).
  * For **every user-installed app**, exfiltrates its obfuscated package name (`DUv`), display label (`h6Z`), `firstInstallTime` (`Qg1`), `lastUpdateTime` (`LMi`), `versionCode` (`Zrs`), and `versionName` (`EV2`).
* **LAN Network Scanning & Hardware MAC (`/a/d2api/report` & `/a/daa/report`):**
  * **LAN ARP neighbor table (`9P6`):** Harvested via `ip neigh` / netlink, exposing other devices on the local Wi-Fi network.
  * **Plaintext MAC address (`LLS`):** Hardware MAC address transmitted unencoded.
* **Bluetooth Name, Display, Battery & System Properties (`/a/d2api/report` → `vB2` & `/a/daa/report` → `Mt4`):**
  * **Bluetooth device name (`iXj`):** Read from `Settings.Secure.bluetooth_name` (often contains a user's personal name on real devices).
  * **Display & Screen Metrics:** Display name (`Fi3`: `"0_Écran intégré;"`), resolution, and DPI (`TwQ`).
  * **Battery & CPU Telemetry:** Battery level, status, voltage, and temperature (`uCM`), plus CPU core topology (`3q2`).
  * **System Settings Profile (`2us`):** Screen brightness (`I68`), screen-off timeout (`jIO`), auto-rotation, sound effects, and accessibility flags.
  * **50+ Obfuscated `ro.*` System/Build Properties:** Keys `rG1`–`rG15` and `R1f`–`Ree`.
* **Anti-Tampering & Identity Cross-Validation (`/a/dcc2/request` & `/a/audd/valid`):**
  * Dedicated in-process Frida/Xposed injection check (`zc7`), root/hook flags, and cross-validation of `ubF` (previous Shuzilm DU ID), `ANDROID_ID`, `boot_uuid`, `boot_id`, and network interfaces.
* **Second-Wave Native JNI Scraping (Observed in Logcat):**
  * **Rival SDK IDs (`Settings.System`):** `com.shumei.deviceid`, `com.baidu.deviceid`, `bd_setting_i`, `mqBRboGZkQPcAkyk`, `dxCRMxhQkdGePGnp`, `dxCRMxhQDPkdGePG`, `duscid`, `ZHVzY2Lk`.
  * **OEM IDs (`Settings.Global`):** `mi_health_id`, `op_security_uuid`, `device_serial`, `pps_oaid`, `oaid`.
  * **Hardware Sensors (`SensorManager.getSensorList`):** Types `1` (Accelerometer), `2` (Magnetic Field), and `4` (Gyroscope).
  * **Targeted App Probes (`PackageManager.getPackageInfo`):** `com.tencent.mm` (WeChat), `com.eg.android.AlipayGphone` (Alipay), `com.tencent.mobileqq` (QQ), `com.google.android.gms`, `com.google.android.webview`.

---

## 5. Network Endpoints & Indicators

All 6 requests target `https://global-auni.checktrustworthiness.com`:

| \# | Endpoint | Plaintext Size | Wire Size | Encoding | Primary Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `/a/mdna/report?v=8.7&t=m&...` | 2,252 B | 1,424 B | XOR + zlib | Core device/filesystem fingerprint & IDs (78 keys) |
| 2 | `/a/d2api/report?v=8.7&t=a&e=2&...` | 5,775 B | 3,674 B | zlib + custom (`e=2`) | Deep hardware/OS profile (`vB2`), `ro.*` props, battery, display, MAC (`LLS`), LAN ARP (`9P6`), Bluetooth name (`iXj`) |
| 3 | `/a/dcc2/request?v=2.0&c=1&e=1&...` | 930 B | 595 B | zlib + custom (`e=1`) | Anti-tampering & risk checks (`zc7` Frida/Xposed, root, hooks, hosts, accessibility) |
| 4 | `/a/dai/report?v=2.2&c=1&e=1&...` | 834 B | 479 B | zlib + custom (`e=1`) | **Installed app inventory** (`tcc` - counts + metadata for each user app) |
| 5 | `/a/audd/valid?v=1.0&t=uid1&...` | 989 B | 600 B | zlib + custom | Identity & network cross-validation (`ubF`, `ANDROID_ID`, `boot_uuid`, IPs/DNS) |
| 6 | `/a/daa/report?v=1.1&c=1&e=1&...` | 5,807 B | 3,643 B | zlib + custom (`e=1`) | Consolidated master report (`Mt4`/`vB2` + Widevine DRM `6yY` + LAN ARP `9P6`) |

### Code & Binary Signatures

* **Java Package:** `cn.shuzilm.core.` (`Main`, `DUHelper`, `a`, `b`)
* **Native Library:** `libdu.so` (v8.9.8, MD5: `5c194d8a0ab6a7381876b6770ffde77d`)
* **Domain:** `global-auni.checktrustworthiness.com`

---

## 6. Complete `/a/mdna/report` Key/Value Table (78 Top-Level Keys)

Values below are from the intercepted `/a/mdna/report` payload (`P=143` derived from `2cO=1797453105.641288143`).

| Category | Key | Description | Source / API | Value (Decoded if Obfuscated) |
| :--- | :--- | :--- | :--- | :--- |
| **Identity** | `6yY` | Widevine DRM `deviceUniqueId` | `MediaDrm.getPropertyByteArray(deviceUniqueId)` | `48491f5b19a59cc483d4b5b8eecb7747771d56caefb12ebc7c0956c4cb518781` |
| **Identity** | `AYk` | Derived MAC from `ANDROID_ID` | `SHA1(ANDROID_ID)` | `DBEA4A:1FA1A4:BB1608` |
| **Identity** | `K5f` | Per-report request ID | `MD5(reportTime+pid+rand+tid)` | `05A86E6AD3546066061D1045569F3F73` |
| **Identity** | `P1J` | Derived MAC / cross-app `o_a` | `SHA1(ANDROID_ID)` or server `o_a` | `DBEA4A:1FA1A4:BB1608` |
| **Identity** | `dLH` | `boot_uuid` (SDK install UUID) | `<pkg>_prefs` `boot_uuid` | `a9a29c57-1b1c-47f8-9b86-ee33d164d55b` |
| **Identity** | `foO` | `ANDROID_ID` (1 char dropped) | `Settings.Secure.ANDROID_ID` | `2124c3e5950441b` |
| **Identity** | `mIS` | Kernel `boot_id` | `/proc/sys/kernel/random/boot_id` | `e95f1ada-3801-4c59-a455-72adc31c805f` |
| **Identity** | `sfOo` | `ANDROID_ID` checksum | `MD5(charSum + P/10)[:7]` | `89FCD07` |
| **Identity** | `vuS` | Secondary UUID | Encoded UUID (undocumented source) | `d30ac4d3-8e79-4fcf-ba75-e2ef1f7ed236` |
| **Identity** | `za7` | Ad-ID collection timestamp & hash | Java ad-ID collector metadata | `1_1797453104_E2F2D2E0F6F791B7F594AAE735AE364E` |
| **Device** | `DUv` | Host app package name | `Context.getPackageName()` | `com.hellotalk` |
| **Device** | `EV2` | Host app `versionName` | `PackageInfo.versionName` | `6.4.60` |
| **Device** | `G8U` | Memory & `/data` storage (object) | `/proc/meminfo` & `statfs(/data)` | `H4S`: `122.991669,116.277397` GiB; `MYA`: `6122468,889816` kB |
| **Device** | `LMi` | Host app `lastUpdateTime` | `PackageInfo.lastUpdateTime` | `1797340442009` |
| **Device** | `QVn` | Host app runtime permissions bitmap | Location / Wi-Fi / Phone permissions | `0` |
| **Device** | `Qg1` | Host app `firstInstallTime` | `PackageInfo.firstInstallTime` | `1797340442009` |
| **Device** | `R37` | Device manufacturer | `Build.MANUFACTURER` | `WSA-Next` |
| **Device** | `R3d` | Device model | `Build.MODEL` | `Android 15 for WSA (Google)` |
| **Device** | `R41` | Android OS version | `Build.VERSION.RELEASE` | `15` |
| **Device** | `SAN` | Android SDK API level | `Build.VERSION.SDK_INT` | `35` |
| **Device** | `UOv` | Device boot timestamp | `CLOCK_REALTIME - CLOCK_BOOTTIME` | `1797452775.229420970` |
| **Device** | `Zrs` | Host app `versionCode` | `PackageInfo.versionCode` | `11876` |
| **Device** | `fPV` | Locale (country, language) | `Locale.getDefault()` | `FR,fr` |
| **Device** | `h6Z` | Host app display name | `PackageManager.getApplicationLabel()` | `HelloTalk` |
| **Device** | `zvW` | Canvas fingerprint MD5 | 64×64 gradient + CJK/Arabic text render | `280ab5f2099ee7cb147cedab60cd04d7` |
| **Network** | `7S2` | All networks (interfaces, IPs, DNS) | `ConnectivityManager.getAllNetworks()` | `eth0`, `[<redacted_ipv6>, <redacted_ipv4>]`, `[/<redacted_ipv4>]` |
| **Network** | `J7w` | Mobile data enabled flag | `TelephonyManager.isDataEnabled()` | `0` |
| **Network** | `iYB` | Active network details (object) | `ConnectivityManager` + `LinkProperties` | `eth0`, `100000` kbps down/up, transport `0000000010`, IPs & DNS |
| **Network** | `zpA` | Active network type name | `NetworkInfo.getTypeName()` | `WIFI` |
| **Telephony** | `4VP` | SIM state | `TelephonyManager.getSimState()` | `0` |
| **Telephony** | `JPd` | SIM operator MCC+MNC | `TelephonyManager.getSimOperator()` | `20810` |
| **Telephony** | `bf7` | Network operator MCC+MNC | `TelephonyManager.getNetworkOperator()` | `20810` |
| **Environment** | `0KQ` | Empty-chain `TrustManager` check | Default `TrustManager` probe | `0` |
| **Environment** | `5mZ` | TLS pinning / `TrustManager` hook check | 11 SSL/`TrustManager` method checks | `0` |
| **Environment** | `90P` | Magisk / Xposed framework detected | `access()` 28 paths + `/proc/mounts` | `10` |
| **Environment** | `Chh` | Virtual camera (`DCIM/Camera1`) | `DCIM/Camera1` probe | `0` |
| **Environment** | `D32` | Camera API hook detection | Camera preview method inspection | `4` |
| **Environment** | `LAh` | Hook / virtualization apps bitmap | `PackageManager` probe (18 hook pkgs) | `00000000` |
| **Environment** | `PV8` | Stay awake while plugged in | `Settings.Global.stay_on_while_plugged_in` | `0` |
| **Environment** | `QgA` | `su` binary detected | `stat()` \~40 `su` paths + `which su` | `1` |
| **Environment** | `R53` | `ro.debuggable` property | System property `ro.debuggable` | `1` |
| **Environment** | `R63` | `adbd` service state | System property `init.svc.adbd` | `running` |
| **Environment** | `S6e` | SELinux enforcing status | `/sys/fs/selinux/enforce` | `1` |
| **Environment** | `Xl9` | Virtual camera (process/maps) | `/proc/self/maps` virtualcam check | `0000` |
| **Environment** | `YWu` | Hosts file contents | `/system/etc/hosts` (plaintext, ≤511 B) | `127.0.0.1+localhost;::1+ip6-localhost;` |
| **Environment** | `ZZA` | VPN interface detected | `access(/sys/class/net/tun0\|ppp0\|tap0)` | `0` |
| **Environment** | `bzt` | Telephony API hook detection | `TelephonyManager` method inspection | `0000` |
| **Environment** | `c2O` | ADB enabled setting | `Settings.Global.adb_enabled` | `0` |
| **Environment** | `iZS` | Debugger `TracerPid` | `/proc/self/status` `TracerPid` | `0` |
| **Environment** | `nur` | Auto-clicker / script tools detected | `PackageManager` probe (31 pkgs) | `0` |
| **Environment** | `qH9` | Sandbox parent-dir `opendir` check | `opendir(<dataDir>/..)` | `0` |
| **Environment** | `tth` | Root manager apps detected | `PackageManager` probe (14 root pkgs) | `0` |
| **Environment** | `wlM` | `USB_STATE` sticky broadcast | `Intent.ACTION_USB_STATE` | `0` |
| **Environment** | `yzW` | Enabled Accessibility Services | `AccessibilityManager.getEnabledAccessibilityServiceList(-1)` | `com.microsoft.windows.userapp,` |
| **Filesystem** | `52J` | 10 system path `inode:dev` pairs | `lstat(/sdcard, /system/lib, ...)` | `48:2048,3:52,471:52,217:2048,1539:24,329:2064,10:28,0:0,81923:83,3484:2048` |
| **Filesystem** | `5Tv` | 64-bit `libcutils.so` MD5 | `MD5(/system/lib64/libcutils.so)` | `55c8142c03fa1567687c65dd34d7b303` |
| **Filesystem** | `Bos` | Directory timestamps (ns) | `stat()` system/storage dirs | `1795813177.298226208,1795813177.298226208` |
| **Filesystem** | `IAI` | Directory timestamps (ns) | `stat()` system/storage dirs | `1795813177.9999515,1795813177.9999515` |
| **Filesystem** | `IJK` | Directory timestamps (ns) | `stat()` system/storage dirs | `1795813172.300770695,1796516708.229999580` |
| **Filesystem** | `KyU` | Host `shared_prefs` dir `atime` (ns) | `stat(<dataDir>/shared_prefs)` | `1797453103.449996697` |
| **Filesystem** | `QNw` | Directory timestamps (ns) | `stat()` system/storage dirs | `1795875497.429884138,1795875497.429884138` |
| **Filesystem** | `aFw` | Directory timestamps (ns) | `stat()` system/storage dirs | `1795813138.999104805,1797453105.389996677` |
| **Filesystem** | `gEd` | 32-bit `libc`/`ril` `.so` MD5 | `MD5(libreference-ril.so or libc.so)` | `d3bbba9507e74608dfecba29862ae69f` |
| **Filesystem** | `ibF` | Root partition `fsid`/blocks/inodes | `statfs(/)` | `a1d1206335030bb8-266077-3600` |
| **Filesystem** | `ura` | Directory timestamps (ns) | `stat()` system/storage dirs | `1795813172.300770695,1796516708.229999580` |
| **Filesystem** | `w91` | `/system/fonts` filename list MD5 | `readdir(/system/fonts)` | `3D1BAD291C32D14B5C6E38EF79904676` |
| **SDK** | `2cO` | Report timestamp (also sets key `P`) | `clock_gettime(CLOCK_REALTIME)` | `1797453105.641288143` |
| **SDK** | `3mS` | Shuzilm SDK version | Embedded `libdu.so` version | `v8.9.8` |
| **SDK** | `AAA` | Protocol version A | Constant `v1.0` | `v1.0` |
| **SDK** | `B3k` | Payload build duration (ms) | Elapsed ms building `mdna` | `1005` |
| **SDK** | `BBB` | Protocol version B | Constant `v1.0` | `v1.0` |
| **SDK** | `Db2` | Protocol constant | Constant `2` | `2` |
| **SDK** | `GVp` | App distribution channel | `Main.getQueryID()` channel | `google` |
| **SDK** | `HAG` | Host RSA SPKI public key | `Main.init()` `apiKey` (v8.9.8 RSA) | `MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALBAQMsVZ3b9EEmZOs2/BOstNkUE7cvMZcxlRxmBSapAU5pj4c2oO1oNsvLwV/wwh96/VLsqcbevut5ldIwG5bkCAwEAAQ==` |
| **SDK** | `cHo` | Protocol constant | Constant `0` | `0` |
| **SDK** | `fxb` | Local-hour obfuscated counter | `100000 + hour*20 + rand` | `100424` |
| **SDK** | `msg` | Host custom data JSON | `Main.setData()` `customJob` | `{"wk":"<redacted>","custom":""}` |
| **SDK** | `ne8` | `libdu.so` binary MD5 | MD5 of loaded `libdu.so` | `5c194d8a0ab6a7381876b6770ffde77d` |

---

## 7. Reconstructed `/a/mdna/report` JSON Payload

Below is the exact JSON payload after XOR + zlib decompression (before field-level string deobfuscation), captured from `POST https://global-auni.checktrustworthiness.com/a/mdna/report?v=8.7&t=m&...`:

```json
{
  "DUv": "com.hellotalk",
  "Qg1": 1797340442009,
  "LMi": 1797340442009,
  "Zrs": 11876,
  "EV2": "6.4.60",
  "SAN": 35,
  "h6Z": "HelloTalk",
  "R41": "15",
  "R53": "1",
  "R63": "running",
  "QgA": 1,
  "qH9": "0",
  "iZS": 0,
  "ZZA": 0,
  "S6e": 1,
  "90P": "\\]",
  "YWu": "127.0.0.1+localhost;::1+ip6-localhost;",
  "bzt": "0000",
  "5mZ": 0,
  "0KQ": 0,
  "Chh": 0,
  "Xl9": "0000",
  "D32": 4,
  "LAh": "\\\\\\\\\\\\\\\\",
  "wlM": 0,
  "nur": 0,
  "tth": 0,
  "c2O": "0",
  "PV8": "0",
  "yzW": "X0=<=:.Z?:26@0B?Z<@@D<<31A;Z6D",
  "AYk": "DBEA4A:1FA1A4:BB1608",
  "P1J": "DBEA4A:1FA1A4:BB1608",
  "R37": "WSA-Next",
  "R3d": "Android 15 for WSA (Google)",
  "AAA": "v1.0",
  "BBB": "v1.0",
  "3mS": "v8.9.8",
  "2cO": "1797453105.641288143",
  "K5f": "05A86E6AD3546066061D1045569F3F73",
  "GVp": "google",
  "iYB": {
    "txo": "\\25A",
    "Zne": "<redacted_ip>",
    "MCN": "<redacted_ip>",
    "AWo": "\\\\]\\\\\\\\\\\\\\",
    "8tS": 100000,
    "Hsz": 100000
  },
  "7S2": {
    "0": {
      "txo": "\\25A",
      "Zne": "<redacted_ip>",
      "MCN": "<redacted_ip>"
    }
  },
  "ne8": "5c194d8a0ab6a7381876b6770ffde77d",
  "mIS": "32ae\\ad30]]._10.1Y._^dc\\Y]aYa``0.aYe",
  "sfOo": "89FCD07",
  "foO": "/^]]`^``\\0a_e2a",
  "w91": "3D1BAD291C32D14B5C6E38EF79904676",
  "G8U": {
    "MYA": "bb]]d^e^d`dbXd",
    "H4S": "c]e^_^cZce^eZ]bb]b]eX"
  },
  "zvW": "c^1d`\\\\.1/0a\\3b^/\\.e1e2202cc`0]/",
  "gEd": "d3bbba9507e74608dfecba29862ae69f",
  "5Tv": "_a\\a_0/dc]1``^_01\\1_a3b.0]cadbbc",
  "52J": "d``d\\f^^f\\``dd`X__Xf_ad^fX_`^ce]]fdaX^\\Xf^\\]Xcdf^^f\\\\`]dXX`]ba\\_^effe^^`_X",
  "Bos": "d]\\c^eba^d^]d_e]^cZccZc^]e_d]^d^abe^c\\]dX",
  "IJK": "\\]dcaeeaede]e_^]^cZ^dZ\\_c\\b\\]cacb\\ebce]aX",
  "ura": "\\]dcaeeaede]e_^]^cZ^dZ\\_c\\b\\]cacb\\ebce]aX",
  "ibF": "\\.\\]b1_]Y^c\\cb\\_b_ba^\\Y_d\\//",
  "QNw": "d]_c]e`adddcea^``eZccZe``^aecddda`e]c_]dX",
  "IAI": "a]]caeeaede]e_Z]cccc]Z_e]edeaeeac]]aX",
  "aFw": "c]ccbebaede]e_d]__ZdaZ\\e]e_ea]`\\c`edc\\]aX",
  "KyU": "c]ecbebce`eae_`]`\\Z_",
  "6yY": "48491f5b19a59cc483d4b5b8eecb7747771d56caefb12ebc7c0956c4cb518781",
  "UOv": "\\]ccee\\c^``ae^^c^cZa",
  "JPd": "20810",
  "J7w": 0,
  "zpA": "WIFI",
  "bf7": "20810",
  "fPV": "FR,fr",
  "Db2": 2,
  "QVn": 0,
  "msg": {
    "wk": "<redacted>",
    "custom": ""
  },
  "dLH": "/.aea.1^`eb0]a1c_Y_]2/2]Y0bYd`/ce3Yd",
  "4VP": 0,
  "vuS": "b1__^\\1.20c`31]_3Y2d^22cYeaYc`.3/0Y3",
  "za7": "1_1797453104_E2F2D2E0F6F791B7F594AAE735AE364E",
  "HAG": "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALBAQMsVZ3b9EEmZOs2/BOstNkUE7cvMZcxlRxmBSapAU5pj4c2oO1oNsvLwV/wwh96/VLsqcbevut5ldIwG5bkCAwEAAQ==",
  "fxb": 100424,
  "B3k": 1005,
  "cHo": 0
}
```

---
## 8. Key/Value Tables for Payloads #2–#6 (Decoded with `P = 979`)

Values below were decoded using the payload's `2cO` key (`1797678714.709509979` → `P = 979`). Sensitive local network identifiers (`9P6`, `LLS`) are redacted for publication.

### 8.1 Newly Uncovered Fields in `/a/d2api/report` (#2) & `/a/daa/report` (#6)

| Category | Key | Description | Source / API | Decoded Value (`P = 979`) |
| :--- | :--- | :--- | :--- | :--- |
| **Network** | `9P6` | LAN ARP neighbor table | `ip neigh` / netlink | `<redacted_ip>,<redacted_mac>;` |
| **Network** | `LLS` | Hardware MAC address | Plaintext MAC probe | `<redacted_mac>` |
| **Network** | `9N2` | Network stats / counters | System network counters | `0,0` |
| **Network** | `Bn2` | Traffic bytes (Rx, Tx) | `/proc/net/xt_qtaguid` / `TrafficStats` | `3264938,642222` |
| **Device / User** | `iXj` | Bluetooth device name | `Settings.Secure.bluetooth_name` | `Pixel 8` |
| **Device / User** | `z4m` | Enabled Accessibility Services | `Settings.Secure.enabled_accessibility_services` | `com.microsoft.windows.userapp/com.microsoft.windows.input.InputAccessibilityService` |
| **Device / User** | `zUN` | Default Input Method (IME) | `Settings.Secure.default_input_method` | `com.microsoft.windows.userapp/com.microsoft.windows.input.MicrosoftInputMethod` |
| **Device / User** | `5Nc` | Default Home Launcher | `PackageManager.resolveActivity(HOME)` | `com.microsoft.windows.homeapp.launcher` |
| **Device / User** | `IHa` | WebView User-Agent | `WebSettings.getDefaultUserAgent()` | `Mozilla/5.0 (Linux; Android 15; Android 15 for WSA (Google) Build/BP1A.250505.005.D1; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/159.0.8154.107 Safari/537.36` |
| **Device / User** | `I68` | Screen brightness | `Settings.System.screen_brightness` | `102` |
| **Device / User** | `2us` | System settings profile (object) | `Settings.System` / `Global` / `Secure` | `screen_off_timeout` (`jIO`): `15000`, `auto_time`: `1`, `accelerometer_rotation`: `1`, `accessibility_enabled`: `1`, `screen_brightness_mode`: `0`, `sound_effects_enabled`: `0` |
| **Hardware** | `Fi3` | Display name | `DisplayManager` | `0_Écran intégré;` |
| **Hardware** | `TwQ` | Screen metrics (object) | `DisplayMetrics` | `1000×536`, `160 dpi`, density `1`, scale `100` |
| **Hardware** | `uCM` | Battery telemetry (object) | `ACTION_BATTERY_CHANGED` | Level `100%` (`LzC`/`nF5`), `3600 mV` (`fgm`), `35.0°C` (`YXM`), status `5` (`pnb`) |
| **Hardware** | `3q2` | CPU core topology (object) | `/sys/devices/system/cpu/present` | `0-11` (`IPV`), `I1g`: `1` |
| **Hardware** | `8ET` | GNSS / GPS hardware provider | Location / GNSS probe | `Virtual GNSS` |
| **System / OS** | `kYm` | Kernel `uname` string | `uname -a` | `Linux localhost 6.18.64.1+ #11 SMP PREEMPT_DYNAMIC Fri Dec 11 14:55:50 CET 2026 x86_64 Toybox` |
| **System / OS** | `JEw` | Process UID / GID / groups | `id` command | `uid=10128(u0_a128) gid=10128(u0_a128) groups=10128(u0_a128),3003(inet),9997(everybody),20128(u0_a128_cache),50128(all_a128) con` |
| **System / OS** | `9lc` | Process cgroups | `/proc/self/cgroup` | `4:memory:/ 3:cpuset:/top-app 2:cpu:/top-app 1:blkio:/ 0::/uid_10128/pid_9829` |
| **System / OS** | `Pxm` | Local system date/time | Local clock | `Sat Dec 19 12:11:55 CET 2026` |
| **System / OS** | `R55` | System timezone | `persist.sys.timezone` | `Europe/Paris` |
| **System / OS** | `rG1`–`rG12` | Java `Build.*` properties (15 keys) | `android.os.Build` | `shiba` / `zuma` / `Pixel 8` / `Google` / `google/shiba/shiba:15/BP1A.250505.005/13277524:user/release-keys` |
| **System / OS** | `R1f`–`Ree` | Native `ro.*` system properties (35+ keys) | `__system_property_get()` | `WSA-Next`, `wsa_x86_64`, `Android/wsa_x86_64_gapps/wsa_x86_64:15/BP1A.250505.005.D1/202612172138:userdebug/dev-keys`, ABI `x86_64,arm64-v8a,x86,armeabi-v7a,armeabi`, `WNY`: `emulation` |
| **System / OS** | `Kvr` | Baseband / radio version | `gsm.version.baseband` | `g5300q-250110-250317-B-13224810` |
| **System / OS** | `Rd` | RIL implementation | `gsm.version.ril-impl` | `android reference-ril 1.0` |
| **App / Integrity** | `Cl5` | Host APK path | `ApplicationInfo.sourceDir` | `/data/app/~~.../com.hellotalk-.../base.apk` |
| **App / Integrity** | `IJs` | SDK local data directory | `<dataDir>/app_DUHOME` | `/data/user/0/com.hellotalk/app_DUHOME` |
| **App / Integrity** | `T2t` | Installer package name | `PackageManager.getInstallerPackageName()` | `com.android.vending` |
| **App / Integrity** | `SAu` | APK signing certificate DN | `PackageInfo.signatures` | `CN=wlh, OU=jy, O=jy, L=shenzhen, ST=guangdong, C=CN` |
| **App / Integrity** | `tbL` | APK signing certificate MD5 | `MD5(signature)` | `92531D58C13F2CB78CA265CF9FCD27FE` |
| **App / Integrity** | `OW2` | Shell / process check | `sh` / `ps` / `grep` probe | `sh,ps,grep,10128` |
| **Identity** | `ubF` / `pr2` | Cached Shuzilm DU ID | `<pkg>_prefs` `n_a` | `DU00000000000000000000000000000000AUDIT` |
| **Identity** | `ED2` | Per-report UUID | Generated UUID | `8ad56f64-e939-4b6a-bbef-3b5ae6e2bd7d` |

---

### 8.2 Installed App Inventory in `/a/dai/report` (#4 — `tcc` Object)

Summary counters: **`zdH` = `56`** (total packages), **`1uK` = `53`** (system packages), **`9qW` = `3`** (user-installed apps).

| Index | Decoded Package (`DUv`) | `versionName` (`EV2`) | `versionCode` (`Zrs`) | `firstInstallTime` (`Qg1`) | `lastUpdateTime` (`LMi`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0` | `com.topjohnwu.magisk` | `31.1` | `31100` | `1796334622664` | `1796334622664` |
| `1` | `com.hellotalk` | `6.4.60` | `11876` | `1797340442009` | `1797592857262` |
| `2` | `com.linkup.linkup` | `1.0.0` | `2001` | `1797014997631` | `1797014997631` |

---

### 8.3 Anti-Tampering & Cross-Validation Fields in `/a/dcc2/request` (#3) & `/a/audd/valid` (#5)

| Endpoint | Key | Description | Decoded Value (`P = 979`) |
| :--- | :--- | :--- | :--- |
| `/a/dcc2/request` | `zc7` | In-process injection check (Xposed / Frida via `/proc/self/maps`, `fd`, `task`) | `0000` |
| `/a/dcc2/request` | `VIB` | Risk / environment score pair | `2,0` |
| `/a/dcc2/request` | `Huk` / `TnE` / `t7Q` | Risk / probe flags | `2` / `13` / `1` |
| `/a/audd/valid` | `qdK` | System uptime / monotonic timestamp (ms) | `657929735706` |
| `/a/audd/valid` | `QQW` / `d3a` | Validation flags | `1` / `0` |

---

## 9. Reconstructed JSON Payloads (#2–#6)

All five payloads below were captured in plaintext at the entry of `libz.so!compress()` immediately prior to custom encryption (`e=1` / `e=2`).

### Payload #2: `/a/d2api/report` (5,775 B plaintext → 3,674 B encrypted)

```json
{
  "nAt": "2",
  "ubF": "DU00000000000000000000000000000000AUDIT",
  "pr2": "DU00000000000000000000000000000000AUDIT",
  "AYk": "EA2132:1E5584:067B6D",
  "P1J": "EA2132:1E5584:067B6D",
  "DUv": "com.hellotalk",
  "Qg1": 1797340442009,
  "LMi": 1797592857262,
  "Zrs": 11876,
  "EV2": "6.4.60",
  "SAN": 35,
  "h6Z": "HelloTalk",
  "K5f": "ABA5E5346F76E5442B1B6B35D77E9EBB",
  "3mS": "v8.9.8",
  "AAA": "v1.0",
  "BBB": "v1.0",
  "HAG": "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALBAQMsVZ3b9EEmZOs2/BOstNkUE7cvMZcxlRxmBSapAU5pj4c2oO1oNsvLwV/wwh96/VLsqcbevut5ldIwG5bkCAwEAAQ==",
  "GVp": "google",
  "msg": {
    "wk": "<redacted>",
    "custom": ""
  },
  "MaO": "0",
  "dLH": "|NNGyI||NMLJIzOMNDHNKN{ODyyDNKxMyIDN",
  "y5W": "1",
  "eBI": "5",
  "vB2": {
    "rG1": "x2%-",
    "rG2": "K*L!K(KzL-G*J*H|D&H,EDLH",
    "rG3": "xxO*.%DMK",
    "rG5": "x+y !",
    "rG6": "LYGgGHEXLEGILLG",
    "rG7": "+~1'|'#~D$||+Fx+| $!|y*xFF*+| +!-yQxKQIHLLNFNYIgJHHXFELIGLGGELLG",
    "rG8": "x+y !",
    "rG9": "%*'DzGEH|E$(~*'''{~E",
    "rGa": "LYGgGHEXLEGILLG",
    "rGb": "|^$'~'",
    "rGc": "Og7!$0|",
    "rGd": "x+y !",
    "rGe": "+*1||$#|Dx|+",
    "rGf": "*/x|%+",
    "rG10": "*-|+",
    "rG11": "|~$'~'",
    "rG12": "&-/&'#&",
    "rG13": "&-/&'#&",
    "rG14": "&-/&'#&",
    "rG15": "&-/&'#&",
    "Kvr": "G~HLOJKGIGI)JDHIDLYGDHNHHGJDGIL",
    "fKe": "Cx!*y%xM|K%D*.xOCxxCNx.*D%!|yx",
    "Rd": "GxE&H{7*$'!!*{D7|*z|&}||*",
    "R1f": "+//!'{",
    "R23": ",{$|-}x",
    "R24": "IHJNLPJNKL",
    "R25": "MkI G-I77[k|\\zZ77HINL7QIOIJQ",
    "R26": "+/1+|x#vD0.O|M{v7MOKJvH~IxN(H(I+HDM-I+G|I*7{H|[yE-L~G7GHELL7GYLgGHLXIE",
    "R27": "+/1+|x#vD0.O|M{v7MOKJvH~IxN(H(I+HDM-I+G|I*7{H|[yE-L~G7GHELL7GYLgGHLXIE",
    "R28": "+X1&|{#*D'.!|{{FF/~+-xyv|0{O*M|v+M-KQvO~JxH(I(N+HFI/H+MxIvG0IOFMHv[MEKLQGHGLEFLYGgLHGXLEI",
    "R2a": "KkH",
    "R2b": "HY[gEHLXGEGIELLGGL",
    "R2c": "~--+y||*{",
    "R2f": "OHGPMM",
    "R30": "+//!'{",
    "R31": "{X!&'{*",
    "R33": "K0MOvM",
    "R34": "LJ",
    "R37": ",n0j|XeD",
    "R38": "H",
    "R3a": "&l/&'#&",
    "R3d": "@X|&${~*'''!^{?77HXLj7n}7'*",
    "R41": "LH",
    "R44": "K/M+vxMvO0",
    "R47": "H",
    "R4a": "&-/&'#&",
    "R4f": "H",
    "R53": "H",
    "R55": "+\\!-**x'g(F|",
    "R63": "~*&-!&&",
    "R64": "K/M!v&M{O'0/v+",
    "R9d": "|,-*",
    "Ra1": "!0yOxM|v%M*KxCCxx*N%.MDK!Dy.xO|x%C*0xOCM",
    "Ra2": "GJ",
    "Rab": "~X~$'xE*z%!v+Z+$x",
    "Rad": "~/-+yx|v{0*O|M+v-MDK+v(~(x",
    "Rb0": "ci\\",
    "Rb3": "yx{",
    "Rd0": "+n/!'&{",
    "Ree": "&~|*|",
    "WNY": "&|'%!-,$x",
    "9N2": "GGC",
    "Bn2": "IJIIIMIKKPMJCO",
    "JYD": 0,
    "7S2": {
      "0": {
        "txo": "G| ,",
        "Zne": "<redacted_ip>",
        "MCN": "<redacted_ip>"
      }
    },
    "iYB": {
      "txo": "G| ,",
      "Zne": "<redacted_ip>",
      "MCN": "<redacted_ip>",
      "AWo": "GGHGGGGGGG",
      "8tS": 100000,
      "Hsz": 100000
    },
    "z4e": 3,
    "zpA": "WIFI",
    "QQW": 1,
    "2Lp": 0,
    "0qI": 0,
    "9P6": "RHxN}IQEIH{NQEIHIHQI{ELHQCLGHGQ",
    "mIS": "My{PzPyOM}}L{MHMMDI{y|OJD{KDIKL|xGDx",
    "sfOo": "0A0A0C8",
    "foO": "ILyH{ML{|xPxJ}L",
    "4VP": 0,
    "bf7": "20815",
    "JPd": "20815",
    "J7w": 0,
    "NoH": 1,
    "sJN": 1,
    "I68": 102,
    "iXj": "Pixel 8",
    "z4m": "|zz'!%.E*%|!jz1*,'!+$'!}y,!E+/+!|&z{z'X/,+-E(-&+`|E*,x-(((&F!zE'+%/E'%{!&z!*/'E+,'}",
    "zUN": "{z'' %,E|%d!,z-*('&+`',}},'E+/'!*&z{!'d/E+,E--(+&|!*Ex+(/('F{z&'!%/EE%,!}z'*+'",
    "IHa": "MdJ'E2N!J$L$Fx!F*LxE}Gx7j?7cN!G&H-E0KRL7HXO&E{G*E'P!L{H7FH|L%R'7*X &Z{7*G'E!K{F7&H'L!7+}*'|*m77n@j'X#7z?|^^'7'|~#$!|$@77CYc-d!k$_{bF?Y7gMHJXEENIJLLGFL,G!LbEyG|GnL|E$[(H(RX77/@.",
    "8ET": "jmj!e*^,7-$x",
    "2us": {
      "0JF": "1",
      "TkG": "0",
      "9hx": "1",
      "DHU": "1",
      "WJr": "0",
      "EIS": "0",
      "jIO": "15000",
      "7Gf": "1"
    },
    "c2O": "0",
    "PV8": "0",
    "QVn": 0,
    "9pz": "883kf",
    "TwQ": {
      "1Lx": 1000,
      "NlZ": 536,
      "NZE": 160,
      "zm4": 160,
      "AJd": 1,
      "XrZ": 100
    },
    "Fi3": "0_Écran intégré;",
    "oJI": {},
    "uCM": {
      "pnb": 5,
      "I2Y": 1,
      "LzC": 100,
      "nF5": 100,
      "fgm": 3600,
      "YXM": 350
    },
    "XH7": 7,
    "vv1": 2,
    "NAB": 1,
    "sCc": 1,
    "fPV": "FR,fr",
    "3q2": {
      "I1g": "1",
      "IPV": "0-11"
    },
    "QgA": 1,
    "ED2": "{ONx{{yLIM|}MM|KxDL|yPJJDP}D|KyyyMDx",
    "kYm": "0c'!y&1-'0k77$K'MzvxM$O 0'7+M,I7GMIE7HkO\\EZM7KGELHQBL7L:QHKHH77jHdHg77zg|i[\\7\\!d*g]k7vZ[`pdeX",
    "LLS": "<redacted_mac>",
    "JEw": "&-'!z{7T@HOGIHHIxOv?$-$Gxv?xOHIIHOG@L7C~@!|{ TzHxGzHvIOOI?H-xGvvGx-H?IOOI@H7G~I*C'@-1({+'TyH1G*H|I.O|??-NGPvPxPHCI@O,@|C&J!G?GJ",
    "iZS": 0,
    "XQp": 9829,
    "84j": 228,
    "UOv": "PHMNGPGNOMLNPOJGILEO",
    "WSZ": 0,
    "qdK": "657365863121",
    "2cO": "1797678714.709509979",
    "Pxm": "MjIxG,I77[k|\\zZ77HLPL7QHHIHQ",
    "anY": "15140",
    "OW2": "O+I HCG(H+CC(~|*",
    "S6e": 1,
    "zc7": "0000",
    "75Z": 0,
    "oq1": 0,
    "Huk": 2,
    "TnE": 13,
    "90P": "GH",
    "YWu": "127.0.0.1+localhost;::1+ip6-localhost;",
    "bzt": "0000",
    "5mZ": 0,
    "0KQ": 0,
    "Chh": 0,
    "Xl9": "0000",
    "D32": 4,
    "LAh": "GGGGGGGG",
    "wlM": 0,
    "nur": 0,
    "tth": 0,
    "t7Q": 1,
    "cfx": 0,
    "5y9": 0,
    "VIB": "GIC",
    "cmP": 144713649,
    "ne8": "5c194d8a0ab6a7381876b6770ffde77d",
    "Cl5": "#F({xxE,|x+Fxxy(F(TFT6X6,kio&H^Y0Jl}$^'(p\\~+pp{qmYXk~dng]G~dOJ*n1NDX#T$TxF,z''$%$E| ",
    "xRD": "237775,0,570509,123,363891,23,551401,41,585142,2,",
    "B1q": 3237,
    "pT4": "B74BA1D6EC43FDA4175CA50698B6D0EE",
    "eTk": 0,
    "SAu": "eZZeTTZ/7$C ~C&7'f{l~T&\"x1-C~7TfkTj\"71CC&7|c T2+& |",
    "T2t": "~z&'!%{E&x|&.{E*{'!",
    "fxb": 100243,
    "tbL": "\\P]INLIJ[HZ[]LPO]ZZHLJM]IIXZZYON",
    "sAJ": 0,
    "w91": "3D1BAD291C32D14B5C6E38EF79904676",
    "G8U": {
      "MYA": "KMGHMINIOKNNIMC",
      "H4S": "MHLIIIJELPJPEHNMHMHPC"
    },
    "5Nc": "*z|' %zE&%-!xz$*E'(+('x}|,%E'/ !E&+{/'",
    "IJs": "\\Fd{fx_,lx[Fv-(+(|x*FF#G$Fxz,''%$E$ |",
    "qH9": "0",
    "w5v": "0",
    "yzW": "Cz('(%xE*%|!+z-*E'++/''}{,&E!/",
    "52J": "OKKOGQIIQGKKOOKCJJCQJLOIQCJKINPHHQOLCIGCQIGHCNOQIIQGGKHOCCKHMLGJIPQQPIIKJC",
    "9lc": "PKIQO%P|v%{'!*(1FQOFI7HJGQHzv({-!+-|F,QQQFG,7'F(QD'x!(#($7yIQQHz7((-(QxFD,('",
    "Bos": "OHGNIPMLIOIHOJPHINENNENIHPJOHIOILMPINGHOC",
    "IJK": "GHONLPPLPOPHPJIHINEIOEGJNGMGHNLNMGPMNPHLC",
    "ura": "GHONLPPLPOPHPJIHINEIOEGJNGMGHNLNMGPMNPHLC",
    "ibF": "GxGHM{JHDIMGNMGJMJMLIGDJOGyy",
    "QNw": "OHJNHPKLOOONPLIKKPENNEPKKILPNOOOLKPHNJHOC",
    "IAI": "LHHNLPPLPOPHPJEHNNNNHEJPHPOPLPPLNHHLC",
    "aFw": "LHJNLPLLIOIHPJOHMJEOKEHPNPOPNHMGNKPONGHLC",
    "KyU": "GHJNNPKNGMGNGOONLHEI",
    "7Hz": "NHPNKPLLPOHHNJPHNJHOC",
    "gEd": "d3bbba9507e74608dfecba29862ae69f",
    "5Tv": "JLGLJzyONH{KKIJz{G{JL}MxzHNLOMMN",
    "zvW": "NI{OKGGx{yzLG}MIyGxP{P||z|NNKzHy",
    "B7G": {},
    "vuS": "M{JJIG{x|zNK}{HJ}D|OI||NDPLDNKx}yzD}",
    "za7": "1_1797678713_E2F2D2E0F6F791B7F594AAE735AE364E",
    "9be": -1,
    "6yY": "f258d88f83035318a5520318a721b37620cdf73d64fd9312bcff53f9a04a8046",
    "vG9": 0
  },
  "o7k": 1,
  "iWf": 0,
  "B3k": 409
}
```

### Payload #3: `/a/dcc2/request` (930 B plaintext → 595 B encrypted)

```json
{
  "v5q": "0",
  "nAt": "2",
  "ubF": "DU00000000000000000000000000000000AUDIT",
  "AYk": "EA2132:1E5584:067B6D",
  "P1J": "EA2132:1E5584:067B6D",
  "vuS": "M{JJIG{x|zNK}{HJ}D|OI||NDPLDNKx}yzD}",
  "za7": "1_1797678713_E2F2D2E0F6F791B7F594AAE735AE364E",
  "R37": "WSA-Next",
  "R3d": "Android 15 for WSA (Google)",
  "DUv": "com.hellotalk",
  "SAN": 35,
  "Zrs": 11876,
  "EV2": "6.4.60",
  "AAA": "v1.0",
  "BBB": "v1.0",
  "3mS": "v8.9.8",
  "2cO": "1797678714.709509979",
  "K5f": "ABA5E5346F76E5442B1B6B35D77E9EBB",
  "R41": "15",
  "R53": "1",
  "R63": "running",
  "QgA": 1,
  "qH9": "0",
  "w5v": "0",
  "iZS": 0,
  "ZZA": 0,
  "S6e": 1,
  "zc7": "0000",
  "75Z": 0,
  "oq1": 0,
  "Huk": 2,
  "TnE": 13,
  "90P": "GH",
  "YWu": "127.0.0.1+localhost;::1+ip6-localhost;",
  "bzt": "0000",
  "5mZ": 0,
  "0KQ": 0,
  "Chh": 0,
  "Xl9": "0000",
  "D32": 4,
  "LAh": "GGGGGGGG",
  "wlM": 0,
  "nur": 0,
  "tth": 0,
  "t7Q": 1,
  "cfx": 0,
  "5y9": 0,
  "VIB": "GIC",
  "c2O": "0",
  "PV8": "0",
  "yzW": "Cz('(%xE*%|!+z-*E'++/''}{,&E!/",
  "Qg1": 1797340442009,
  "LMi": 1797592857262,
  "kd8": 0,
  "G6o": 0,
  "UOv": "PHKNGPGNOMLNPOJGILEO",
  "QVn": 0
}
```

### Payload #4: `/a/dai/report` (834 B plaintext → 479 B encrypted)

```json
{
  "nAt": "2",
  "ubF": "DU00000000000000000000000000000000AUDIT",
  "AYk": "EA2132:1E5584:067B6D",
  "P1J": "EA2132:1E5584:067B6D",
  "R37": "WSA-Next",
  "R3d": "Android 15 for WSA (Google)",
  "DUv": "com.hellotalk",
  "SAN": 35,
  "Zrs": 11876,
  "EV2": "6.4.60",
  "AAA": "v1.0",
  "BBB": "v1.0",
  "3mS": "v8.9.8",
  "2cO": "1797678714.709509979",
  "K5f": "ABA5E5346F76E5442B1B6B35D77E9EBB",
  "GVp": "google",
  "9qW": 3,
  "tcc": {
    "zdH": 56,
    "0": {
      "Ggf": 1,
      "WTC": 818429508,
      "DUv": "#z+'!%~Ex,%'E(-\"/'& ",
      "Qg1": 1796334622664,
      "LMi": 1796334622664,
      "Zrs": 31100,
      "h8h": 0,
      "EV2": "31.1",
      "h6Z": "Ug7symwE"
    },
    "1": {
      "Ggf": 1,
      "WTC": 953695812,
      "DUv": "#z$'x%,E' $|$",
      "Qg1": 1797340442009,
      "LMi": 1797592857262,
      "Zrs": 11876,
      "h8h": 0,
      "EV2": "6.4.60",
      "h6Z": "Vwrnz3A76s90"
    },
    "2": {
      "Ggf": 1,
      "WTC": 545799748,
      "DUv": "(z-'#%&E!$$!E&(#-",
      "Qg1": 1797014997631,
      "LMi": 1797014997631,
      "Zrs": 2001,
      "h8h": 0,
      "EV2": "1.0.0",
      "h6Z": "UwblyEo/"
    },
    "1uK": 53
  }
}
```

### Payload #5: `/a/audd/valid` (989 B plaintext → 600 B encrypted)

```json
{
  "nAt": "2",
  "ubF": "DU00000000000000000000000000000000AUDIT",
  "AYk": "EA2132:1E5584:067B6D",
  "P1J": "EA2132:1E5584:067B6D",
  "R37": "WSA-Next",
  "R3d": "Android 15 for WSA (Google)",
  "DUv": "com.hellotalk",
  "SAN": 35,
  "Zrs": 11876,
  "EV2": "6.4.60",
  "AAA": "v1.0",
  "BBB": "v1.0",
  "3mS": "v8.9.8",
  "2cO": "1797678714.709509979",
  "vuS": "M{JJIG{x|zNK}{HJ}D|OI||NDPLDNKx}yzD}",
  "za7": "1_1797678713_E2F2D2E0F6F791B7F594AAE735AE364E",
  "c2O": "0",
  "R63": "running",
  "msg": {
    "wk": "<redacted>",
    "custom": ""
  },
  "dLH": "|NNGyI||NMLJIzOMNDHNKN{ODyyDNKxMyIDN",
  "4VP": 0,
  "sfOo": "0A0A0C8",
  "foO": "ILyH{ML{|xPxJ}L",
  "bf7": "20815",
  "JPd": "20815",
  "J7w": 0,
  "iYB": {
    "txo": "G| ,",
    "Zne": "<redacted_ip>",
    "MCN": "<redacted_ip>",
    "AWo": "GGHGGGGGGG",
    "8tS": 100000,
    "Hsz": 100000
  },
  "7S2": {
    "0": {
      "txo": "G| ,",
      "Zne": "<redacted_ip>",
      "MCN": "<redacted_ip>"
    }
  },
  "d3a": "0",
  "zpA": "WIFI",
  "qdK": "657929735706",
  "UOv": "PHMNLPKNPMLNPOJGILEO",
  "mIS": "My{PzPyOM}}L{MHMMDI{y|OJD{KDIKL|xGDx",
  "R41": "15",
  "QQW": 1
}
```

### Payload #6: `/a/daa/report` (5,807 B plaintext → 3,643 B encrypted)

*(Note: The nested `Mt4.vB2` object mirrors Payload #2's `vB2` hardware/OS profile with refreshed runtime counters; abbreviated below where identical to Payload #2.)*

```json
{
  "nAt": "2",
  "ubF": "DU00000000000000000000000000000000AUDIT",
  "AYk": "EA2132:1E5584:067B6D",
  "P1J": "EA2132:1E5584:067B6D",
  "R37": "WSA-Next",
  "R3d": "Android 15 for WSA (Google)",
  "DUv": "com.hellotalk",
  "SAN": 35,
  "Zrs": 11876,
  "EV2": "6.4.60",
  "AAA": "v1.0",
  "BBB": "v1.0",
  "3mS": "v8.9.8",
  "2cO": "1797678714.709509979",
  "K5f": "ABA5E5346F76E5442B1B6B35D77E9EBB",
  "GVp": "google",
  "mIS": "My{PzPyOM}}L{MHMMDI{y|OJD{KDIKL|xGDx",
  "sfOo": "0A0A0C8",
  "foO": "ILyH{ML{|xPxJ}L",
  "4VP": 0,
  "bf7": "20815",
  "JPd": "20815",
  "J7w": 0,
  "NoH": 1,
  "9N2": "GGC",
  "Bn2": "IJIIIMIKKPMJCO",
  "JYD": 0,
  "7S2": {
    "0": {
      "txo": "G| ,",
      "Zne": "<redacted_ip>",
      "MCN": "<redacted_ip>"
    }
  },
  "iYB": {
    "txo": "G| ,",
    "Zne": "<redacted_ip>",
    "MCN": "<redacted_ip>",
    "AWo": "GGHGGGGGGG",
    "8tS": 100000,
    "Hsz": 100000
  },
  "z4e": 3,
  "zpA": "WIFI",
  "QQW": 1,
  "2Lp": 0,
  "0qI": 0,
  "9P6": "RHxN}IQEIH{NQEIHIHQI{ELHQCLGHGQ",
  "B7G": {},
  "vuS": "M{JJIG{x|zNK}{HJ}D|OI||NDPLDNKx}yzD}",
  "za7": "1_1797678713_E2F2D2E0F6F791B7F594AAE735AE364E",
  "9be": -1,
  "6yY": "f258d88f83035318a5520318a721b37620cdf73d64fd9312bcff53f9a04a8046",
  "vG9": 0,
  "gaR": "G",
  "Nue": "G",
  "Kvk": "F0119104279E3F6CD0CC6B4C3ADAA4CF",
  "NAB": 1,
  "UOv": "PHONHPGNOMLNPOJGILEO",
  "sCc": 1,
  "uCM": {
    "pnb": 5,
    "I2Y": 1,
    "LzC": 100,
    "nF5": 100,
    "fgm": 3600,
    "YXM": 350
  },
  "Db2": 2,
  "box": {},
  "Mt4": {
    "Qg1": 1797340442009,
    "LMi": 1797592857262,
    "Zrs": 11876,
    "EV2": "6.4.60",
    "h6Z": "HelloTalk",
    "GVp": "google",
    "dLH": "|NNGyI||NMLJIzOMNDHNKN{ODyyDNKxMyIDN",
    "y5W": "1",
    "eBI": "5",
    "vB2": "<identical structure to Payload #2 vB2 (ro.* props, Bluetooth iXj, display Fi3/TwQ, MAC LLS, settings 2us, filesystem hashes)>",
    "B3k": 249
  },
  "msg": {
    "wk": "<redacted>",
    "custom": ""
  },
  "h6Z": "HelloTalk",
  "cxX": 2
}
```
