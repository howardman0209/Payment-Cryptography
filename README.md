# HSM Emulator

A local HSM emulator that mimics the AWS Payment Cryptography API, built with
Kotlin Multiplatform (Android + Desktop JVM). An embedded Ktor server exposes
HTTP endpoints compatible with the AWS Control Plane / Data Plane protocols,
so AWS SDK clients can point at it for development and testing.

> **Warning — test use only.** Working key material is handled in plain form
> in application memory, as any software emulator must. Never use this project
> to protect real payment keys or process production card data.

## Modules

- `shared` — KMP module. `jvmCommon` source set holds everything both targets
  share: the crypto engine (BouncyCastle), the Ktor server, and (later) storage.
  `androidMain` / `desktopMain` hold platform key protection and drivers.
- `androidApp` — Android app; runs the server in a foreground service.
- `desktopApp` — Compose Multiplatform desktop app; starts the server on launch.

## Run

Desktop:

```sh
./gradlew :desktopApp:run
curl http://localhost:8080/healthz
```

Android:

```sh
./gradlew :androidApp:assembleDebug
# install, tap "Start server", then from your computer:
adb forward tcp:8080 tcp:8080
curl http://localhost:8080/healthz
```

The health check returns the AES zero-key KCV (`66E94B`) as a crypto self-test.

## Requirements

- Gradle runs on JDK 17–21 (`gradle.properties` points `org.gradle.java.home`
  at Android Studio's bundled JBR; adjust for your machine).
- Android SDK 36 for the Android target.
