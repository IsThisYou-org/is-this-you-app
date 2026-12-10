# @isthisyou/keystore

P-256 and P-384 keys for the phone app. Generation defaults to P-256 (`ES256`). Pass `algorithm: 'ES384'` for P-384.

`SoftwareKeystore` is an in-process implementation used by tests. It counts biometric prompts and can refuse them. Those keys are exportable. The Android app does not use it for zone keys.

`createAppKeystore` from `@isthisyou/keystore/react-native` talks to the Kotlin module `IsThisYouKeystore`:

- Generate a P-256 (`secp256r1`, `SHA256withECDSA`) or P-384 (`secp384r1`, `SHA384withECDSA`) key in the Android Keystore. The default is P-256.
- Prefer StrongBox (`setIsStrongBoxBacked`). If that throws, generate again in the TEE and record which one was used.
- KSK and ZSK are not biometric. A key created with `requireBiometric` shows `BiometricPrompt` on every `sign` and signs with the authorised `CryptoObject`. `signMany` refuses that key. Creating and deleting a key does not prompt.
- `TemporaryKeyPool` creates temporary keys ahead of use, lists them with their public keys and algorithm, signs with one published key, and deletes keys. The default algorithm is ES256. Signing prompts and then deletes that key and creates an unpublished replacement. `TemporaryKeyPublisher` is the interface for publishing those public keys in DNS. This package does not publish DNS.
- `attest` returns the Android Key Attestation certificate chain. Zone publication does not call it. Enrolment, which would send the chain to a site, is not in this MVP.
- API 29 (Android 10) uses `setUserAuthenticationValidityDurationSeconds(-1)`. API 30 and later use `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`.

This environment cannot run BiometricPrompt or StrongBox. The Kotlin code is compiled into the debug APK; the prompt itself only runs on a device.
