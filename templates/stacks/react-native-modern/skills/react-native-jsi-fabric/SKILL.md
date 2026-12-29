---
name: react-native-jsi-fabric
description: Use when building React Native or Expo apps targeting JSI, Fabric, TurboModules, and Hermes V1. Skip when building web-only DOM or pure backend apps.
---

# React Native Modern Architecture (JSI, Fabric, and Hermes)

Eliminate stale pre-0.76 Async Bridge hallucinations by targeting synchronous JSI, immutable Fabric C++ shadow trees, Codegen TurboModules, and Hermes bytecode exclusively.

## Ground Rules

- **Ban Deleted Legacy Bridge APIs:** Never emit `NativeModules` JSON-bridge wrappers, `BatchedBridge`, `findNodeHandle`, `UIManager.measure`, or `requireNativeComponent`. Define strongly-typed `TurboModuleRegistry` (`Native*.ts`) and Fabric `codegenNativeComponent` specs compiled via Codegen.
- **`<8ms` Frame & Worklet Budget:** Keep 120Hz UI-thread Reanimated/Gesture worklets allocation-free and `<8ms`; offload heavy crypto, SQLite/MMKV batch I/O, and JSON/media decoding to background JSI worker threads or native C++/Rust tasks.
- **Virtualized Lists & Haptic Hygiene:** Use virtualized cell recycling (`FlashList` / `FlatList` with stable `keyExtractor` and memoized cell renderers), never trigger haptics inside React render bodies, and keep single-impulse LRA detents `<= 20ms`.

## Verification Checklist

1. **Synchronous Layout & Thread Safety:** Measure views synchronously via `onLayout` or Fabric `ref.measure` / `useLayoutEffect` without bridge roundtrips, and guard C++ JSI `HostObject` state shared across JS and UI runtimes against data races.
2. **Store & Privacy Gate:** Store tokens solely in OS hardware-backed Keychain/Keystore (never `AsyncStorage`), declare privacy manifests (`PrivacyInfo.xcprivacy`), and restrict OTA bundle updates strictly to store-compliant JS/assets without dynamic native-capability mutation.
