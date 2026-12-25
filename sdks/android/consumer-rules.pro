# Keep UniFFI / JNA generated symbols intact under R8/ProGuard.
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-keep class uniffi.stentor_client_ffi.** { *; }
