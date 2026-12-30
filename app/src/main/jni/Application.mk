APP_OPTIM := release
APP_PLATFORM := android-24
APP_ABI := armeabi-v7a arm64-v8a
APP_CFLAGS := -O3 -DPKGNAME=ru/muratoptimizer/smartdns/dpi
APP_CPPFLAGS := -O3 -std=c++11
NDK_TOOLCHAIN_VERSION := clang
ifeq ($(TARGET_ARCH_ABI),arm64-v8a)
APP_LDFLAGS := -Wl,-z,max-page-size=16384
endif
