/* Copyright 2026 Droidloom. SPDX-License-Identifier: GPL-3.0-or-later */
package com.android.server.wm;

/** Which installer to report to the host. The host decides which packages are stores. */
final class DroidloomInstaller {
    private DroidloomInstaller() {}

    static String packageName(boolean system, String installer) {
        // Android may name the shell or the system APK installer for a sideload.
        if (system || "com.android.shell".equals(installer)
                || "com.android.packageinstaller".equals(installer)
                || "com.google.android.packageinstaller".equals(installer)) {
            return null;
        }
        return installer;
    }
}
