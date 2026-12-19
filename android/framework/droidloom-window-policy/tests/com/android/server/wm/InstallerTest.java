/* Copyright 2026 Droidloom. SPDX-License-Identifier: GPL-3.0-or-later */
package com.android.server.wm;

public final class InstallerTest {
    public static void main(String[] args) {
        for (String source : new String[] {null, "com.android.shell", "com.android.packageinstaller",
                "com.google.android.packageinstaller"}) {
            if (DroidloomInstaller.packageName(false, source) != null) {
                throw new AssertionError("Unexpected installer: " + source);
            }
        }
        for (String store : new String[] {"com.android.vending", "com.aurora.store", "org.example"}) {
            if (!store.equals(DroidloomInstaller.packageName(false, store))) {
                throw new AssertionError("Lost installer: " + store);
            }
            if (DroidloomInstaller.packageName(true, store) != null) {
                throw new AssertionError("System image app reported an installer");
            }
        }
    }
}
