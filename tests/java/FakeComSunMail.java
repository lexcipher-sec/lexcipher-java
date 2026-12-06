package com.sun.mail;

import java.security.MessageDigest;

/**
 * Simulates a third-party library on the application classpath whose package name starts with
 * {@code com.sun.} (like Jakarta/JavaMail {@code com.sun.mail.*} or {@code com.sun.xml.wss.*}).
 * Must be governed as application code, never exempted as JDK-internal.
 */
public final class FakeComSunMail {
    private FakeComSunMail() {}

    public static byte[] md5() throws Exception {
        return MessageDigest.getInstance("MD5").digest(new byte[1]);
    }
}
