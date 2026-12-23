// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package org.paztport.core.crypto;

/**
 * A value that had to be a key text and is not one by its grammar (spec wire.md, Suites): a suite name, {@code .},
 * then canonical base64url of at least one byte. A reader refuses the object that holds such a value, so a caller
 * that names the file can tell this refusal from any other and say what most often causes it: a key written for an
 * earlier wire version, which names no suite. The message names the member or the role, never the value.
 */
public final class MalformedKeyTextException extends IllegalArgumentException {

    private static final long serialVersionUID = 1L;

    /**
     * What a refusal of a file adds: the cause an operator most often meets. It follows the member or the file the
     * refusal names.
     */
    public static final String EARLIER_WIRE_VERSION =
            "a key that names no signature suite was written for an earlier wire version, so make new keys";

    /** A refusal with {@code message}, which must not quote the refused text. */
    public MalformedKeyTextException(String message) {
        super(message);
    }
}
