/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */
package dev.pidue.jmbus;

/**
 * Signals that a M-Bus message could not be decoded.
 */
public class DecodingException extends Exception {

    private static final long serialVersionUID = 1735527302166708223L;

    /** Why a message could not be decoded. */
    public enum Reason {
        /** The message is damaged, or is not built the way it says. */
        MALFORMED,
        /** The message is built in a way this library does not decode. */
        UNSUPPORTED,
        /** The message is encrypted and no key was given for its address. */
        KEY_MISSING,
        /** The message is encrypted and the key given for its address does not open it. */
        KEY_WRONG
    }

    private final Reason reason;

    public DecodingException(String msg) {
        this(Reason.MALFORMED, msg);
    }

    public DecodingException(Reason reason, String msg) {
        super(msg);
        this.reason = reason;
    }

    public DecodingException(Throwable cause) {
        super(cause);
        this.reason = Reason.MALFORMED;
    }

    public DecodingException(String msg, Throwable cause) {
        super(msg, cause);
        this.reason = Reason.MALFORMED;
    }

    /**
     * Returns why the message could not be decoded.
     * 
     * @return the reason.
     */
    public Reason getReason() {
        return reason;
    }

}
