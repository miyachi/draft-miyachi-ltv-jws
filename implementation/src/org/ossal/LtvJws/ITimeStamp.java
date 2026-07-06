/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package org.ossal.LtvJws;

import java.security.cert.X509Certificate;

/**
 * ITimeStamp: Main interface for timestamp handling.
 *
 * @author miyachi
 */
public interface ITimeStamp {

	/** Error definitions. */
	// Successful completion is zero.
	public static final int STERR_NO_ERROR			= 0;			///< Successful completion (no error)
	// -100 through -999 are warnings.
	// -1000 range is for general errors.
	public static final int STERR_INVALID_ARG		= -1000;		///< Invalid argument
	// -6000 range is for timestamp errors.
	public static final int STERR_TS_REQ			= -6000;		///< Timestamp request generation error
	public static final int STERR_TS_CONNECT		= -6001;		///< Timestamp retrieval error over HTTP
	public static final int STERR_TS_RES			= -6002;		///< Timestamp response parsing error
	public static final int STERR_INVALID_TST		= -6010;		///< Timestamp token parsing error
	public static final int STERR_INVALID_TSTINFO	= -6011;		///< TSTInfo parsing error
	public static final int STERR_INVALID_SIGNINFO	= -6012;		///< SignerInfo parsing error
	public static final int STERR_INVALID_TSACERT	= -6013;		///< TSA certificate not found
	public static final int STERR_TS_DIGEST			= -6100;		///< Timestamp token digest mismatch
	public static final int STERR_TSTINFO_DIGEST	= -6101;		///< TSTInfo digest mismatch
	public static final int STERR_TS_VERIFY			= -6102;		///< Timestamp token signature verification error using the TSA certificate

	/* --------------------------------------------------------------------------- */
	/* Clear */

	/** Clears locally retained data. */
	public void clear();

	/* --------------------------------------------------------------------------- */
	/* Timestamp retrieval */

	/**
	 * Obtains a timestamp from a timestamp authority (TSA).
	 * Obtains a timestamp token for the specified hash from the specified timestamp server.
	 *
	 * @param hash the binary hash value to be timestamped
	 * @param url the URL of the timestamp server
	 * @param userid the user ID for HTTP Basic authentication, or {@code null} when not used (optional)
	 * @param passwd the password for HTTP Basic authentication, or {@code null} when not used (optional)
	 * @return {@link #STERR_NO_ERROR} when successful; otherwise, an error code
	 */
	public int getFromServer(byte[] hash, String url, String userid, String passwd);

	/**
	 * Sets the binary timestamp token.
	 * The token must be set before timestamp information, such as the timestamp time, can be obtained.
	 *
	 * @param token the timestamp token in binary form
	 * @return {@link #STERR_NO_ERROR} when successful; otherwise, an error code
	 */
	public int setToken(byte[] token);

	/**
	 * Returns whether a timestamp token has been set.
	 * Returns whether a token has been set by {@link #getFromServer(byte[], String, String, String)}
	 * or {@link #setToken(byte[])}.
	 *
	 * @return {@code true} if a token has been set; otherwise, {@code false}
	 */
	public boolean empty();

	/**
	 * Returns the timestamp time in the timestamp token as a string.
	 *
	 * @return the timestamp time if a token has been set; otherwise, {@code null}
	 */
	public String getTimeStampDate(); 

	/**
	 * Returns the serial number in the timestamp token in binary form.
	 *
	 * @return the serial number if a token has been set; otherwise, {@code null}
	 */
	public byte[] getSerial();

	/**
	 * Returns the nonce in the timestamp token in binary form.
	 *
	 * @return the nonce if a token has been set; otherwise, {@code null}
	 */
	public byte[] getNonce();

	/**
	 * Returns the algorithm used for the message imprint in the timestamp token.
	 *
	 * @return the algorithm name if a token has been set; otherwise, {@code null}
	 */
	public String getMsgImprintAlg();

	/**
	 * Returns the message imprint in the timestamp token in binary form.
	 *
	 * @return the message imprint if a token has been set; otherwise, {@code null}
	 */
	public byte[] getMsgImprint();

	/**
	 * Returns the TSA certificate in the timestamp token.
	 *
	 * @return the TSA signing certificate if a token has been set; otherwise, {@code null}
	 */
	public X509Certificate getSignerCert();

	/**
	 * Returns all certificates included in the timestamp token.
	 *
	 * @return an array of certificates if a token has been set; otherwise, {@code null}
	 */
	public X509Certificate[] getAllCerts();

	/**
	 * Returns a summary of the timestamp token as a string.
	 *
	 * @return timestamp token information if a token has been set; otherwise, {@code null}
	 */
	public String getInfo();

	/**
	 * Returns the timestamp token in binary form.
	 *
	 * @return the timestamp token if a token has been set; otherwise, {@code null}
	 */
	public byte[] getToken();

	/**
	 * Verifies the timestamp token and returns the result.
	 * Verifies the timestamp token signature using its TSA certificate.
	 *
	 * @param hash the binary hash value that was timestamped
	 * @return {@link #STERR_NO_ERROR} when successful; otherwise, an error code
	 */
	public int verify(byte[] hash);

}
