/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package org.ossal.LtvJws;

import java.security.*;
import java.security.cert.*;

/**
 * ILtvJws : LTV-JWS main interface class.
 * @author miyachi
 *
 */
public interface ILtvJws {

	/** Error definitions.
	 */
	// Zero indicates successful completion.
	public static final int LJSERR_NO_ERROR			= 0;			///< Successful completion (no error)
	// -100 to -999 are warnings.
	// -1000-range values are general errors.
	public static final int LJSERR_INVALID_ARG		= -1000;		///< Invalid argument
	public static final int LJSERR_NOT_INIT			= -1000;		///< Initialization error
	public static final int LJSERR_FILE_NOTFOUND	= -1010;		///< Specified file not found
	public static final int LJSERR_FILE_READ		= -1011;		///< File read error
	public static final int LJSERR_GET_JSON			= -1012;		///< File read error
	public static final int LJSERR_FILE_WRITE		= -1013;		///< File write error
	public static final int LJSERR_NOT_JSON			= -1020;		///< JSON marshaling error
	public static final int LJSERR_NOT_JWS			= -1021;		///< JSON path error
	public static final int LJSERR_JSON_PARSE		= -1022;		///< JSON parsing error
	public static final int LJSERR_JSON_GET			= -1023;		///< JSON retrieval error
	public static final int LJSERR_JSON_CONV		= -1024;		///< JSON conversion error
	public static final int LJSERR_JSON_PARENT		= -1026;		///< Invalid JSON insertion location
	public static final int LJSERR_JSON_NOTFOUND	= -1027;		///< Specified element not found
	// -2000-range values are certificate/key errors.
	public static final int LJSERR_PKI_UNK_ALG		= -2000;		///< Unknown algorithm used
	public static final int LJSERR_PKI_INVALID_ALG	= -2001;		///< Invalid algorithm parameters
	public static final int LJSERR_PKI_CERT			= -2002;		///< Certificate error
	public static final int LJSERR_PKI_KEY			= -2003;		///< Public key error
	public static final int LJSERR_PKI_KEY_STORE	= -2004;		///< Key store error
	public static final int LJSERR_PKI_SIGN			= -2005;		///< Signature execution error
	public static final int LJSERR_PKI_CONFIG		= -2006;		///< Configuration error
	public static final int LJSERR_PKI_HASH			= -2007;		///< Hash calculation error
	public static final int LJSERR_PKI_CERT_EXPIR	= -2008;		///< Certificate validity-period error
	// -3000-range values are LtvJws errors.
	public static final int LJSERR_INVALID_REF		= -3000;		///< refs
	public static final int LJSERR_INVALID_SIGTS	= -3001;		///< refs
	public static final int LJSERR_NO_ALG			= -3002;		///< Specified ID not found
	public static final int LJSERR_PARSE_PROTECED	= -3003;		///< Specified ID not found
	public static final int LJSERR_CRIT				= -3004;		///< Specified ID not found
	public static final int LJSERR_GET_SIGNINGCERT	= -3005;		///< Failed to retrieve SignatureValue
	public static final int LJSERR_REFS_NOTARRAY	= -3006;		///< XAdES object not found
	public static final int LJSERR_REFS_EMPTY		= -3007;		///< XAdES object not found
	public static final int LJSERR_NO_LTV			= -3008;		///< A SignatureTimeStamp already exists
	// -6000-range values are TimeStamp errors.
	// See ITimeStamp.java.
	// -9000-range values are exception and related errors.
	public static final int LJSERR_NOT_SUPPORT		= -9000;		///< Feature not currently supported
	public static final int LJSERR_EXCEPTION		= -9900;		///< Exception occurred
	public static final int LJSERR_IO_EXCEPTION		= -9901;		///< I/O exception occurred (during signing, the PKCS#12 password may be incorrect)
	public static final int LJSERR_UNK_EXCEPTION	= -9990;		///< Undefined exception occurred
	public static final int LJSERR_ERROR			= -9999;		///< Other error
	
	/** JWS key definitions.
	 */
	public static String JWS_PAYLOAD		= "payload";
	public static String JWS_PROTECTED		= "protected";
	public static String JWS_HEADER			= "header";
	public static String JWS_SIGNATURE		= "signature";
	public static String JWS_SIGNATURES		= "signatures";
	public static String JWS_ALG			= "alg";
	public static String JWS_CRIT			= "crit";

	/** LTV-JWS key definitions.
	 */
	public static String LJWS_LTV				= "ltv";
	// Signature attributes
	public static String LJWS_SIGNINGTIME		= "signingTime";
	public static String LJWS_SIGNINGCERTHASH	= "signingCertHash";
	public static String LJWS_HASHALG			= "hashAlg";
	public static String LJWS_HASHVALUE			= "hashValue";
	// External references
	public static String LJWS_REFS				= "refs";
	public static String LJWS_URI				= "uri";
//	public static String LJWS_HASHALG			= "hashAlg";
//	public static String LJWS_HASHVALUE			= "hashValue";
	public static String LJWS_TYPE				= "type";
	// Timestamps
	public static String LJWS_TIMESTAMP			= "timestamp";
	public static String LJWS_TST				= "tst";
//	public static String LJWS_VALIDATIONS		= "validations";
	public static String LJWS_ARCHIVE			= "archive";
	// Validation information
	public static String LJWS_SIGNING			= "signing";
	public static String LJWS_VALIDATIONS		= "validations";
	public static String LJWS_CERTS				= "certs";
	public static String LJWS_CRLS				= "crls";
	public static String LJWS_OCSPS				= "ocsps";

	/** Algorithm definitions.
	 */
	// HASH
	public static String HASH_SHA256	= "S256";	// SHA-2(256)
	public static String HASH_SHA384	= "S384";	// SHA-2(384)
	public static String HASH_SHA512	= "S512";	// SHA-2(512)
	public static String HASH_SHA1		= "SHA1";	// SHA-1 deprecated
	// RSA
	public static String RSA_SHA256		= "RS256";	// RSA-SHA256
	public static String RSA_SHA384		= "RS384";	// RSA-SHA384
	public static String RSA_SHA512		= "RS512";	// RSA-SHA512
	// ECDSA
	public static String ECDSA_SHA256	= "ES256";	// ECDSA(P-256)-SHA256
	public static String ECDSA_SHA384	= "ES384";	// ECDSA(P-384)-SHA384
	public static String ECDSA_SHA512	= "ES512";	// ECDSA(P-521)-SHA512

	/* --------------------------------------------------------------------------- */

	/** LTV-JWS level definitions.
	 */
	public static final int	LEVEL_NONE		= 0;	// No LTV-JWS/JWS
	public static final int	LEVEL_JWS		= 1;	// JWS (non-LTV)
	public static final int	LEVEL_B			= 2;	// LTVJWS-B
	public static final int	LEVEL_T			= 3;	// LTVJWS-T
	public static final int	LEVEL_XL		= 4;	// LTVJWS-XL
	public static final int	LEVEL_A			= 5;	// LTVJWS-A

	/* --------------------------------------------------------------------------- */

	/** Signature flag.
	 */
	public static final int LJSF_NONE			= 0;		// Unused

	/* --------------------------------------------------------------------------- */

	/** Verify flag (set/load/verifySign).
	 */
	public static final int LJVF_NONE			= 0;
	public static final int LJVF_SKIP_REFS_HASH	= 0x00000001;	///< Do not report an error when an external reference file is missing
	public static final int LJVF_NO_REFS_HASH	= 0x00000002;	///< Do not verify external references
	public static final int LJVF_OFFLINE		= 0x00000004;	///< Do not access the network; certificate revocation status is not checked
	public static final int LJVF_DEBUG_INFO		= 0x00010000;	///< Output parsing information for debugging (otherwise output verification information only)
	public static final int LJVF_DEBUG_JSON		= 0x00020000;	///< Output Base64URL-encoded JSON for debugging
	public static final int LJVF_DEBUG_FILE		= 0x00040000;	///< Write Base64URL-encoded JSON to a debug file

	/* --------------------------------------------------------------------------- */

	/** Signature verification result status
	 */
	public static final int	LJVS_UNKNOWN			= -1;	// Unknown (not verified, etc.)
	public static final int	LJVS_NO_SIGN			= 0;	// No signature
	public static final int	LJVS_VALID				= 1;	// Verification result is valid
	public static final int	LJVS_INDETERMINATE		= 2;	// Verification result is indeterminate
	public static final int	LJVS_INVALID			= 3;	// Verification result is invalid
	public static final int	LJVS_INVALID_REF		= 4;	// Verification result is invalid (referenced data was modified)

	/* --------------------------------------------------------------------------- */

	/** Processing result status (log output)
	 */
	public static final int LJVL_OK					= 0;	// OK
	public static final int LJVL_SKIP				= 1;	// Skipped (continue processing)
	public static final int LJVL_WARNING			= 2;	// Warning (continue processing)
	public static final int LJVL_ERROR				= 3;	// Error (continue processing)
	public static final int LJVL_FATAL				= 4;	// Fatal (abort processing)

	/** Verification result return class
	 */
	public final class LJVResult {
		public int status_; 			// LJVL_OK/LJVL_SKIP/LJVL_WARNING/LJVL_ERROR/LJVL_FATAL
		public int valid_; 				// LJVS_UNKNOWN/LJVS_VALID/LJVS_INDETERMINATE/LJVS_INVALID/...
		public int level_; 				// LEVEL_JWS/LEVEL_B/LEVEL_T/LEVEL_XL/LEVEL_A/...
		public LJVLog[] logs_; 			// Verification result log information
		public LJVResult() {
			this.status_ = LJVL_OK;
			this.valid_ = LJVS_UNKNOWN;
			this.level_ = LEVEL_NONE;
			this.logs_ = null;
		}
	}

	/** Verification result class (log message)
	 */
    public static final class LJVLog {
		public final int type_;				// Log type LJVL_OK/LJVL_WARNING/LJVL_ERROR/LJVL_FATAL
		public final String pos_;			// Log location, such as sign[0].signature or sign[0].refs[2].
		public final String message_;		// Log message (an error message when not LJVL_OK)
		public final int error_;			// Error code (set when not LJVL_OK)
        public LJVLog(int type, int error, String pos, String message) {
			this.type_ = type;
			this.error_ = error;
			this.pos_ = pos;
			this.message_ = message;
        }
		@Override
		public String toString() {
			String type = "UNKNOWN";
			switch(type_) {
				case LJVL_OK:
					type = "OK";
					break;
				case LJVL_SKIP:
					type = "SKIPPED";
					break;
				case LJVL_WARNING:
					type = "+WARNING+";
					break;
				case LJVL_ERROR:
					type = "*ERROR*";
					break;
				case LJVL_FATAL:
					type = "**FATAL**";
					break;
			}
			String str = "Log[" + pos_ + "] " + type;
			if(type_ != LJVL_OK && type_ != LJVL_SKIP && error_ != LJSERR_NO_ERROR)
				str += "(" + error_ + ")";
			str += ": " + message_;
			return str;
		}
    }

	/* --------------------------------------------------------------------------- */
	/* Clear */

	/** Clear locally retained data
	 */
	public void clear();

	/* --------------------------------------------------------------------------- */
	/* Set signed JSON */
	
	/** Set signed JSON from a byte array (checks the JWS structure)
	 * @param json UTF-8 byte array
	 * @param vFlag Verification flags (normally 0: LJVF_NONE)
	 * @return LJVResult Returns an LJVResult; LJVResult.status_ is LJVL_OK or another processing status
	 */
	public LJVResult set(byte[] json, int vFlag);

	/** Load signed JSON (checks the JWS structure)
	 * Load signed JSON from a file and set it
	 * @param uri Path to the file
	 * @param vFlag Verification flags (normally 0: LJVF_NONE)
	 * @return LJVResult Returns an LJVResult; LJVResult.status_ is LJVL_OK or another processing status
	 */
	public LJVResult load(String uri, int vFlag);

	/* --------------------------------------------------------------------------- */
	/* Verification processing */

	/** Verify the signature
	 * Verifies the currently set signature and returns the verification result.
	 * Can be called after set/load.
	 * @param vFlag Verification flags (normally 0: LJVF_NONE)
	 * @return LJVResult Returns an LJVResult; LJVResult.status_ is LJVL_OK or another processing status
	 */
	public LJVResult verifySign(int vFlag);

	/** Add a trusted root certificate
	 * Adds a trusted root certificate for use as a trust anchor during verification.
	 * @param certBin Certificate bytes to add
	 */
	public void addTrust(byte[] certBin);

	/** Get the array of JWS references from the signature
	 * Returns an array of JWS signature file names (URIs) used for chained signing among the references.
	 * Available after verifySign.
	 * @return Returns the array of JWS references
	 */
	public String[] getJwsRefs();

	/** Embed validation information in LTV-JWS
	 * Returns an array of JWS signature file names (URIs) used for chained signing among the references.
	 * Available after verifySign returns LJVS_VALID.
	 * @return LJVResult Returns an LJVResult; LJVResult.status_ is LJVL_OK or another processing status
	 */
	public LJVResult updateValids(int vFlag);

	/* --------------------------------------------------------------------------- */
	/* Get signed JSON */

	/** Get signed JSON
	 * Returns signed JSON as UTF-8 bytes.
	 * @param reload true to reload the JSON after retrieval for verification or other processing
	 * @return Returns the signed JSON if successful (non-null)
	 * @return Returns null on error (the error code can be obtained with getLastError())
	 */
	public byte[] get(Boolean reload);

	/** Save signed JSON to a file
	 * Writes signed JSON as UTF-8 to the specified URI.
	 * @param uri Path of the file to save
	 * @param reload true to reload the JSON after retrieval for verification or other processing
	 * @return Returns LJSERR_NO_ERROR when no error occurs
	 * @return Returns an error code other than LJSERR_NO_ERROR on error
	 */
	public int save(String uri, Boolean reload);

	/* --------------------------------------------------------------------------- */
	/* Add signature targets (refs) */

	/** Add a detached (external) signature target
	 * Adds a detached signature target (refs).
	 * @param uri Path to the file
	 * @return Returns LJSERR_NO_ERROR when no error occurs
	 * @return Returns an error code other than LJSERR_NO_ERROR on error
	 */
	public int addFile(String uri);

	/* --------------------------------------------------------------------------- */
	/* Signing processing */

	/** Create a signature
	 * Creates a signature using the specified PKCS#12 file and generates XAdES-BES.
	 * @param p12file PKCS#12 file to use for signing
	 * @param p12pswd PKCS#12 password to use for signing
	 * @param certs Certificates to use for signing (may be null when included in the PKCS#12 file)
	 * @param fxsFlag Signing flags (normally 0: SXSF_NONE)
	 * @return Returns LJSERR_NO_ERROR when no error occurs
	 * @return Returns an error code other than LJSERR_NO_ERROR on error
	 */
	public int execSign(String p12file, String p12pswd, String[] certs, int fxsFlag);

	/** Add a signature timestamp
	 * Obtains a signature timestamp from the specified URL and generates XAdES-T.
	 * @param tsUrl Timestamp service/server URL
	 * @param bUser User ID for Basic authentication (null if not required)
	 * @param bPswd Password for Basic authentication (null if not required)
	 * @return Returns LJSERR_NO_ERROR when no error occurs
	 * @return Returns an error code other than LJSERR_NO_ERROR on error
	 */
	public int addEsT(String tsUrl, String bUser, String bPswd);

	/* --------------------------------------------------------------------------- */
	/* Signing support */

	/** Set the root directory used as the base for URIs
	 * Used for detached external files specified by URI.
	 * @param rootDir Path to the root directory used as the base (must end with "/")
	 */
	public void setRootDir(String rootDir);
	
	/** Set the hash algorithm used for hash calculation and signing
	 * DigestMethod.SHA256 is used by default.
	 * DigestMethod.SHA256, DigestMethod.SHA512, and DigestMethod.SHA1 are available.
	 * DigestMethod.SHA384 cannot be specified because it is not defined by the Java standard library.
	 * @param hashAlg DigestMethod value
	 */
	public void setHashAlg(String hashAlg);
		
	/* --------------------------------------------------------------------------- */
	/* Verification support */

	/** Get the signer certificate
	 * Returns the signer certificate in XAdES.
	 * @param xpath XPath identifying the target Signature element (may be null when there is only one signature)
	 * @return Returns the certificate if available; otherwise returns null on error
	 */
 	public X509Certificate getSignerCert(int snum);

	/** Get all certificates as an array
	 * Returns all certificates in XAdES as an array.
	 * @param xpath XPath identifying the target Signature element (may be null when there is only one signature)
	 * @return Returns the certificate array if available; otherwise returns null on error
	 */
	public X509Certificate[] getAllCerts(int snum);

	/** Get the signature timestamp
	 * Returns the signature timestamp in XAdES.
	 * @param xpath XPath identifying the target Signature element (may be null when there is only one signature)
	 * @return Returns the signature timestamp if available; otherwise returns null on error
	 */
 	public TimeStamp getEsT(int snum);

	/** Get the signature timestamp
	 * Returns the signature timestamp in XAdES.
	 * @param xpath XPath identifying the target Signature element (may be null when there is only one signature)
	 * @return Returns the certificate if available; otherwise returns null on error
	 */
//	public TimeStamp getEsT(String xpath);

	/** Get the hash value covered by the signature timestamp
	 * Returns the hash value of the signature timestamp target (message imprint) in XAdES.
	 * @param xpath XPath identifying the target Signature element (may be null when there is only one signature)
	 * @return Returns the calculated hash value if available; otherwise returns null on error
	 */
//	public byte[] hashEsT(String xpath);

	/** Get the number of archive timestamps
	 * Returns the number of archive timestamps in XAdES.
	 * @param xpath XPath identifying the target Signature element (may be null when there is only one signature)
	 * @return Returns a value of 1 or greater when present, 0 when absent, or a negative value on error
	 */
//	public int numEsA(String xpath);

	/** Get an archive timestamp
	 * Returns an archive timestamp in XAdES.
	 * @param xpath XPath identifying the target Signature element (may be null when there is only one signature)
	 * @param num Index of the archive timestamp (-1 for the most recent archive timestamp)
	 * @return Returns the certificate if available; otherwise returns null on error
	 */
//	public TimeStamp getEsA(String xpath, int num);

	/* --------------------------------------------------------------------------- */
	/* Error handling */

	/* Version */
	public static String version()
	{
		return LtvJws.version();
	}

	/** Get the last error code
	 * @return Returns LJSERR_NO_ERROR when no error occurs
	 * @return Returns an error code other than LJSERR_NO_ERROR on error
	 */
	public int getLastError();

	/** Clear the last error code
	 */
	public void clearLastError();

	/* --------------------------------------------------------------------------- */
}
