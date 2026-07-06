/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package org.ossal.LtvJws;

import java.io.*;
import java.util.*;

import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateException;

import org.ossal.LtvJws.PKI;
import org.ossal.LtvJws.PKI.*;

/**
 * TimeStamp : TimeStamp main implement class.
 * @author miyachi
 *
 */
public class TimeStamp implements ITimeStamp {

	private static final int NONCE_SIZE			= 8;	// Nonce size

	private byte[]	token_	= null;						// Time-stamp token
	private String	msgImprintAlg_ = null;				// Hash algorithm of the time-stamped data
	private byte[]	msgImprint_ = null;					// Hash value of the time-stamped data
	private String	timeStampDate_ = null;				// Time-stamp time
	private byte[]	serial_ = null;						// Time-stamp serial number
	private byte[]	nonce_  = null;						// Time-stamp nonce

	private X509Certificate			tsaCert_ = null;	// TSA signing certificate
	private List<X509Certificate>	certs_   = null;	// Certificate collection

	private byte[]	tstInfo_ = null;					// TSTInfo
	private byte[]	signedAtrb_ = null;					// SignedAttribute
	private String	hashAlg_ = null;					// Hash algorithm
	private byte[]	hash_ = null;
	private String	signAlg_ = null;					// Signature algorithm
	private byte[]	signature_ = null;					// Signature value
	
	/* Constructor */
	public TimeStamp() {
		clear();
	}

	/* Constructor */
	public TimeStamp(byte[] token) {
		clear();
		setToken(token);
	}

	/* Clear state */
	@Override
	public void clear() {
		token_ = null;
		msgImprintAlg_ = null;
		msgImprint_ = null;
		timeStampDate_ = null;
		serial_ = null;
		nonce_ = null;
		tsaCert_ = null;
		if(certs_ == null)
			certs_ = new ArrayList<X509Certificate>();
		certs_.clear();
		tstInfo_ = null;
		signedAtrb_ = null;
		hashAlg_ = null;
		hash_ = null;
		signAlg_ = null;
		signature_ = null;
		
	}

	/* Obtain a time-stamp token from a TSA server. */
	@Override
	public int getFromServer(byte[] hash, String url, String userid, String passwd)
	{

		// Generate a nonce
		byte[] nonce = new byte[NONCE_SIZE];
		new SecureRandom().nextBytes(nonce);

		// Create a time-stamp request
		byte[] req = makeRequest(hash, nonce);
		if(req == null)
			return STERR_TS_REQ;

		// Connect to the time-stamp server
		String contentType = "application/timestamp-query";
		byte[] resp = PKI.httpConnect(url, req, contentType, userid, passwd);
		if(resp == null)
			return STERR_TS_CONNECT;

		// Parse the time-stamp response and obtain the token
		byte[] token = parseResponse(resp, nonce);
		if(token == null)
			return STERR_TS_RES;

		// Parse the time-stamp token
		int rc = setToken(token);
		if(rc != STERR_NO_ERROR)
			return rc;

		// Verify the nonce
		if(nonce_ != null)
		{
			// Some TSAs do not return a nonce; check it only when it is present in the response.
			if(!PKI.isEqual(nonce, nonce_))
				return STERR_TS_RES;
		}

		// Verify the hash value
		if(!PKI.isEqual(hash, msgImprint_))
			return STERR_TS_RES;

		return STERR_NO_ERROR;
	}

	/* Set the binary time-stamp token. */
	@Override
	public int setToken(byte[] token)
	{
		if(token == null)
		{
			// Clear state
			clear();
			return STERR_NO_ERROR;
		}

		// Parse
		int rc = parseToken(token);
		if(rc == STERR_NO_ERROR)
		{
			// Parsing succeeded
			token_ = token;
		}
		else
		{
			// Clear state after an error
			clear();
		}
		return rc;
	}

	/* Return whether a time-stamp token has been set. */
	@Override
	public boolean empty()
	{
		if(token_ == null)
			return true;
		return false;
	}

	/* Return the time-stamp time from the token as a string. */
	@Override
	public String getTimeStampDate()
	{
		if(empty())
			return null;
		return timeStampDate_;
	}

	/* Return the serial number from the time-stamp token as binary data. */
	@Override
	public byte[] getSerial()
	{
		if(empty())
			return null;
		return serial_;
	}

	/* Return the nonce from the time-stamp token as binary data. */
	@Override
	public byte[] getNonce()
	{
		if(empty())
			return null;
		return nonce_;
	}
	
	/* Return the algorithm of the messageImprint in the time-stamp token. */
	@Override
	public String getMsgImprintAlg()
	{
		if(empty())
			return null;
		return msgImprintAlg_;
	}

	/* Return the messageImprint from the time-stamp token as binary data. */
	@Override
	public byte[] getMsgImprint()
	{
		if(empty())
			return null;
		return msgImprint_;
	}

	/* Return the TSA certificate from the time-stamp token. */
	@Override
	public X509Certificate getSignerCert()
	{
		if(empty())
			return null;
		return tsaCert_;
	}

	/* Return all certificates contained in the time-stamp token as an array. */
	@Override
	public X509Certificate[] getAllCerts()
	{
		if(empty())
			return null;
		return certs_.toArray(new X509Certificate[0]);
	}

	/* Return a string summary of the time-stamp token. */
	@Override
	public String getInfo()
	{
		if(empty())
			return null;
		String info = "[TimeStamp]";
		if(empty())
		{
			info += "empty!";
			return info;
		}
		if(timeStampDate_ != null)
			info += "\n Date: " + timeStampDate_;
		if(msgImprintAlg_ != null)
			info += "\n HashAlg: " + msgImprintAlg_;
		if(msgImprint_ != null)
			info += "\n Hash: " + PKI.toHex(msgImprint_);
		if(tsaCert_ != null)
			info += "\n TSA: " + tsaCert_.getSubjectX500Principal().getName();
		if(serial_ != null)
			info += "\n Serial: " + PKI.toHex(serial_);
		if(nonce_ != null)
			info += "\n Nonce: " + PKI.toHex(nonce_);
		return info;
	}

	/* Return the time-stamp token as binary data. */
	@Override
	public byte[] getToken()
	{
		return token_;
	}

	/* Verify the time-stamp token signature and return the result. */
	@Override
	public int verify(byte[] hash)
	{

		try {
			PublicKey key = tsaCert_.getPublicKey();
			Signature signature = Signature.getInstance(signAlg_);
			signature.initVerify(key);
			signature.update(signedAtrb_);
			boolean rslt = signature.verify(signature_);
			if(!rslt)
				return STERR_TS_VERIFY;
		} catch (Exception e) {
			// Verification failed
			return STERR_TS_VERIFY;
		}

		if(!PKI.isEqual(hash, msgImprint_))
			return STERR_TS_DIGEST;
		return STERR_NO_ERROR;
	}

	/**
	 * Create time-stamp request data.
	 * <p>
	 * Creates and returns RFC 3161 request data in binary form for SHA-256 or SHA-512.
	 * 
	 * @param hash Hash value to be time-stamped (SHA-1: 20 bytes, SHA-256: 32 bytes, SHA-512: 64 bytes).
	 * @param nonce Nonce (random value), fixed at 8 bytes.
	 * @return Generated request data in binary form.
	 */
	public static byte[] makeRequest (
			byte[] hash,			// 32 or 64 bytes
			byte[] nonce			// 8 bytes
			)
	{
		byte[] req = null;

		// SHA-256 request data template
		byte[] sha256req = {
				0x30, 0x41,							// Request SEQUENCE (65 bytes)
				0x02, 0x01, 0x01,					// Version INTEGER (1 byte) value: 1
				0x30, 0x2f,							// MessageImprint SEQUENCE (47 bytes)
				0x30, 0x0b,							// AlgorithmOID SEQUENCE (11 byte)
				0x06, 0x09,							// OID (9 bytes)
				0x60, (byte)0x86, 0x48, 0x01, 0x65,	// OIDSHA256 value: 2.16.840.1.101.3.4.2.1
				0x03, 0x04, 0x02, 0x01,
				0x04, 0x20,							// Hash OCTET STRING (32 bytes)
				0x00, 0x00, 0x00, 0x00, 0x00,		// Placeholders for Hash (+22 bytes)
				0x00, 0x00, 0x00, 0x00, 0x00,		// 10
				0x00, 0x00, 0x00, 0x00, 0x00,		// 15
				0x00, 0x00, 0x00, 0x00, 0x00,		// 20
				0x00, 0x00, 0x00, 0x00, 0x00,		// 25
				0x00, 0x00, 0x00, 0x00, 0x00,		// 30
				0x00, 0x00,							// 35
				0x02, 0x08,							// Nonce INTEGER (8 bytes)
				0x00, 0x00,	0x00, 0x00, 0x00,		// Placeholders for Nonce (+56 bytes)
				0x00, 0x00, 0x00,					// 8
				0x01, 0x01,	(byte)0xff				// RequestCertificate BOOLEAN (1 byte) value: true
		};

		// SHA-512 request data template
		byte[] sha512req = {
				0x30, 0x61,							// Request SEQUENCE (97 bytes)
				0x02, 0x01, 0x01,					// Version INTEGER (1 byte) value: 1
				0x30, 0x4f,							// MessageImprint SEQUENCE (79 bytes)
				0x30, 0x0b,							// AlgorithmOID SEQUENCE (11 byte)
				0x06, 0x09,							// OID (9 bytes)
				0x60, (byte)0x86, 0x48, 0x01, 0x65,	// OIDSHA512 value: 2.16.840.1.101.3.4.2.3
				0x03, 0x04, 0x02, 0x03,
				0x04, 0x40,							// Hash OCTET STRING (64 bytes)
				0x00, 0x00, 0x00, 0x00, 0x00,		// Placeholders for Hash (+22 bytes)
				0x00, 0x00, 0x00, 0x00, 0x00,		// 10
				0x00, 0x00, 0x00, 0x00, 0x00,		// 15
				0x00, 0x00, 0x00, 0x00, 0x00,		// 20
				0x00, 0x00, 0x00, 0x00, 0x00,		// 25
				0x00, 0x00, 0x00, 0x00, 0x00,		// 30
				0x00, 0x00, 0x00, 0x00, 0x00,		// 35
				0x00, 0x00, 0x00, 0x00, 0x00,		// 40
				0x00, 0x00, 0x00, 0x00, 0x00,		// 45
				0x00, 0x00, 0x00, 0x00, 0x00,		// 50
				0x00, 0x00, 0x00, 0x00, 0x00,		// 55
				0x00, 0x00, 0x00, 0x00, 0x00,		// 60
				0x00, 0x00, 0x00, 0x00,				// 64
				0x02, 0x08,							// Nonce INTEGER (8 bytes)
				0x00, 0x00,	0x00, 0x00, 0x00,		// Placeholders for Nonce (+88 bytes)
				0x00, 0x00, 0x00,					// 8
				0x01, 0x01,	(byte)0xff				// RequestCertificate BOOLEAN (1 byte) value: true
		};

		try {
			if( hash.length == 64 ) {
				// SHA-512
				req = sha512req;
	            System.arraycopy( hash, 0, req, 22, hash.length );			// Set the hash value
	            if( nonce.length == NONCE_SIZE )
	            	System.arraycopy( nonce, 0, req, 88, nonce.length );	// Set the nonce value
			} else if( hash.length == 32 ) {
				// SHA-256
				req = sha256req;
	            System.arraycopy( hash, 0, req, 22, hash.length );			// Set the hash value
	            if( nonce.length == NONCE_SIZE )
	            	System.arraycopy( nonce, 0, req, 56, nonce.length );	// Set the nonce value
			} else {
				// ERROR
				return req;
			}
		} catch (Exception e) {
       	    System.out.println(e);
       	    req = null;
		}
		return req;
	}

	/**
	 * Parse time-stamp response data.
	 * <p>
	 * Parses RFC 3161 response data in binary form and returns the time-stamp token.
	 * 
	 * @param res Binary response data returned by the time-stamp server.
	 * @param nonce Nonce (random value), 8 bytes.
	 * @return The retrieved time-stamp token in binary form, or null on error.
	 */
	public static byte[] parseResponse (
			byte[] res,
			byte[] nonce			// 8 bytes
			)
	{
		int status = 0;
		byte[] tst = null;
		if( res == null )
			return null;
		int res_len = res.length;

		try {
			int len = -1;
			if( res_len < 2 )
				throw new Exception("res too short");

			ASN1_OBJ tsr, obj, obj2;
			tsr = PKI.parseObj(res, 0);
			if(tsr == null)
				throw new Exception("TimeStampResponse parse error");
			if(tsr.tag_ != DERTag.SEQUENCE || tsr.construct_ != true)
				throw new Exception("TimeStampResponse format error 1");
			// Parse TimeStampResponse
			obj = PKI.parseObj(tsr.value_, 0);
			if(obj == null)
				throw new Exception("TimeStampResponse format error 2");
			if(obj.tag_ != DERTag.SEQUENCE || obj.construct_ != true)
				throw new Exception("TimeStampResponse format error 3");
			// Obtain the status
			obj2 = PKI.parseObj(obj.value_, 0);
			if(obj2 == null)
				throw new Exception("TimeStampResponse format error 4");
			if(obj2.tag_ != DERTag.INTEGER)
				throw new Exception("TimeStampResponse format error 5");
			for( int j=obj2.len_-1; j>=0; j-- ) {
				status |= (obj2.value_[j] & 0xff) << ( 8 * j );
			}
			if( status != TSResStatus.GRANTED && status != TSResStatus.GRANT_W_MODS )
				throw new Exception("invalid server res status = " + status);	// The server returned an error

			// The remaining data is the time-stamp token
			len = tsr.len_ - obj.pos_;
			if( len <= 0 )
				throw new Exception("TimeStampResponse format error 6");
			tst = new byte[len];
            System.arraycopy( tsr.value_, obj.pos_, tst, 0, len );	// Copy the TST

		} catch (Exception e) {
       	    System.out.println(e);
//	    	System.out.println("Response parsing error");
		}
		return tst;
	}

	/* Parse the time-stamp token. */
	private int parseToken (byte[] token)
	{
		int rc = STERR_NO_ERROR;
		if(token == null)
			return STERR_INVALID_TST;

		try {
			ASN1_OBJ tst, obj, obj2, obj3, obj4;
			tst = PKI.parseObj(token, 0);
			if(tst == null || tst.tag_ != DERTag.SEQUENCE || tst.construct_ != true)
				throw new Exception("TimeStampToken parse error");

			// ContentInfo.contentType
			obj = PKI.parseObj(tst.value_, 0);
			if(obj == null || obj.tag_ != DERTag.OBJECT_IDENTIFIER || !PKI.isOID(obj.value_, OID.SIGNED_DATA))
				throw new Exception("TimeStampToken format error 1");

			// ContentInfo.content [0]
			obj = PKI.parseObj(tst.value_, obj.pos_);
			if(obj == null || obj.class_ != DERHead.CLS_CONTEXTSPECIFIC || obj.tag_ != 0 || obj.construct_ != true)
				throw new Exception("TimeStampToken format error 2");

			// SignedData
			obj = PKI.parseObj(obj.value_, 0);
			if(obj == null || obj.tag_ != DERTag.SEQUENCE || obj.construct_ != true)
				throw new Exception("TimeStampToken format error 3");

			// version
			obj2 = PKI.parseObj(obj.value_, 0);
			if(obj2 == null || obj2.tag_ != DERTag.INTEGER || obj2.construct_ != false)
				throw new Exception("TimeStampToken format error 4");

			// digestAlgorithms
			obj2 = PKI.parseObj(obj.value_, obj2.pos_);
			if(obj2 == null || obj2.tag_ != DERTag.SET || obj2.construct_ != true)
				throw new Exception("TimeStampToken format error 5");

			// encapContentInfo
			obj2 = PKI.parseObj(obj.value_, obj2.pos_);
			if(obj2 == null || obj2.tag_ != DERTag.SEQUENCE || obj2.construct_ != true)
				throw new Exception("TimeStampToken format error 6");

			obj3 = PKI.parseObj(obj2.value_, 0);			// eContentType
			if(obj3 == null || obj3.tag_ != DERTag.OBJECT_IDENTIFIER || !PKI.isOID(obj3.value_, OID.TIMESTAMP_TOKEN))
				throw new Exception("TimeStampToken format error 7");

			obj3 = PKI.parseObj(obj2.value_, obj3.pos_);	// eContent [0]
			if(obj3 == null || obj3.class_ != DERHead.CLS_CONTEXTSPECIFIC || obj3.tag_ != 0 || obj3.construct_ != true)
				throw new Exception("TimeStampToken format error 8");

			obj4 = PKI.parseObj(obj3.value_, 0);			// OCTET STRING(TSTInfo)
			if(obj4 == null || obj4.tag_ != DERTag.OCTET_STRING || obj4.construct_ != false)
				throw new Exception("TimeStampToken format error 9");

			rc = parseTSTInfo(obj4.value_);
			if(rc != STERR_NO_ERROR)
				return rc;

			// Next element after encapContentInfo
			if(obj.value_.length <= obj2.pos_)
				throw new Exception("TimeStampToken format error 10");

			obj2 = PKI.parseObj(obj.value_, obj2.pos_);
			if(obj2 == null)
				throw new Exception("TimeStampToken format error 11");

			// certificates [0] and crls [1] are optional
			while(obj2 != null && obj2.class_ == DERHead.CLS_CONTEXTSPECIFIC)
			{
				if(obj2.tag_ == 0)
				{
					// certificates
					obj3 = new ASN1_OBJ();
					obj3.pos_ = 0;
					while(obj2.value_.length > obj3.pos_)
					{
						boolean body = true;	// Return the complete object rather than only its value
						obj3 = PKI.parseObj(obj2.value_, obj3.pos_, body);
						if(obj3 == null || obj3.tag_ != DERTag.SEQUENCE || obj3.construct_ != true)
							throw new Exception("TimeStampToken cert error");

						try {
							CertificateFactory cf = CertificateFactory.getInstance("X.509");
							ByteArrayInputStream bais = new ByteArrayInputStream(obj3.value_);
							X509Certificate cert = (X509Certificate)cf.generateCertificate(bais);
							certs_.add(cert);
						} catch (CertificateException e) {
							// Treat a non-certificate element as an error rather than ignoring it
							throw new Exception("TimeStampToken cert parse error");
						}
					}
				}
				else if(obj2.tag_ == 1)
				{
					// CRLs (not supported; skip)
				}
				else
				{
					throw new Exception("TimeStampToken format error 12");
				}

				if(obj.value_.length <= obj2.pos_) {
					obj2 = null;
					break;
				}
				obj2 = PKI.parseObj(obj.value_, obj2.pos_);
			}

			// signerInfos
			if(obj2 == null || obj2.tag_ != DERTag.SET || obj2.construct_ != true)
				throw new Exception("TimeStampToken format error 14");

			rc = parseSignerInfo(obj2.value_);

		} catch (Exception e) {
	   	    System.out.println(e);
			rc = STERR_INVALID_TST;
		}

		return rc;
	}

	/* Parse TSTInfo data. */
	private int parseTSTInfo (byte[] info)
	{
		int rc = STERR_NO_ERROR;
		if(info == null)
			return STERR_INVALID_TSTINFO;

		tstInfo_ = null;
		serial_ = null;
		nonce_ = null;
		msgImprintAlg_ = null;
		msgImprint_ = null;
		try {
			ASN1_OBJ tstinfo, obj, obj2, obj3;
			tstinfo = PKI.parseObj(info, 0);
			if(tstinfo == null || tstinfo.tag_ != DERTag.SEQUENCE || tstinfo.construct_ != true)
				throw new Exception("TSTInfo parse error");
			// version
			obj = PKI.parseObj(tstinfo.value_, 0);
			if(obj == null || obj.tag_ != DERTag.INTEGER || obj.construct_ != false)
				throw new Exception("TSTInfo format error 1");
			// policy
			obj = PKI.parseObj(tstinfo.value_, obj.pos_);
			if(obj == null || obj.tag_ != DERTag.OBJECT_IDENTIFIER || obj.construct_ != false)
				throw new Exception("TSTInfo format error 2");
			// messageImprint info
			obj = PKI.parseObj(tstinfo.value_, obj.pos_);
			if(obj == null || obj.tag_ != DERTag.SEQUENCE || obj.construct_ != true)
				throw new Exception("TSTInfo format error 3");
			// hash algorithm
			obj2 = PKI.parseObj(obj.value_, 0);
			if (obj2 == null || obj2.tag_ != DERTag.SEQUENCE || obj2.construct_ != true)
			    throw new Exception("TSTInfo format error 4");

			obj3 = PKI.parseObj(obj2.value_, 0); // hash alg OID
			if (obj3 == null || obj3.tag_ != DERTag.OBJECT_IDENTIFIER || obj3.construct_ != false)
			    throw new Exception("TSTInfo format error 5");
			msgImprintAlg_ = getHashAlgName(obj3.value_);
			// messageImprint
			obj2 = PKI.parseObj(obj.value_, obj2.pos_);
			if(obj2 == null || obj2.tag_ != DERTag.OCTET_STRING || obj2.construct_ != false)
				throw new Exception("TSTInfo format error 6");
			msgImprint_ = obj2.value_;
			// serialNumber
			obj = PKI.parseObj(tstinfo.value_, obj.pos_);
			if(obj == null || obj.tag_ != DERTag.INTEGER || obj.construct_ != false)
				throw new Exception("TSTInfo format error 7");
			serial_ = obj.value_;
			// genTime
			obj = PKI.parseObj(tstinfo.value_, obj.pos_);
			if(obj == null || obj.tag_ != DERTag.GENERALIZED_TIME || obj.construct_ != false)
				throw new Exception("TSTInfo format error 8");
			timeStampDate_ = PKI.toDTF(new String(obj.value_));
			// Parse optional fields
			obj = PKI.parseObj(tstinfo.value_, obj.pos_);
			if(obj == null)
				return rc;
			if(obj.tag_ == DERTag.SEQUENCE)
			{
				// Accuracy (skip)
				obj = PKI.parseObj(tstinfo.value_, obj.pos_);
				if(obj == null)
					return rc;				
			}
			if(obj.tag_ == DERTag.BOOLEAN)
			{
				// Ordering (skip)
				obj = PKI.parseObj(tstinfo.value_, obj.pos_);
				if(obj == null)
					return rc;				
			}
			// Expected to be the nonce
			if(obj.tag_ == DERTag.INTEGER)
				nonce_ = obj.value_;
			// Further parsing is omitted
		} catch (Exception e) {
       	    System.out.println(e);
//	    	System.out.println("Response parsing error");
			rc = STERR_INVALID_TSTINFO;
		}
		if(rc == STERR_NO_ERROR)
			tstInfo_ = info;
		return rc;
	}
	private static String getHashAlgName(byte[] oid) {
	    if (PKI.isOID(oid, OID.SHA_256)) return "S256";
	    if (PKI.isOID(oid, OID.SHA_384)) return "S384";
	    if (PKI.isOID(oid, OID.SHA_512)) return "S512";
	    if (PKI.isOID(oid, OID.SHA_1))   return "SHA1";
	    return "unknown";
	}

	/* Encode a DER length. */
	private static byte[] encodeDerLength(int len)
	{
		if(len < 0)
			return null;

		if(len < 0x80) {
			return new byte[] { (byte)len };
		}
		else if(len <= 0xFF) {
			return new byte[] { (byte)0x81, (byte)len };
		}
		else if(len <= 0xFFFF) {
			return new byte[] {
				(byte)0x82,
				(byte)((len >> 8) & 0xFF),
				(byte)(len & 0xFF)
			};
		}
		else if(len <= 0xFFFFFF) {
			return new byte[] {
				(byte)0x83,
				(byte)((len >> 16) & 0xFF),
				(byte)((len >> 8) & 0xFF),
				(byte)(len & 0xFF)
			};
		}
		else {
			return new byte[] {
				(byte)0x84,
				(byte)((len >> 24) & 0xFF),
				(byte)((len >> 16) & 0xFF),
				(byte)((len >> 8) & 0xFF),
				(byte)(len & 0xFF)
			};
		}
	}

	/* Rebuild [0] IMPLICIT SignedAttributes as DER-encoded SET OF Attribute. */
	private static byte[] toDerSignedAttrs(ASN1_OBJ ctxObj) throws Exception
	{
		if(ctxObj == null)
			throw new Exception("signedAttrs is null");
		if(ctxObj.class_ != DERHead.CLS_CONTEXTSPECIFIC || ctxObj.tag_ != 0 || !ctxObj.construct_)
			throw new Exception("signedAttrs is not [0] IMPLICIT");

		byte[] len = encodeDerLength(ctxObj.len_);
		if(len == null)
			throw new Exception("signedAttrs length encode error");

		byte[] der = new byte[1 + len.length + ctxObj.value_.length];
		int p = 0;
		der[p++] = (byte)(DERTag.SET | DERHead.CONSTRUCTED);   // 0x31
		System.arraycopy(len, 0, der, p, len.length);
		p += len.length;
		System.arraycopy(ctxObj.value_, 0, der, p, ctxObj.value_.length);

		return der;
	}

	/* Parse SignerInfo data. */
	private int parseSignerInfo (byte[] info)
	{
		int rc = STERR_NO_ERROR;
		if(info == null)
			return STERR_INVALID_SIGNINFO;

		try {
			ASN1_OBJ signerinfo, obj, obj2;
			signerinfo = PKI.parseObj(info, 0);
			if(signerinfo == null || signerinfo.tag_ != DERTag.SEQUENCE || signerinfo.construct_ != true)
				throw new Exception("SignerInfo parse error");

			// version
			obj = PKI.parseObj(signerinfo.value_, 0);
			if(obj == null || obj.tag_ != DERTag.INTEGER || obj.construct_ != false)
				throw new Exception("SignerInfo format error 1");

			// sid
			obj = PKI.parseObj(signerinfo.value_, obj.pos_);
			if(obj == null || obj.tag_ != DERTag.SEQUENCE || obj.construct_ != true)
				throw new Exception("SignerInfo format error 2");

			// digestAlgorithm
			obj = PKI.parseObj(signerinfo.value_, obj.pos_);
			if(obj == null || obj.tag_ != DERTag.SEQUENCE || obj.construct_ != true)
				throw new Exception("SignerInfo format error 3");

			obj2 = PKI.parseObj(obj.value_, 0);	// digest alg OID
			if(obj2 == null || obj2.tag_ != DERTag.OBJECT_IDENTIFIER || obj2.construct_ != false)
				throw new Exception("SignerInfo format error 4");

			// Determine only the digest algorithm here; determine the signature algorithm later from signatureAlgorithm.
			if(PKI.isOID(obj2.value_, OID.SHA_256)) {
				hashAlg_ = "SHA-256";
			} else if(PKI.isOID(obj2.value_, OID.SHA_384)) {
				hashAlg_ = "SHA-384";
			} else if(PKI.isOID(obj2.value_, OID.SHA_512)) {
				hashAlg_ = "SHA-512";
			} else if(PKI.isOID(obj2.value_, OID.SHA_1)) {
				hashAlg_ = "SHA-1";
			} else {
				throw new Exception("unknown digest algorithm");
			}

			// signedAttrs [0] IMPLICIT SignedAttributes OPTIONAL
			obj = PKI.parseObj(signerinfo.value_, obj.pos_, true);
			if(obj == null)
				throw new Exception("SignerInfo format error 5");

			if(obj.class_ == DERHead.CLS_CONTEXTSPECIFIC && obj.tag_ == 0)
			{
				// Because parseObj(..., true) is used, value_ contains the complete [0] + length + value encoding.
				// For signature verification, replace only the outer tag with SET.
				signedAtrb_ = obj.value_.clone();
				signedAtrb_[0] = (byte)(DERTag.SET | DERHead.CONSTRUCTED);

				rc = parseSignedAtrb(signedAtrb_);
				if(rc != STERR_NO_ERROR)
					return rc;

				obj = PKI.parseObj(signerinfo.value_, obj.pos_);
				if(obj == null)
					throw new Exception("SignerInfo format error 5-2");
			}

			// signatureAlgorithm
			if(obj == null || obj.tag_ != DERTag.SEQUENCE || obj.construct_ != true)
				throw new Exception("SignerInfo format error 6");

			obj2 = PKI.parseObj(obj.value_, 0);	// sign alg OID
			if(obj2 == null || obj2.tag_ != DERTag.OBJECT_IDENTIFIER || obj2.construct_ != false)
				throw new Exception("SignerInfo format error 7");

			if(PKI.isOID(obj2.value_, OID.RSA_ENC)) {
				if("SHA-256".equals(hashAlg_))
					signAlg_ = "SHA256withRSA";
				else if("SHA-384".equals(hashAlg_))
					signAlg_ = "SHA384withRSA";
				else if("SHA-512".equals(hashAlg_))
					signAlg_ = "SHA512withRSA";
				else if("SHA-1".equals(hashAlg_))
					signAlg_ = "SHA1withRSA";
				else
					throw new Exception("unsupported RSA digest algorithm");
			}
			else if(PKI.isOID(obj2.value_, OID.ECDSA_WITH_SHA256)) {
				signAlg_ = "SHA256withECDSA";
			}
			else if(PKI.isOID(obj2.value_, OID.ECDSA_WITH_SHA384)) {
				signAlg_ = "SHA384withECDSA";
			}
			else if(PKI.isOID(obj2.value_, OID.ECDSA_WITH_SHA512)) {
				signAlg_ = "SHA512withECDSA";
			}
			else {
				throw new Exception("unsupported signature algorithm");
			}

			// signature
			obj = PKI.parseObj(signerinfo.value_, obj.pos_);
			if(obj == null || obj.tag_ != DERTag.OCTET_STRING || obj.construct_ != false)
				throw new Exception("SignerInfo format error 8");
			signature_ = obj.value_;

		} catch (Exception e) {
	   	    System.out.println(e);
			rc = STERR_INVALID_SIGNINFO;
		}

		// Identify the TSA signing certificate
		tsaCert_ = null;
		for(int i=0; i<certs_.size(); i++)
		{
			X509Certificate cert = certs_.get(i);
			if(cert == null)
				continue;
			try {
				PublicKey key = cert.getPublicKey();
				Signature signature = Signature.getInstance(signAlg_);
				signature.initVerify(key);
				signature.update(signedAtrb_);
				boolean rslt = signature.verify(signature_);
				if(rslt)
				{
					tsaCert_ = cert;
					break;
				}
			} catch (Exception e) {
				// Try the next certificate
			}
		}

		if(tsaCert_ == null)
			rc = STERR_INVALID_TSACERT;

		return rc;
	}

	/* Parse SignedAttributes data. */
	private int parseSignedAtrb (byte[] atrb)
	{
		int rc = STERR_NO_ERROR;
		if(atrb == null)
			return STERR_INVALID_SIGNINFO;

		hash_ = null;
		try {
			ASN1_OBJ signatrb, obj, obj2, obj3;
			signatrb = PKI.parseObj(atrb, 0);
			if(signatrb == null || signatrb.tag_ != DERTag.SET || signatrb.construct_ != true)
				throw new Exception("SignedAtrb parse error");

			obj = new ASN1_OBJ();
			obj.pos_ = 0;
			while(obj.pos_ < signatrb.value_.length)
			{
				obj = PKI.parseObj(signatrb.value_, obj.pos_);
				if(obj == null || obj.tag_ != DERTag.SEQUENCE || obj.construct_ != true)
					throw new Exception("SignedAtrb attribute format error");

				obj2 = PKI.parseObj(obj.value_, 0);	// attrType
				if(obj2 == null || obj2.tag_ != DERTag.OBJECT_IDENTIFIER || obj2.construct_ != false)
					throw new Exception("SignedAtrb attrType error");

				if(!PKI.isOID(obj2.value_, OID.MESSAGE_DIGEST))
					continue;

				obj2 = PKI.parseObj(obj.value_, obj2.pos_);	// attrValues SET
				if(obj2 == null || obj2.tag_ != DERTag.SET || obj2.construct_ != true)
					throw new Exception("SignedAtrb attrValues error");

				obj3 = PKI.parseObj(obj2.value_, 0);	// OCTET STRING
				if(obj3 == null || obj3.tag_ != DERTag.OCTET_STRING || obj3.construct_ != false)
					throw new Exception("SignedAtrb messageDigest error");

				hash_ = obj3.value_;
				break;
			}
		}
		catch (Exception e) {
	   	    System.out.println(e);
			rc = STERR_INVALID_TSTINFO;
		}

		if(hash_ == null)
			return STERR_INVALID_SIGNINFO;

		byte[] calcHash = PKI.getHash(tstInfo_, hashAlg_);
		if(calcHash == null)
			return STERR_INVALID_SIGNINFO;

		if(!PKI.isEqual(calcHash, hash_))
			return STERR_TSTINFO_DIGEST;

		return rc;
	}

	// ---------------------------------------------------------------------------
    // Time-stamp response status.
	public interface TSResStatus {
	    public static final int	GRANTED			= 0;	// Includes a TST
	    public static final int	GRANT_W_MODS	= 1;	// Includes a TST and private extensions
	    public static final int	REJECTION		= 2;	// Does not include a TST; request was rejected
	    public static final int	WAITING			= 3;	// Does not include a TST; includes only a receipt
	    public static final int	REVOCAT_WARN	= 4;	// Does not include a TST; the TSU certificate is close to revocation
	    public static final int	REVOCAT_NOTF	= 5;	// Does not include a TST; the TSU certificate has been revoked
	}

    // ---------------------------------------------------------------------------
	// ASN.1 definition of a time-stamp token
	/*

		// ------------------------------------------------------------------------------
		// The following is based on Time-Stamp Protocol (RFC 3161).

		TimeStampToken ::= ContentInfo
		    -- contentType is id-signedData as defined in [CMS].
		    -- content is SignedData as defined in [CMS].
		    -- The eContentType in SignedData is id-ct-TSTInfo.
		    -- The eContent in SignedData is TSTInfo.

		TSTInfo ::= SEQUENCE { 
		    version INTEGER { v1(1) }, 
		    policy TSAPolicyId, 
		    messageImprint MessageImprint, 
		    -- It MUST contain the same value as the corresponding field in TimeStampReq.
		    serialNumber INTEGER, 
		    -- A time-stamp user MUST be prepared to accommodate integers up to 160 bits.
		    genTime GeneralizedTime, 
		    accuracy Accuracy OPTIONAL, 
		    ordering BOOLEAN DEFAULT FALSE, 
		    nonce INTEGER OPTIONAL, 
		    -- If TimeStampReq contains the same field, it MUST have the same value.
		    tsa [0] GeneralName OPTIONAL, 
		    extensions [1] IMPLICIT Extensions OPTIONAL }

		Accuracy ::= SEQUENCE { 
		    seconds INTEGER OPTIONAL, 
		    millis [0] INTEGER (1..999) OPTIONAL, 
		    micros [1] INTEGER (1..999) OPTIONAL }

		SignedData ::= SEQUENCE {
		    version CMSVersion,
		    digestAlgorithms DigestAlgorithmIdentifiers,
		    encapContentInfo EncapsulatedContentInfo,
		    certificates [0] IMPLICIT CertificateSet OPTIONAL,
		    crls [1] IMPLICIT CertificateRevocationLists OPTIONAL,
		    signerInfos SignerInfos }

		DigestAlgorithmIdentifiers ::= SET OF DigestAlgorithmIdentifier

		// ------------------------------------------------------------------------------
		// The following is based on CMS (RFC 3852).

		SignerInfos ::= SET OF SignerInfo

		EncapsulatedContentInfo ::= SEQUENCE {
		    eContentType ContentType,
		    eContent [0] EXPLICIT OCTET STRING OPTIONAL }

		ContentType ::= OBJECT IDENTIFIER

		SignerInfo ::= SEQUENCE {
			version               CMSVersion,
			sid                   SignerIdentifier,
			digestAlgorithm       DigestAlgorithmIdentifier,
			signedAttrs           [0] IMPLICIT SignedAttributes OPTIONAL,
			signatureAlgorithm    SignatureAlgorithmIdentifier,
			signature             SignatureValue,
			unsignedAttrs         [1] IMPLICIT UnsignedAttributes OPTIONAL }

		SignerIdentifier ::= CHOICE {
			issuerAndSerialNumber IssuerAndSerialNumber,
			subjectKeyIdentifier  [0] SubjectKeyIdentifier }

		SignedAttributes ::= SET SIZE (1..MAX) OF Attribute

		UnsignedAttributes ::= SET SIZE (1..MAX) OF Attribute

		Attribute ::= SEQUENCE {
			attrType     OBJECT IDENTIFIER,
			attrValues   SET OF AttributeValue }

		AttributeValue ::= ANY

		SignatureValue ::= OCTET STRING

	  */

}
