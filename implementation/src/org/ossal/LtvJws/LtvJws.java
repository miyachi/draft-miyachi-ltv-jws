/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package org.ossal.LtvJws;

import java.io.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.*;
import java.security.cert.Certificate;		// Explicit import for clarity
import java.security.cert.X509Certificate;	// Explicit import for clarity
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.time.OffsetDateTime;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.core.JsonProcessingException;

/**
 * LtvJws : LtvJws main implement class.
 * @author miyachi
 *
 */
public class LtvJws implements ILtvJws {

	/** Private fields.
	 */
	private String name_ = null;				// Name
	private int level_ = LEVEL_NONE;			// Signature level
	private String signAlg_ = null;				// Signature algorithm
	private String hashAlg_ = null;				// Hash algorithm
	private String rootDir_ = null;				// Base root directory
	private List<LJRef> refs_ = null;
	/* JSON */
	private ObjectMapper om_ = new ObjectMapper();
	// JWS
	private String payload_ = null;
	private String protected_ = null;
	private String signature_ = null;
	private JsonNode header_ = null;
	// Under header.ltv
	private String timestamp_ = null;
	private LJTimestamp sigTs_ = null;
	private String signing_ = null;
	private LJValidations signingValids_ = null;
	// Under header.ltv.archive (archive timestamps are not yet supported)
	private List<String> arcTs_ = null;
	// Under protected.ltv
	private Instant signingTime_ = null;
	private LJSigningCert signingCert_ = null;
	// Verification
	private List<X509Certificate> trusts_ = null;

	// Extended Key Usage OID required for a TSA certificate (RFC 3161).
	private static final String EKU_TIME_STAMPING = "1.3.6.1.5.5.7.3.8";

	/* --------------------------------------------------------------------------- */

	/* LTV-JWS signingCert class */
    private static final class LJSigningCert {
    	public String hashAlg_ = null;
    	public String hashValue_ = null;
    	public X509Certificate cert_ = null;
        LJSigningCert() {
        }
        void setHash(String hashAlg, String hashValue) {
        	this.hashAlg_ = hashAlg;
        	this.hashValue_ = hashValue;
        }
        void setCert(X509Certificate cert) {
        	this.cert_ = cert;
        }
    }

	/* LTV-JWS validasion class */
    private static final class LJValidations {
		public List<X509Certificate> certs_ = new ArrayList<>();;
		public List<X509CRL> crls_ = new ArrayList<>();;
		public List<byte[]> ocsps_ = new ArrayList<>();;	// OCSP has no Java standard representation; stored as binary for now (unsupported)
    }

	/* LTV-JWS timestamp class */
    private static final class LJTimestamp {
    	TimeStamp tst_ = new TimeStamp();
    	LJValidations valids_ = null;
    	Instant tstTime_ = null;
    	void setValids(LJValidations valids) {
    		if(valids == null)
    			valids_ = new LJValidations();
    		valids_ = valids;
    	}
    }

	/* LTV-JWS ref class */
    private static final class LJRef {
		String uri_ = null;
		String hashAlg_ = null;
		String hashValue_ = null;
		String type_ = null;
        LJRef(String uri, String hashAlg, String hashValue, String type) {
        	this.uri_ = uri;
        	this.hashAlg_ = hashAlg;
        	this.hashValue_ = hashValue;
        	this.type_ = type;
        }
		boolean isJwsRef() {
			return "jws".equalsIgnoreCase(type_);
		}
    }

	/* --------------------------------------------------------------------------- */
	/* Constructors and related methods */

	/* Version */
	public static String version() {
		return "V1.0.R1";
	}

	/* Constructor */
	public LtvJws(String name) {
		clear();
		name_ = name;
	}

	/* Clear */
	@Override
	public void clear() {
		clearLastError();
		level_ = LEVEL_NONE;
		signAlg_ = null;
		hashAlg_ = null;
		rootDir_ = null;
		refs_ = null;
		refs_ = new ArrayList<>();
		payload_ = null;
		protected_ = null;
		signature_ = null;
		header_ = null;
		timestamp_ = null;
		sigTs_ = null;
		signing_ = null;
		signingValids_ = null;
		arcTs_ = null;
		arcTs_ = new ArrayList<>();
		signingTime_ = null;
		signingCert_ = null;
	}

	/** Adds a trusted root certificate.
	 * The certificate is used as a trust anchor during verification.
	 * @param certBin DER-encoded certificate to add
	 */
	public void addTrust(byte[] certBin) {
		if(certBin == null || certBin.length <= 0)
			return;
		try {
			X509Certificate cert = parseCert(certBin);
			if(cert == null)
				return;
			if(trusts_ == null)
				trusts_ = new ArrayList<>();
			trusts_.add(cert);
			String subject = cert.getSubjectX500Principal().getName();
//			System.out.println("add Trust: " + subject);
		} catch(Exception e) {
		}
	}

	/* Log position string */
	private String pos(String sub) {
		String str;
		if(name_ != null)
			str = name_;
		else
			str = "Sig";
		if(sub != null)
			str += "." + sub;
		return str;
	}

	/* Hash display string */
	private String hashStr(String hashType, String hashValue) {
		return hashType + ": " + hashValue;
	}

	/* JSON display (pretty-printed for readability) */
	public String getJson(String b64url) {
	    try {
	        // Base64URL decode
	        byte[] decoded = Base64.getUrlDecoder().decode(b64url);
	        String json = new String(decoded, StandardCharsets.UTF_8);

	        // Pretty-print JSON
	        JsonNode node = om_.readTree(json);

	        return getJson(node);
	    } catch (Exception e) {
	        return "Invalid Base64URL: " + e.getMessage();
	    }
	}
	public String getJson(JsonNode node) {
	    try {
	        return om_.writerWithDefaultPrettyPrinter().writeValueAsString(node);
	    } catch (Exception e) {
	        return "Invalid JSON: " + e.getMessage();
	    }
	}

	/* --------------------------------------------------------------------------- */
	/* Set signed JSON */
	
	/* Sets signed JSON and checks the JWS structure and signature level. */
	@Override
	public LJVResult set(byte[] json, int vFlag) {
		LJVResult rc = new LJVResult();
		List<LJVLog> logs = new ArrayList<>();
		String pos = pos("set parsing");

		clear();
		rc.status_ = LJVL_OK;
        try {
        	// root
			JsonNode root = om_.readTree(json);
			payload_ = getText(root, JWS_PAYLOAD);
			protected_ = getText(root, JWS_PROTECTED);
			signature_ = getText(root, JWS_SIGNATURE);
			header_ = root.path(JWS_HEADER);
			if((vFlag & LJVF_DEBUG_JSON) != 0) {
				// JSON display
		        try {
			        JsonNode node = om_.readTree(decB64Url(payload_));
					String payloadJson = getJson(payload_);
					logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "// payload_\n" + payloadJson));
					String protectedJson = getJson(protected_);
					logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "// protected_\n" + protectedJson));
		        	String headerJson = getJson(header_);
					logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "// header_\n" + headerJson));
			    } catch(IllegalArgumentException e) {
					logs.add(new LJVLog(LJVL_FATAL, LJSERR_JSON_PARSE, pos, "JSON error while reading JWS"));
					rc.status_ = LJVL_FATAL;
					rc.logs_ = logs.toArray(new LJVLog[0]);
					return rc;
			    } catch(IOException e) {
					logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos, "I/O error while reading JWS"));
					rc.status_ = LJVL_FATAL;
					rc.logs_ = logs.toArray(new LJVLog[0]);
					return rc;
			    }
			}
			if((vFlag & LJVF_DEBUG_INFO) != 0) {
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "JWS set successfully"));
			}
			if((vFlag & LJVF_DEBUG_FILE) != 0) {
				writeBinary(name_ + "-payload.json", decB64Url(payload_));					// JSON output
				writeBinary(name_ + "-protected.json", decB64Url(protected_));				// JSON output
				writeBinary(name_ + "-signature.bin", decB64Url(signature_));				// JSON output
			}
		} catch (IllegalArgumentException e) {
			// Invalid JWS
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_JWS, pos, "JWS format error while reading JWS (not a JWS)"));
			rc.status_ = LJVL_FATAL;
        } catch (JsonProcessingException e) {
            // Invalid JSON format
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_JSON, pos, "JSON format error while reading JWS (not JSON)"));
			rc.status_ = LJVL_FATAL;
        } catch (IOException e) {
            // I/O error (normally unreachable here)
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos, "I/O error while reading JWS"));
			rc.status_ = LJVL_FATAL;
        }
		rc.logs_ = logs.toArray(new LJVLog[0]);
		return rc;
	}
	
	/* Load signed JSON */
	@Override
	public LJVResult load(String uri, int vFlag) {
		String pos = pos("load parsing");
		byte[] bin = getBinary(uri);
		if(bin == null) {
			LJVResult rc = new LJVResult();
			List<LJVLog> logs = new ArrayList<>();
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_FILE_READ, pos, "File read error: " + uri ));
			rc.logs_ = logs.toArray(new LJVLog[0]);
			rc.status_ = LJVL_FATAL;
			return rc;
		}
		return set(bin, vFlag);
	}

	/* --------------------------------------------------------------------------- */
	/* Verify the signature */
//	@SuppressWarnings("unchecked")
	@Override
	public LJVResult verifySign(int vFlag) {
		LJVResult rc = new LJVResult();
		List<LJVLog> logs = new ArrayList<>();

		// ----- Parsing
		int err = parseProtected(vFlag, logs);
		if(err == LJVL_ERROR || err == LJVL_FATAL) {
			rc.status_ = err;
			rc.valid_ = LJVS_INVALID;
			rc.logs_ = logs.toArray(new LJVLog[0]);
			return rc;
		}

		err = parsePayload(vFlag, logs);
		if(err == LJVL_ERROR || err == LJVL_FATAL) {
			rc.status_ = err;
			rc.valid_ = LJVS_INVALID;
			rc.logs_ = logs.toArray(new LJVLog[0]);
			return rc;
		}

		err = parseHeader(vFlag, logs);
		if(err == LJVL_ERROR || err == LJVL_FATAL) {
			rc.status_ = err;
			rc.valid_ = LJVS_INVALID;
			rc.logs_ = logs.toArray(new LJVLog[0]);
			return rc;
		}

		// ----- Tamper verification
		err = validJws(vFlag, logs, rc);
		if(err == LJVL_FATAL) {
			rc.logs_ = logs.toArray(new LJVLog[0]);
			return rc;
		}

		err = validRefs(vFlag, logs, rc);
		if(err == LJVL_FATAL) {
			rc.logs_ = logs.toArray(new LJVLog[0]);
			return rc;
		}

		err = validEsT(vFlag, logs, rc);
		if(err == LJVL_FATAL) {
			rc.logs_ = logs.toArray(new LJVLog[0]);
			return rc;
		}

		// ----- PKI verification
		err = verifyJws(vFlag, logs, rc);
		if(err == LJVL_FATAL) {
			rc.logs_ = logs.toArray(new LJVLog[0]);
			return rc;
		}

		err = verifyEsT(vFlag, logs, rc);
		if(err == LJVL_FATAL) {
			rc.logs_ = logs.toArray(new LJVLog[0]);
			return rc;
		}

		rc.logs_ = logs.toArray(new LJVLog[0]);
		return rc;
	}

	/** Returns an array of JWS reference targets in the signature.
	 * Returns the URIs of JWS files used for chained signatures.
	 * Available after {@link #verifySign(int)}.
	 * @return an array of referenced JWS URIs
	 */
	@Override
	public String[] getJwsRefs()
	{
		List<String> refs = new ArrayList<>();
		if(refs_ != null) {
			for(int i=0; i<refs_.size(); i++) {
	            if(refs_.get(i).isJwsRef())
	            	refs.add(refs_.get(i).uri_);
			}
		}
		return refs.toArray(new String[0]);
	}

	/** Embeds validation information in an LTV-JWS.
	 * Available after {@code verifySign} returns {@code LJVS_VALID}.
	 * @return the validation result; {@code LJVResult.status_} returns {@code LJVL_OK}, etc.
	 */
	@Override
	public LJVResult updateValids(int vFlag)
	{
		LJVResult rc = new LJVResult();
		List<LJVLog> logs = new ArrayList<>();
		String pos = pos("validation information update");

		logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_SUPPORT, pos, "Not supported" ));
		rc.status_ = LJVL_FATAL;

		rc.logs_ = logs.toArray(new LJVLog[0]);
		return rc;
	}

	/* =========================================================================== */
	/* Parsing */

	/* --------------------------------------------------------------------------- */
	/* Protected header parsing */
	private int parseProtected(int vFlag, List<LJVLog> logs) {
		String pos = pos("protected parsing");

		// Parse protected header
		JsonNode node = null;
        try {
	        node = om_.readTree(decB64Url(protected_));
	    } catch(IllegalArgumentException e) {
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_PARSE_PROTECED, pos, "Protected header parsing error" ));
			return LJVL_FATAL;
	    } catch(IOException e) {
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos, "Protected header parsing I/O error" ));
			return LJVL_FATAL;
	    }

        try {
	        signAlg_ = getText(node, JWS_ALG);
	        if((vFlag & LJVF_DEBUG_INFO) != 0)
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "Signature algorithm = " + signAlg_ ));
	    } catch(IllegalArgumentException e) {
	    	signAlg_ = null;
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_NO_ALG, pos, "Signature algorithm alg not found" ));
			return LJVL_FATAL;
	    }

        try {
			checkCrit(node);
			level_ = LEVEL_T;
	        if((vFlag & LJVF_DEBUG_INFO) != 0)
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "crit = LTV"));
	    } catch(IllegalArgumentException e) {
			level_ = LEVEL_JWS;
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_CRIT, pos, "crit error" ));
			return LJVL_FATAL;
		}

        JsonNode ltvNode = node.path(LJWS_LTV); 	// LTV
        if(!ltvNode.isMissingNode() && !ltvNode.isNull()) {
        	if(!ltvNode.isObject()) {
				logs.add(new LJVLog(LJVL_ERROR, LJSERR_JSON_GET, pos, "protected.ltv is not an object"));
				return LJVL_ERROR;
        	}
        	// SigningTime
			String signingTimeStr = optText(ltvNode, LJWS_SIGNINGTIME);
			signingTime_ = (signingTimeStr != null) ? getUTC(signingTimeStr) : null;
	        if((vFlag & LJVF_DEBUG_INFO) != 0)
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "signingTime = " + signingTime_));
			// SigningCert
	        JsonNode signingCertHash = ltvNode.path(LJWS_SIGNINGCERTHASH);
	        if(!signingCertHash.isMissingNode() && !signingCertHash.isNull()) {
	        	signingCert_ = new LJSigningCert();
	        	String hashAlg = optText(signingCertHash, LJWS_HASHALG);
	        	String hashValue = optText(signingCertHash, LJWS_HASHVALUE);
	        	signingCert_.setHash(hashAlg, hashValue);
		        if((vFlag & LJVF_DEBUG_INFO) != 0)
					logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "signingCert = " + hashStr(hashAlg, hashValue)));
	        }
		}
		return LJVL_OK;
	}
	/* --------------------------------------------------------------------------- */
	private static void checkCrit(JsonNode protectedHdr) {
	    JsonNode crit = protectedHdr.path("crit");
	    if (crit.isMissingNode() || crit.isNull()) return; // Allow no crit header (subject to the specification)

	    if (!crit.isArray()) {
	        throw new IllegalArgumentException("protected.crit must be an array");
	    }

	    // Critical header names allowed by LTV-JWS (add as needed)
	    Set<String> allowed = new HashSet<>();
		allowed.add("ltv");

	    for (JsonNode n : crit) {
	        if (!n.isTextual()) {
	            throw new IllegalArgumentException("protected.crit contains non-string");
	        }
	        String name = n.asText();
	        if (!allowed.contains(name)) {
	            throw new IllegalArgumentException("Unsupported critical header: " + name);
	        }
	        // Dependent header presence checks may also be added here
	        if ("ltv".equals(name) && protectedHdr.path("ltv").isMissingNode()) {
	            throw new IllegalArgumentException("crit contains 'ltv' but protected.ltv is missing");
	        }
	    }
	}

	/* --------------------------------------------------------------------------- */
	/* Payload parsing */
	private int parsePayload(int vFlag, List<LJVLog> logs) {
		String pos = pos("payload parsing");

		JsonNode node = null;
        try {
	        node = om_.readTree(decB64Url(payload_));
	    } catch(IllegalArgumentException e) {
			// Treat non-JSON input as binary.
			logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "Non-JSON payload"));
			return LJVL_OK;
	    } catch(IOException e) {
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos, "Payload parsing I/O error"));
			return LJVL_FATAL;
	    }

        if(node == null || !node.isObject()) {
			logs.add(new LJVLog(LJVL_ERROR, LJSERR_NOT_JSON, pos, "Payload JSON is not an object"));
			return LJVL_ERROR;
        }

        JsonNode ltvNode = node.path(LJWS_LTV);
        if(ltvNode.isMissingNode() || ltvNode.isNull()) {
			logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "Non-LTV payload"));
			return LJVL_OK;
        }
        if(!ltvNode.isObject()) {
			logs.add(new LJVLog(LJVL_ERROR, LJSERR_JSON_GET, pos, "payload.ltv is not an object"));
			return LJVL_ERROR;
        }

        JsonNode refsNode = ltvNode.path(LJWS_REFS);
        if(refsNode.isMissingNode() || refsNode.isNull()) {
			logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "Payload has no refs"));
			return LJVL_OK;
        }
        if(!refsNode.isArray()) {
			logs.add(new LJVLog(LJVL_ERROR, LJSERR_REFS_NOTARRAY, pos, "refs is not an array"));
			return LJVL_ERROR;
        }

		boolean invalidRef = false;
		int num = 0;
        for(JsonNode r : refsNode) {
			String uri = null;
        	try {
	            uri = getText(r, LJWS_URI);
	            String hashAlg = getText(r, LJWS_HASHALG);
	            String hashValue = getText(r, LJWS_HASHVALUE);
	            String type = optText(r, LJWS_TYPE);
	            refs_.add(new LJRef(uri, hashAlg, hashValue, type));
            } catch(IllegalArgumentException e) {
            	String mesg = "refs[" + num + "] is invalid";
            	if(uri != null)
            		mesg += "(" + uri + ")";
				logs.add(new LJVLog(LJVL_ERROR, LJSERR_INVALID_REF, pos, mesg));
				invalidRef = true;
            }
			num++;
        }

		if(invalidRef)
			return LJVL_ERROR;

        if(refs_.isEmpty()) {
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_REFS_EMPTY, pos, "refs is an empty array"));
			return LJVL_FATAL;
        }

		for(int i=0; i<refs_.size(); i++) {
            String mesg = "refs[" + i + "] = " + refs_.get(i).uri_;
            if(refs_.get(i).isJwsRef())
            	mesg += " (JWS)";
	        if((vFlag & LJVF_DEBUG_INFO) != 0)
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, mesg));
		}
		return LJVL_OK;
	}

	/* --------------------------------------------------------------------------- */
	/* Header parsing */
	private int parseHeader(int vFlag, List<LJVLog> logs) {
		String pos = pos("header parsing");

		if(header_ == null || header_.isMissingNode() || header_.isNull()) {
			logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "No header"));
			return LJVL_OK;
		}

        JsonNode ltvNode = header_.path(LJWS_LTV); 	// LTV
        if(ltvNode.isMissingNode() || ltvNode.isNull()) {
			logs.add(new LJVLog(LJVL_WARNING, LJSERR_NO_LTV, pos, "No ltv object in header"));
			return LJVL_WARNING;
        }
        if(!ltvNode.isObject()) {
			logs.add(new LJVLog(LJVL_ERROR, LJSERR_JSON_GET, pos, "header.ltv is not an object"));
			return LJVL_ERROR;
        }

		signing_ = optText(ltvNode, LJWS_SIGNING);
		if(signing_ != null) {
			JsonNode signingRoot = null;
			signingValids_ = new LJValidations();
	        try {
		        signingRoot = om_.readTree(decB64Url(signing_));
				if((vFlag & LJVF_DEBUG_JSON) != 0)
					logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "// signing_\n" + getJson(signingRoot)));
				if((vFlag & LJVF_DEBUG_FILE) != 0)
					writeBinary(name_ + "-signing.json", decB64Url(signing_));					// JSON output
    		    JsonNode validsNode = signingRoot.path(LJWS_VALIDATIONS);
    		    JsonNode certsNode = validsNode.path(LJWS_CERTS);
		        if (certsNode.isArray()) {
			        for (JsonNode certNode : certsNode) {
			        	String b64 = certNode.textValue();
			        	X509Certificate cert = parseCert(b64);
			        	signingValids_.certs_.add(cert);
			        }
			        for(int i=0; i<signingValids_.certs_.size(); i++) {
			        	// Certificate check
			        	String hash = certHash(signingValids_.certs_.get(i), signingCert_.hashAlg_);
			        	String mesg = "SV certificate[" + i + "] = " + hashStr(signingCert_.hashAlg_, hash);
			        	if(signingCert_.hashValue_.equals(hash)) {
			        		signingCert_.cert_ = signingValids_.certs_.get(i);
			        		mesg += " (signing)";
			        	}
			        	// CRL check
			        	List<String> crldp = PKI.getCRLDistributionPoints(signingValids_.certs_.get(i));
			        	if(crldp.size() > 0) {
			        		for(int j=0; j<crldp.size(); j++)
					        	mesg += "\n  CRLDP[" + j + "] = " + crldp.get(j);
				        }
				        // Certificate file output
						if((vFlag & LJVF_DEBUG_FILE) != 0) {
					      	byte[] der = signingValids_.certs_.get(i).getEncoded();
					      	writeBinary(name_ + "-svcert-" + i + ".cer", der);
						}
						// Log output
	   					if((vFlag & LJVF_DEBUG_INFO) != 0)
							logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, mesg));
			        }
		        } else {
					logs.add(new LJVLog(LJVL_ERROR, LJSERR_REFS_NOTARRAY, pos, "certs is not an array"));
					return LJVL_ERROR;
		        }
		    } catch(IllegalArgumentException e) {
				// Not JSON
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_JSON, pos, "Non-JSON signing attribute"));
				return LJVL_FATAL;
		    } catch(IOException e) {
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos, "signing parsing I/O error" ));
				return LJVL_FATAL;
		    } catch(Exception e) {
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos, "signing parsing I/O error" ));
				return LJVL_FATAL;
		    }
		} else {
	        if((vFlag & LJVF_DEBUG_INFO) != 0)
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "No header.ltv.signing"));
		}

		timestamp_ = optText(ltvNode, LJWS_TIMESTAMP);
		if(timestamp_ != null) {
			JsonNode timestampRoot = null;
			sigTs_ = new LJTimestamp();
	        try {
 		        timestampRoot = om_.readTree(decB64Url(timestamp_));
				if((vFlag & LJVF_DEBUG_JSON) != 0)
					logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "// timestamp_\n" + getJson(timestampRoot)));
				if((vFlag & LJVF_DEBUG_FILE) != 0)
					writeBinary(name_ + "-timestamp.json", decB64Url(timestamp_));					// JSON output
				String tstStr = getText(timestampRoot, LJWS_TST);
				int err = sigTs_.tst_.setToken(decB64(tstStr));
				if(err < 0) {
					logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_JSON, pos, "Timestamp token error"));
					return LJVL_FATAL;
				}
				String tstTime = sigTs_.tst_.getTimeStampDate();
		        if((vFlag & LJVF_DEBUG_INFO) != 0)
					logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "Signature TST time: " + tstTime));
				sigTs_.tstTime_ = getUTC(tstTime);
				String tstHashAlg = sigTs_.tst_.getMsgImprintAlg();
				byte[] tstHash = sigTs_.tst_.getMsgImprint();
		        if((vFlag & LJVF_DEBUG_INFO) != 0)
					logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "Signature TST hash = " + hashStr(tstHashAlg, encB64Url(tstHash))));

/*
				int verify = sigTs_.tst_.verify(tstHash);
				if(verify != 0)
					logs.add(new LJVLog(LJVL_ERROR, ITimeStamp.STERR_TS_VERIFY, pos, "TST verification error (" + verify + ")"));
*/
				// 
    		    JsonNode validsNode = timestampRoot.path(LJWS_VALIDATIONS);
    		    JsonNode certsNode = validsNode.path(LJWS_CERTS);
    		    if(!certsNode.isMissingNode()) {
			        if (certsNode.isArray()) {
						LJValidations valids = new LJValidations();
						int num = 0;
				        for (JsonNode certNode : certsNode) {
				        	String b64 = certNode.textValue();
				        	X509Certificate cert = parseCert(b64);
				        	valids.certs_.add(cert);
				        	String hash = certHash(cert, signingCert_.hashAlg_);
				        	String mesg = "TV certificate[" + num + "] = " + hash;
	    				    if((vFlag & LJVF_DEBUG_INFO) != 0)
								logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, mesg));
							num++;
				        }
				        sigTs_.setValids(valids);
			        } else {
						logs.add(new LJVLog(LJVL_ERROR, LJSERR_REFS_NOTARRAY, pos, "certs is not an array"));
						return LJVL_ERROR;
			        }
    		    }
    		    // 
    		    X509Certificate[] certs = sigTs_.tst_.getAllCerts();
    		    if(certs != null && certs.length > 0) {
					for(int i=0; i<certs.length; i++) {
			        	// Certificate check
			        	String hash = certHash(certs[i], signingCert_.hashAlg_);
			        	String mesg = "TT certificate[" + i + "] = " + hashStr(signingCert_.hashAlg_, hash);
				        // Certificate file output
						if((vFlag & LJVF_DEBUG_FILE) != 0) {
					      	byte[] der = certs[i].getEncoded();
					      	writeBinary(name_ + "-tscert-" + i + ".cer", der);
						}
			        	// CRL check
			        	List<String> crldp = PKI.getCRLDistributionPoints(certs[i]);
			        	if(crldp.size() > 0) {
			        		for(int j=0; j<crldp.size(); j++)
					        	mesg += "\n  CRLDP[" + j + "] = " + crldp.get(j);
				        }
				        if((vFlag & LJVF_DEBUG_INFO) != 0)
							logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, mesg));
					}
    		    }
		    } catch(IllegalArgumentException e) {
				// Not JSON
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_JSON, pos, "Non-JSON signing attribute"));
				return LJVL_FATAL;
		    } catch(IOException e) {
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos, "signing parsing I/O error" ));
				return LJVL_FATAL;
		    } catch(Exception e) {
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos, "signing parsing I/O error" ));
				return LJVL_FATAL;
		    }
		} else {
			logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "No header.ltv.signing"));
		}

		return LJVL_OK;
	}
	/* Obtain an X.509 certificate */
	private X509Certificate parseCert(String b64) throws Exception {
	    byte[] der = Base64.getDecoder().decode(b64);
	    CertificateFactory cf = CertificateFactory.getInstance("X.509");
	    return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
	}
	private X509Certificate parseCert(byte[] der) throws Exception {
	    CertificateFactory cf = CertificateFactory.getInstance("X.509");
	    return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
	}
	/* Obtain an X.509 certificate hash value */
	public String certHash(X509Certificate cert, String hashType) throws Exception {
	    byte[] der = cert.getEncoded();
		byte[] hash = getHash(der, hashType);
	    return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
	}

	/* =========================================================================== */
	/* Tamper verification */

	/* --------------------------------------------------------------------------- */
	/* JWS tamper verification */
	private int validJws(int vFlag, List<LJVLog> logs, LJVResult rc) {
		String pos = pos("JWS verify");

		if(signingCert_ == null || signingCert_.cert_ == null) {
			logs.add(new LJVLog(LJVL_ERROR, LJSERR_GET_SIGNINGCERT, pos, "Signing certificate is unavailable"));
			rc.status_ = LJVL_ERROR;
			rc.valid_ = LJVS_INVALID;
			return LJSERR_GET_SIGNINGCERT;
		}

		X509Certificate cert = signingCert_.cert_;
		try {
			String jcaAlg = getJcaSigAlg(signAlg_);
			if(jcaAlg == null) {
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_SUPPORT, pos,
					"Unsupported signature algorithm: " + signAlg_));
				rc.status_ = LJVL_FATAL;
				rc.valid_ = LJVS_INVALID;
				return LJSERR_NOT_SUPPORT;
			}

			// JWS Signing Input = BASE64URL(protected) + "." + BASE64URL(payload)
			byte[] signingInput = (protected_ + "." + payload_).getBytes(StandardCharsets.US_ASCII);

			// JWS signature (Base64URL)
			byte[] sigBytes = decB64Url(signature_);

			// Convert ECDSA algorithms from JOSE (R||S) to DER format
			if(signAlg_.equals(ECDSA_SHA256) || signAlg_.equals(ECDSA_SHA384) || signAlg_.equals(ECDSA_SHA512)) {
				sigBytes = rawToDerEcdsa(sigBytes);
			}

			// Signature value verification
			Signature sig = Signature.getInstance(jcaAlg);
			sig.initVerify(cert.getPublicKey());
			sig.update(signingInput);
			boolean ok = sig.verify(sigBytes);
			if(ok) {
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "JWS signature verification OK\n  * the signed file has not been tampered with"));
				rc.status_ = LJVL_OK;
				rc.valid_ = LJVS_VALID;
			} else {
				logs.add(new LJVLog(LJVL_ERROR, LJSERR_NO_ERROR, pos, "JWS signature verification FAILED (the signed file has been tampered with)"));
				rc.status_ = LJVL_ERROR;
				rc.valid_ = LJVS_INVALID;
			}
		}
		catch(IllegalArgumentException e) {
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_JWS, pos, "ECDSA signature value format error"));
			rc.status_ = LJVL_FATAL;
			rc.valid_ = LJVS_INVALID;
		}
		catch(GeneralSecurityException e) {
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos, "JWS signature verification exception: " + e.getMessage()));
			rc.status_ = LJVL_FATAL;
			rc.valid_ = LJVS_INVALID;
		}

		return rc.status_;
	}
	/* JWS alg to JCA Signature algorithm name */
	private String getJcaSigAlg(String alg) {
		if(alg == null)
			return null;
		if(alg.equals(RSA_SHA256))   return "SHA256withRSA";
		if(alg.equals(RSA_SHA384))   return "SHA384withRSA";
		if(alg.equals(RSA_SHA512))   return "SHA512withRSA";
		if(alg.equals(ECDSA_SHA256)) return "SHA256withECDSA";
		if(alg.equals(ECDSA_SHA384)) return "SHA384withECDSA";
		if(alg.equals(ECDSA_SHA512)) return "SHA512withECDSA";
		return null;
	}
	/* Convert a JOSE ECDSA signature (R||S) to a DER SEQUENCE */
	private byte[] rawToDerEcdsa(byte[] joseSig) {
		if(joseSig == null || (joseSig.length % 2) != 0) {
			throw new IllegalArgumentException("invalid ECDSA signature length");
		}

		int n = joseSig.length / 2;
		byte[] rBytes = Arrays.copyOfRange(joseSig, 0, n);
		byte[] sBytes = Arrays.copyOfRange(joseSig, n, joseSig.length);

		BigInteger r = new BigInteger(1, rBytes);
		BigInteger s = new BigInteger(1, sBytes);

		byte[] derR = derEncodeInteger(r);
		byte[] derS = derEncodeInteger(s);

		int seqLen = derR.length + derS.length;
		byte[] seqLenBytes = derEncodeLength(seqLen);

		byte[] out = new byte[1 + seqLenBytes.length + seqLen];
		int p = 0;
		out[p++] = 0x30; // SEQUENCE
		System.arraycopy(seqLenBytes, 0, out, p, seqLenBytes.length);
		p += seqLenBytes.length;
		System.arraycopy(derR, 0, out, p, derR.length);
		p += derR.length;
		System.arraycopy(derS, 0, out, p, derS.length);

		return out;
	}
	/* Convert a BigInteger to DER binary */
	private byte[] derEncodeInteger(BigInteger v) {
		byte[] raw = v.toByteArray();
		byte[] len = derEncodeLength(raw.length);

		byte[] out = new byte[1 + len.length + raw.length];
		int p = 0;
		out[p++] = 0x02; // INTEGER
		System.arraycopy(len, 0, out, p, len.length);
		p += len.length;
		System.arraycopy(raw, 0, out, p, raw.length);

		return out;
	}
	/* Convert a length value to DER binary */
	private byte[] derEncodeLength(int len) {
		if(len < 0x80) {
			return new byte[] { (byte)len };
		}

		int tmp = len;
		int numBytes = 0;
		while(tmp > 0) {
			numBytes++;
			tmp >>= 8;
		}

		byte[] out = new byte[1 + numBytes];
		out[0] = (byte)(0x80 | numBytes);
		for(int i = numBytes; i > 0; i--) {
			out[i] = (byte)(len & 0xff);
			len >>= 8;
		}
		return out;
	}


	/* --------------------------------------------------------------------------- */
	/* Reference tamper verification */
	private int validRefs(int vFlag, List<LJVLog> logs, LJVResult rc) {
		String pos = pos("refs verify");

		// Status used specifically for refs verification
		int refsStatus = LJVL_OK;

		if(refs_ == null || refs_.isEmpty()) {
			logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "No refs"));
			return LJVL_OK;
		}

		for(int i=0; i<refs_.size(); i++) {
			LJRef ref = refs_.get(i);

			String uri = ref.uri_;
	//		String mesg = ref.isJwsRef() ? "JWS reference[" + i + "]" : "Reference[" + i + "]";
			String mesg = "Reference[" + i + "]";
			String refsHash = ref.hashValue_;

			// File read
			byte[] bin = getBinary(uri);
			if(bin == null) {
				if((vFlag & LJVF_SKIP_REFS_HASH) == 0) {
					int fxerr = getLastError();
					if(fxerr == LJSERR_NO_ERROR)
						fxerr = LJSERR_FILE_READ;
					mesg += " read uri = " + uri
						 + "\n  refs = " + hashStr(ref.hashAlg_, refsHash);
					logs.add(new LJVLog(LJVL_ERROR, fxerr, pos, mesg));

					// Mark refs verification as failed
					refsStatus = LJVL_ERROR;

					// Reflect this in the overall result
					rc.status_ = LJVL_ERROR;
					rc.valid_ = LJVS_INVALID;
				} else {
					// SKIP
					mesg += " skipped (SKIP) uri = " + uri;
					logs.add(new LJVLog(LJVL_SKIP, LJSERR_NO_ERROR, pos, mesg));
				}
				continue;
			}

			if(ref.isJwsRef()) {
				try {
					byte[] target = getJwsRefTarget(bin);
					bin = target;
				} catch(IOException e) {
					mesg += " JWS error uri = " + uri;
					logs.add(new LJVLog(LJVL_ERROR, LJSERR_NOT_JWS, pos, mesg));

					// Mark refs verification as failed
					refsStatus = LJVL_ERROR;

					// Reflect this in the overall result
					rc.status_ = LJVL_ERROR;
					rc.valid_ = LJVS_INVALID;
					continue;
				}
			}

			// Hash calculation
			byte[] hash = getHash(bin, ref.hashAlg_);
			if(hash == null) {
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_SUPPORT, pos,
					"Unsupported hash algorithm: " + ref.hashAlg_ + " (" + uri + ")"));
				rc.status_ = LJVL_FATAL;
				rc.valid_ = LJVS_INVALID;
				return LJVL_FATAL;
			}
			String calcHash = encB64Url(hash);

			if(refsHash != null && refsHash.equals(calcHash)) {
				mesg += " match (OK) uri = " + uri;
				if(ref.isJwsRef())
					mesg += " (JWS)";
	//			mesg += "\n  refs = " + hashStr(ref.hashAlg_, refsHash);
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, mesg));
			} else {
				mesg += " mismatch (FAILED) uri = " + uri
					+ "\n  refs: " + hashStr(ref.hashAlg_, refsHash)
					+ "\n  calc: " + hashStr(ref.hashAlg_, calcHash);
				logs.add(new LJVLog(LJVL_ERROR, LJSERR_NO_ERROR, pos, mesg));

				// Mark refs verification as failed
				refsStatus = LJVL_ERROR;

				// Reflect this in the overall result
				rc.status_ = LJVL_ERROR;
				rc.valid_ = LJVS_INVALID;
			}
		}

		// Determine the summary using the refs-specific status
		if(refsStatus == LJVL_OK) {
			logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos,
				"refs verification OK\n  * all referenced files have not been tampered with"));
		} else {
			logs.add(new LJVLog(LJVL_ERROR, LJSERR_NO_ERROR, pos,
				"refs verification FAILED\n  * some referenced files are tampered with, missing, or invalid"));
		}

		return refsStatus;
	}

	/* Obtain the hash target for a JWS reference */
	private byte[] getJwsRefTarget(byte[] bin) throws IOException {
		JsonNode root = om_.readTree(bin);

		// Read JWS elements
		String payload = getText(root, JWS_PAYLOAD);
		String protectedStr = getText(root, JWS_PROTECTED);
		String signature = getText(root, JWS_SIGNATURE);

		// Hash target
		String target = protectedStr + "." + payload + "." + signature;
		return target.getBytes(StandardCharsets.US_ASCII);
	}

	/* --------------------------------------------------------------------------- */
	/* LTV signature timestamp verification */

	/* --------------------------------------------------------------------------- */
	/* Timestamp verification */
	private int validEsT(int vFlag, List<LJVLog> logs, LJVResult rc) {
		String pos = pos("Timestamp verify");

		// No Timestamp
		if(sigTs_ == null || sigTs_.tst_ == null || sigTs_.tst_.empty()) {
			logs.add(new LJVLog(LJVL_SKIP, LJSERR_NO_ERROR, pos, "No Timestamp"));
			rc.status_ = LJVL_SKIP;
			return rc.status_;
		}

		try {
			// The TST target is protected + "." + payload + "." + signature
			String targetStr = protected_ + "." + payload_ + "." + signature_;
			byte[] target = targetStr.getBytes(StandardCharsets.US_ASCII);

			// Hash algorithm of the messageImprint recorded in the TST
			String tstHashAlg = sigTs_.tst_.getMsgImprintAlg();
			if(tstHashAlg == null) {
				logs.add(new LJVLog(LJVL_FATAL, ITimeStamp.STERR_INVALID_TSTINFO, pos, "TST hash algorithm is unavailable"));
				rc.status_ = LJVL_FATAL;
				rc.valid_ = LJVS_INVALID;
				return rc.status_;
			}

			// Recalculate the TST target hash value
			byte[] hash = getHash(target, tstHashAlg);
			if(hash == null) {
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_SUPPORT, pos, "Unsupported TST hash algorithm: " + tstHashAlg));
				rc.status_ = LJVL_FATAL;
				rc.valid_ = LJVS_INVALID;
				return rc.status_;
			}
//			sigTs_.tstTime_ = sigTs_.tst_.getTimeStampDate();
			if(sigTs_.tstTime_ == null) {
				logs.add(new LJVLog(LJVL_FATAL, LJSERR_INVALID_SIGTS, pos, "Timestamp time is unavailable"));
				rc.status_ = LJVL_FATAL;
				rc.valid_ = LJVS_INVALID;
				return rc.status_;
			}

			String calcHash = encB64Url(hash);
	        if((vFlag & LJVF_DEBUG_INFO) != 0)
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "Timestamp target hash = " + hashStr(tstHashAlg, calcHash)));

			// Verify the TST (TSA signature verification and messageImprint match)
			int tsrc = sigTs_.tst_.verify(hash);
			if(tsrc != ITimeStamp.STERR_NO_ERROR) {
				logs.add(new LJVLog(LJVL_ERROR, tsrc, pos, "Timestamp verification FAILED (" + tsrc + ")"));
				rc.status_ = LJVL_ERROR;
				rc.valid_ = LJVS_INVALID;
			} else {
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, "Timestamp verification OK\n  * trusted time = " + sigTs_.tstTime_));
			}

		}
		catch(IllegalArgumentException e) {
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_NOT_JWS, pos,
				"Base64URL/date-time format error during Timestamp verification: " + e.getMessage()));
			rc.status_ = LJVL_FATAL;
			rc.valid_ = LJVS_INVALID;
		}
		catch(Exception e) {
			logs.add(new LJVLog(LJVL_FATAL, LJSERR_IO_EXCEPTION, pos,
				"Timestamp verification exception: " + e.getMessage()));
			rc.status_ = LJVL_FATAL;
			rc.valid_ = LJVS_INVALID;
		}

		return rc.status_;
	}

	/* =========================================================================== */
	/* PKI verification */

	/* --------------------------------------------------------------------------- */
	/* Signing certificate verification */
	private int verifyJws(int vFlag, List<LJVLog> logs, LJVResult rc) {
		Instant sigTime = signingTime_;
		if(sigTs_ != null && sigTs_.tstTime_ != null)
			sigTime = sigTs_.tstTime_;

		List<X509Certificate> extraCerts = new ArrayList<>();
		if(signingValids_ != null && signingValids_.certs_ != null)
			addCertsIfAbsent(extraCerts, signingValids_.certs_);

		return verifyEeCert(
				"Sign Cert PKI verify", "signature",
				(signingCert_ != null) ? signingCert_.cert_ : null,
				sigTime,
				extraCerts,
//				false,		// Temporarily disable CRL verification for the signing certificate
				true,
				vFlag,
				logs,
				signingValids_,
				rc
		);
	}

	/* --------------------------------------------------------------------------- */
	/* TSA certificate verification */
	private int verifyEsT(int vFlag, List<LJVLog> logs, LJVResult rc) {
		String pos = pos("TSA Cert PKI verify");
		Instant sigTime = Instant.now();					// Validation time (temporary: current time)

		if(sigTs_ == null || sigTs_.tst_ == null || sigTs_.tst_.empty()) {
			logs.add(new LJVLog(LJVL_SKIP, LJSERR_NO_ERROR, pos, "No Timestamp"));
			return LJSERR_NO_ERROR;
		}

		List<X509Certificate> extraCerts = new ArrayList<>();

		if(sigTs_.valids_ != null && sigTs_.valids_.certs_ != null)
			addCertsIfAbsent(extraCerts, sigTs_.valids_.certs_);

		X509Certificate[] tstCerts = sigTs_.tst_.getAllCerts();
		addCertsIfAbsent(extraCerts, tstCerts);

		if(sigTs_.valids_ == null)
			sigTs_.valids_ = new LJValidations();

		X509Certificate tsaCert = sigTs_.tst_.getSignerCert();
		try {
			if(!hasTimeStampingEku(tsaCert)) {
				logs.add(new LJVLog(LJVL_ERROR, LJSERR_PKI_CERT, pos,
						"TSA certificate EKU does not include id-kp-timeStamping"));
				rc.status_ = LJVL_ERROR;
				rc.valid_ = LJVS_INVALID;
				return LJSERR_PKI_CERT;
			}
		} catch(CertificateParsingException e) {
			logs.add(new LJVLog(LJVL_ERROR, LJSERR_PKI_CERT, pos,
					"TSA certificate EKU cannot be parsed"));
			rc.status_ = LJVL_ERROR;
			rc.valid_ = LJVS_INVALID;
			return LJSERR_PKI_CERT;
		}

		return verifyEeCert(
				"TSA Cert PKI verify", "TSA",
				tsaCert,
				sigTime,
				extraCerts,
				true,
				vFlag,
				logs,
				sigTs_.valids_,
				rc
		);
	}

	/* Return whether the certificate explicitly authorizes time stamping. */
	private boolean hasTimeStampingEku(X509Certificate cert) throws CertificateParsingException {
		if(cert == null)
			return false;
		List<String> eku = cert.getExtendedKeyUsage();
		return eku != null && eku.contains(EKU_TIME_STAMPING);
	}

	private int verifyEeCert(
			String label,
			String type,
			X509Certificate eeCert,
			Instant validationInstant,
			List<X509Certificate> extraCerts,
			boolean checkCrl,
			int vFlag,
			List<LJVLog> logs,
			LJValidations valids,
			LJVResult rc) {

		int err = LJSERR_NO_ERROR;
		String pos = pos(label);

		if(eeCert == null) {
			logs.add(new LJVLog(LJVL_ERROR, LJSERR_PKI_CERT, pos, type + " certificate is unavailable"));
			rc.status_ = LJVL_ERROR;
			rc.valid_ = LJVS_INVALID;
			return LJSERR_PKI_CERT;
		}
		if(trusts_ == null || trusts_.isEmpty()) {
			logs.add(new LJVLog(LJVL_ERROR, LJSERR_PKI_CERT, pos, "Trusted root certificates are not configured"));
			rc.status_ = LJVL_ERROR;
			rc.valid_ = LJVS_INVALID;
			return LJSERR_PKI_CERT;
		}

		Date validationTime = toDate(validationInstant);
		boolean offline = (vFlag & LJVF_OFFLINE) != 0;

		try {
			List<X509Certificate> interm = new ArrayList<>();
			if(extraCerts != null) {
				for(int i=0; i<extraCerts.size(); i++) {
					X509Certificate c = extraCerts.get(i);
					if(c != null && !c.equals(eeCert))
						addCertIfAbsent(interm, c);
				}
			}

			X509Certificate[] trustedRoots = trusts_.toArray(new X509Certificate[0]);

			if((vFlag & LJVF_DEBUG_INFO) != 0) {
				String mesg = label + " Subject = " + eeCert.getSubjectX500Principal().getName()
						+ "\nValidation time = " + ((validationInstant != null) ? validationInstant.toString() : "current time")
						+ "\nIntermediate certificate count = " + interm.size()
						+ "\nTrusted root count = " + trustedRoots.length
						+ "\nCRL verification = " + ((!checkCrl) ? "OFF" : (offline ? "OFFLINE" : "ON"));
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, mesg));
			}


			// Build and validate the certification path (without AIA)
			PKI.PathBuildResult pr = PKI.buildAndValidateCertPath(
			        eeCert,
			        interm,
			        trustedRoots,
			        validationTime
			);

			if(pr == null) {
			    String mesg = type + " certificate path verification FAILED";
			    logs.add(new LJVLog(LJVL_ERROR, LJSERR_PKI_CERT, pos, mesg));
			    rc.status_ = LJVL_ERROR;
			    rc.valid_ = LJVS_INDETERMINATE;
			    return LJSERR_PKI_CERT;
			}

			if(!pr.valid_) {
			    String mesg = label + " FAILED (" + type + " certificate verification warning)\n  signer = " + eeCert.getSubjectX500Principal().getName();
			    if(pr.missingTrustAnchor_) {
			        mesg += "\n  " + type + " certificate trust anchor is invalid";
			    }
			    else if(pr.missingIntermediate_) {
			        mesg += "\n  " + type + " certificate path is missing certificates";
			    }
			    else {
			        mesg += "\n  " + type + " certificate path verification FAILED";
			    }
			    if(pr.error_ != null)
			        mesg += " (" + pr.error_ +")";

			    logs.add(new LJVLog(LJVL_WARNING, LJSERR_PKI_CERT, pos, mesg));
			    rc.status_ = LJVL_WARNING;
			    rc.valid_ = LJVS_INDETERMINATE;
			    return LJSERR_PKI_CERT;
			}

			if(!valids.certs_.isEmpty())
			    valids.certs_.clear();

			if(pr.pathCerts_ != null) {
			    for(int i=0; i<pr.pathCerts_.size(); i++) {
			        valids.certs_.add(pr.pathCerts_.get(i));
			    }
			}

			if(pr.trustAnchorCert_ != null) {
			    valids.certs_.add(pr.trustAnchorCert_);
			}

			if((vFlag & LJVF_DEBUG_INFO) != 0) {
				String mesg = "Certification path OK";
		        for(int i=0; i<valids.certs_.size(); i++) {
		        	mesg += "\n  cert[" + i + "] = " + valids.certs_.get(i).getSubjectX500Principal().getName();
		        }
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, mesg));
			}

			// Skip CRL verification when it is disabled or when offline mode is selected.
			if(!checkCrl || offline) {
				String mesg = "";
				if("signature".equals(type))
					mesg += "Signing Certificate OK\n  * the signer is trusted";
				else if("TSA".equals(type))
					mesg += "TSA Certificate OK\n  * the time-stamping authority is trusted";

				if(offline && checkCrl)
					mesg += "\n  - offline: certificate status (CRL/OCSP) was not checked";

				mesg += "\n  signer = " + eeCert.getSubjectX500Principal().getName();
				if(pr.trustAnchorCert_ != null)
					mesg += "\n  trust anchor = " + pr.trustAnchorCert_.getSubjectX500Principal().getName();

				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, mesg));


				if(rc.valid_ != LJVS_INVALID && rc.valid_ != LJVS_INDETERMINATE)
					rc.valid_ = LJVS_VALID;

				return LJSERR_NO_ERROR;
			}

			// Certification path for revocation checking
			List<X509Certificate> pathForCrl = new ArrayList<>();
			if(pr != null && pr.pathCerts_ != null)
				addCertsIfAbsent(pathForCrl, pr.pathCerts_);
			if(pr != null && pr.trustAnchorCert_ != null)
				addCertIfAbsent(pathForCrl, pr.trustAnchorCert_);

			// Revocation check: check the entire certification path using CRLs only (without AIA/OCSP)
			PKI.RevocationInfo ri = PKI.checkRevocationByCRLPath(
					pathForCrl,
					validationTime
			);

			if(ri != null && ri.crls_ != null && valids != null) {
				for(int i=0; i<ri.crls_.size(); i++) {
					X509CRL crl = ri.crls_.get(i);
					if(crl != null && !valids.crls_.contains(crl))
						valids.crls_.add(crl);
				}
			}

			if(ri != null && ri.revoked_) {
				String mesg = type + " certificate is revoked";
				mesg += "\n  signer = " + eeCert.getSubjectX500Principal().getName();
				if((vFlag & LJVF_DEBUG_INFO) != 0 && ri.crlChecks_ != null) {
					for(int i=0; i<ri.crlChecks_.size(); i++) {
						PKI.CRLCheckResult c = ri.crlChecks_.get(i);
						if(c != null && c.revoked_) {
							if(c.crl_ != null)
								mesg += "\n  revoking CRL[" + i + "] = " + c.crl_.getIssuerX500Principal().getName();
							else if(c.url_ != null)
								mesg += "\n  revoking CRL[" + i + "] = " + c.url_;
						}
					}
				}
				logs.add(new LJVLog(LJVL_ERROR, LJSERR_PKI_CERT, pos, mesg));
				rc.status_ = LJVL_ERROR;
				rc.valid_ = LJVS_INVALID;
				return LJSERR_PKI_CERT;
			}

			if(ri != null && ri.error_ != null) {
			    String mesg = label + " FAILED (" + type + " certificate verification warning)\n  signer = " + eeCert.getSubjectX500Principal().getName();
		        mesg += "\n  " + type + " certificate CRL check could not be completed (" + ri.error_ + ")";
				logs.add(new LJVLog(LJVL_WARNING, LJSERR_PKI_CERT, pos, mesg));
				if(rc.status_ < LJVL_WARNING)
					rc.status_ = LJVL_WARNING;
				if(rc.valid_ != LJVS_INVALID)
					rc.valid_ = LJVS_INDETERMINATE;
				return LJSERR_NO_ERROR;
			}

			if((vFlag & LJVF_DEBUG_INFO) != 0 && ri != null && ri.crls_ != null && ri.crls_.size() > 0) {
				String crlMesg = "CRL check OK";
				for(int i=0; i<ri.crls_.size(); i++) {
					X509CRL crl = ri.crls_.get(i);
					if(crl != null)
						crlMesg += "\n  crl[" + i + "] = " + crl.getIssuerX500Principal().getName();
				}
				logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, crlMesg));
			}

			String mesg = "";
			if("signature".equals(type))
				mesg += "Signing Certificate OK\n  * the signer is trusted";
			else if("TSA".equals(type))
				mesg += "TSA Certificate OK\n  * the time-stamping authority is trusted";
			mesg += "\n  signer = " + eeCert.getSubjectX500Principal().getName();
			if(pr.trustAnchorCert_ != null)
				mesg += "\n  trust anchor = " + pr.trustAnchorCert_.getSubjectX500Principal().getName();

			logs.add(new LJVLog(LJVL_OK, LJSERR_NO_ERROR, pos, mesg));

			if(rc.valid_ != LJVS_INVALID && rc.valid_ != LJVS_INDETERMINATE)
				rc.valid_ = LJVS_VALID;

			return LJSERR_NO_ERROR;

		}
		catch(CertificateExpiredException e) {
			err = LJSERR_PKI_CERT_EXPIR;
			String mesg = type + " certificate has expired";
			mesg += "\n  signer = " + eeCert.getSubjectX500Principal().getName();
			if((vFlag & LJVF_DEBUG_INFO) != 0)
				mesg += "\n" + e.getMessage();
			logs.add(new LJVLog(LJVL_ERROR, err, pos, mesg));
//			logs.add(new LJVLog(LJVL_ERROR, err, pos, type + " certificate has expired: " + e.getMessage()));
			rc.status_ = LJVL_ERROR;
			rc.valid_ = LJVS_INVALID;
			return err;
		}
		catch(CertificateNotYetValidException e) {
			err = LJSERR_PKI_CERT_EXPIR;
			String mesg = type + " certificate is not yet valid";
			mesg += "\n  signer = " + eeCert.getSubjectX500Principal().getName();
			if((vFlag & LJVF_DEBUG_INFO) != 0)
				mesg += "\n" + e.getMessage();
			logs.add(new LJVLog(LJVL_ERROR, err, pos, mesg));
//			logs.add(new LJVLog(LJVL_ERROR, err, pos, type + " certificate is not yet valid: " + e.getMessage()));
			rc.status_ = LJVL_ERROR;
			rc.valid_ = LJVS_INVALID;
			return err;
		}
		catch(Exception e) {
			err = LJSERR_EXCEPTION;
			String mesg = type + " certificate verification exception";
			mesg += "\n  signer = " + eeCert.getSubjectX500Principal().getName();
			if((vFlag & LJVF_DEBUG_INFO) != 0)
				mesg += "\n" + e.getMessage();
			logs.add(new LJVLog(LJVL_FATAL, err, pos, mesg));
//			logs.add(new LJVLog(LJVL_FATAL, err, pos, type + " certificate verification exception: " + e.getMessage()));
			rc.status_ = LJVL_FATAL;
			rc.valid_ = LJVS_INVALID;
			return err;
		}
	}

	/* Add a certificate if absent */
	private void addCertIfAbsent(List<X509Certificate> list, X509Certificate cert) {
		if(list == null || cert == null)
			return;
		for(int i=0; i<list.size(); i++) {
			X509Certificate c = list.get(i);
			if(c != null && c.equals(cert))
				return;
		}
		list.add(cert);
	}

	/* Add an array without duplicates */
	private void addCertsIfAbsent(List<X509Certificate> list, X509Certificate[] certs) {
		if(list == null || certs == null)
			return;
		for(int i=0; i<certs.length; i++) {
			addCertIfAbsent(list, certs[i]);
		}
	}

	/* Add a list without duplicates */
	private void addCertsIfAbsent(List<X509Certificate> list, List<X509Certificate> certs) {
		if(list == null || certs == null)
			return;
		for(int i=0; i<certs.size(); i++) {
			addCertIfAbsent(list, certs.get(i));
		}
	}

	/* Instant -> Date */
	private Date toDate(Instant t) {
		return (t != null) ? Date.from(t) : null;
	}
	/* =========================================================================== */

	/* --------------------------------------------------------------------------- */
	/* Obtain signed JSON */

	/* Obtain signed JSON */
	@Override
	public byte[] get(Boolean reload) {
		byte[] json = null;
		return json;		
	}

	/* Save signed JSON to a file */
	@Override
	public int save(String uri, Boolean reload) {
		// Output the signed JSON document.
		int rc = LJSERR_NO_ERROR;
		byte[] json = get(reload);
		if(json == null || json.length <= 0)
			return LJSERR_GET_JSON;
		try {
			writeBinary(uri, json);
		} catch(IOException e) {
			rc = LJSERR_IO_EXCEPTION;
		}
		return rc;		
	}

	/* --------------------------------------------------------------------------- */
	/* Add a signature target (reference) */

	/* Add a detached (external) signature target */
	@Override
	public int addFile(String uri) {
		int rc = LJSERR_NOT_SUPPORT;
		return rc;
	}

	/* --------------------------------------------------------------------------- */
	/* Signing */

	/* Execute signing */
	@Override
	public int execSign(String p12file, String p12pswd, String[] certs, int fxsFlag) {
		int rc = LJSERR_NOT_SUPPORT;
		return rc;
	}

	/* --------------------------------------------------------------------------- */
	/* Signature timestamp processing */

	/* Add a signature timestamp */
	@Override
	public int addEsT(String tsUrl, String bUser, String bPswd)
	{
		int rc = LJVS_NO_SIGN;


		return LJSERR_NO_ERROR;
	}

	/* --------------------------------------------------------------------------- */
	/* Verification */

	/* Obtain the signing certificate */
	@Override
	public X509Certificate getSignerCert(int snum) {
		X509Certificate cert = null;
		return cert;
	}

	/* Obtain the signing certificate */
	@Override
	public X509Certificate[] getAllCerts(int snum) {
		X509Certificate[] certs = null;
		return certs;
	}

    /* Return the signature timestamp */
	@Override
    public TimeStamp getEsT(int snum) {
        TimeStamp sts = null;

		return sts;
    }

	/* --------------------------------------------------------------------------- */
	/* Utilities */

	/* Set the root directory used as the base for URIs */
	@Override
	public void setRootDir(String rootDir) {
		rootDir_ = rootDir;
	}
	
	/* Set the hash algorithm used for hash and signature calculations */
	@Override
	public void setHashAlg(String hashAlg) {
		hashAlg_ = hashAlg;
	}

	/* --------------------------------------------------------------------------- */
	/* Error handling */

	private	int lastError_ = LJSERR_NO_ERROR;				// Stores the most recent error value
	public int getLastError() { return lastError_; }		// Returns the most recent error value
	public void clearLastError() {							// Clears the most recent error value
		lastError_ = LJSERR_NO_ERROR;
	}
	private int setLastError(int fxerr) {					// Sets an error value (internal use)
		lastError_ = fxerr;
		return fxerr;
	}
	
	/* --------------------------------------------------------------------------- */
	/* Internal utilities */

	/* Returns a path considering the root directory */
	private String getPath(String file) {
		if(file == null)
			return null;

		File path = new File(file);
		if(path.isAbsolute() || rootDir_ == null || rootDir_.length() <= 0)
			return path.getPath();

		return new File(rootDir_, file).getPath();
	}
	
	/* Obtain binary data from a file. */
	private byte[] getBinary(String uri) {
		clearLastError();
		if(uri == null || uri.length() <= 0) {
			setLastError(LJSERR_FILE_READ);
			return null;
		}

		try {
			File inFile = new File(getPath(uri));
			if(!inFile.isFile()) {
				setLastError(LJSERR_FILE_NOTFOUND);
				return null;
			}
			return java.nio.file.Files.readAllBytes(inFile.toPath());
		}
		catch(IOException | SecurityException e) {
			setLastError(LJSERR_FILE_READ);
			return null;
		}
	}

	/* Hash calculation */
	private byte[] getHash(byte[] data, String hashType) {
		byte[] hash = null;
		MessageDigest md = null;
		try {
			if(hashType == null || hashType.equals(HASH_SHA256) ) {
				md = MessageDigest.getInstance("SHA-256");
			} else if(hashType.equals(HASH_SHA384)) {
				md = MessageDigest.getInstance("SHA-384");
			} else if(hashType.equals(HASH_SHA512)) {
				md = MessageDigest.getInstance("SHA-512");
			} else if(hashType.equals(HASH_SHA1)) {
				md = MessageDigest.getInstance("SHA-1");
			} else {
				return null;
			}
	        md.update(data);
	        hash = md.digest();
		} catch (NoSuchAlgorithmException e) {
//			e.printStackTrace();
			return null;
		}
        return hash;
	}

	private void writeBinary(String path, byte[] bin) throws IOException {
		try {
			FileOutputStream output = new FileOutputStream(path);
			output.write(bin,0,bin.length);
 			output.flush();
 			output.close();
		} catch(Exception e) {
	        throw new IOException("file write error: " + path );
		}
	}

	public static String bin2hex(byte[] data) {
		StringBuffer sb = new StringBuffer();
		for (byte b : data) {
			String s = Integer.toHexString(0xff & b);
			if (s.length() == 1)
				sb.append("0");
			sb.append(s);
		}
		return sb.toString();
	}

	/* --------------------------------------------------------------------------- */

	/* Base64URL decoding */
    public static byte[] decB64Url(String input) {
    	return Base64.getUrlDecoder().decode(input);
    }
    public static String decB64UrlStr(String input) {
        byte[] decoded = Base64.getUrlDecoder().decode(input);
        return new String(decoded, StandardCharsets.UTF_8);
    }
	/* Base64 decoding */
    public static byte[] decB64(String input) {
    	return Base64.getDecoder().decode(input);
    }
    public static String decB64Str(String input) {
        byte[] decoded = Base64.getDecoder().decode(input);
        return new String(decoded, StandardCharsets.UTF_8);
    }

	/* Base64URL encoding */
    public static String encB64Url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }
    public static String encB64UrlStr(String input) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
    }

	/* Obtain required text */
    private static String getText(JsonNode node, String field) {
        JsonNode v = node.get(field);
        if (v == null || !v.isTextual())
        	throw new IllegalArgumentException("Missing field: " + field);
        return v.asText();
    }
	/* Obtain optional text */
    private static String optText(JsonNode node, String field) {
        if (node == null || node.isMissingNode() || node.isNull())
        	return null;
        JsonNode v = node.get(field);
        return (v != null && v.isTextual()) ? v.asText() : null;
    }

	/* Convert a date-time to an Instant in UTC */
    private static Instant getUTC(String s) {
        return OffsetDateTime.parse(s).toInstant();
    }

}
