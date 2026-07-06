/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package org.ossal.LtvJws;

import java.io.*;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.security.cert.CertPath;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.security.cert.CertPathBuilderException;
import java.util.*;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * PKI: cryptography and PKI utility class.
 *
 * <p>Public API names are retained for compatibility. Internal helpers use
 * shorter names only.</p>
 * @author miyachi
 *
 */
public class PKI {

    /**
     * Calculates a hash value using the specified algorithm.
     *
     * @param data the binary data to hash
     * @param hashAlgName the hash algorithm name, such as "SHA-256", "SHA-384", or "SHA-512"
     * @return the calculated hash value, or {@code null} if the algorithm is unavailable
     */
    public static byte[] getHash(byte[] data, String hashAlgName)
    {
        byte[] hash = null;
        MessageDigest md = null;
        try {
            md = MessageDigest.getInstance(hashAlgName);
            md.update(data);
            hash = md.digest();
        } catch (NoSuchAlgorithmException e) {
            hash = null;
            e.printStackTrace();
        }
        return hash;
    }

    /**
     * Parses one ASN.1 BER/DER object and returns its metadata.
     *
     * @param data the ASN.1 BER/DER data
     * @param pos the starting offset
     * @return the parsed ASN.1 object information, or {@code null} on failure
     */
    public static ASN1_OBJ parseObj(byte[] data, int pos)
    {
        return parseObj(data, pos, false);
    }

    /**
     * Parses one ASN.1 BER/DER object and returns its metadata.
     *
     * @param data the ASN.1 BER/DER data
     * @param pos the starting offset
     * @param body {@code false} to return only the value, or {@code true} to return the complete encoded object
     * @return the parsed ASN.1 object information, or {@code null} on failure
     */
    public static ASN1_OBJ parseObj(byte[] data, int pos, boolean body)
    {
        if(data == null || data.length < 2)
            return null;
        if(pos < 0 || pos >= data.length)
            return null;

        int start = pos;
        int max = data.length;

        ASN1_OBJ obj = new ASN1_OBJ();
        byte tag_field = data[pos++];
        obj.head_ = tag_field;
        obj.class_ = (byte)(tag_field & DERHead.CLS_MASK);
        obj.tag_   = (byte)(tag_field & DERHead.TAG_MASK);
        if((tag_field & DERHead.CONSTRUCTED) == 0x00)
            obj.construct_ = false;
        else
            obj.construct_ = true;

        if(pos >= max)
            return null;

        if( ( data[pos] & DERHead.LEN_EXTEND ) == 0 ) {
            obj.len_= data[pos++] & 0xff;
        } else {
            int sz = data[pos++] & DERHead.LEN_MASK;
            if( pos > max )
                return null;
            if( sz > 4 || sz <= 0 )
                return null;
            int sz2 = 0;
            for( int i=sz-1; i>=0; i-- ) {
                if(pos >= max)
                    return null;
                sz2 |= (data[pos++] & 0xff) << ( 8 * i );
                if( pos > max )
                    return null;
            }
            if( sz2 < 0 || sz2 > max - pos)
                return null;
            obj.len_ = sz2;
        }
        if(obj.len_ < 0)
            return null;

        if(body)
        {
            int len = pos - start + obj.len_;
            obj.value_ = new byte[len];
            System.arraycopy( data, start, obj.value_, 0, len );
        }
        else
        {
            obj.value_ = new byte[obj.len_];
            System.arraycopy( data, pos, obj.value_, 0, obj.len_ );
        }
        obj.pos_  = pos + obj.len_;
        return obj;
    }

    /** Checks whether an OID matches the specified value. */
    public static boolean isOID(byte[] value, byte[] oid)
    {
        return isEqual(value, oid);
    }

    /** Checks whether two byte arrays are equal. */
    public static boolean isEqual(byte[] arg1, byte[] arg2)
    {
        if(arg1 == null || arg2 == null)
            return false;
        if(arg1.length != arg2.length)
            return false;
        if(arg1.length <= 0)
            return false;
        for(int i=0; i<arg1.length; i++)
        {
            if(arg1[i] != arg2[i])
                return false;
        }
        return true;
    }

    /** Converts a byte array to a lowercase hexadecimal string. */
    public static String toHex(byte[] arg)
    {
        if(arg == null || arg.length <= 0)
            return null;
        StringBuffer hex = new StringBuffer();
        for(int i=0; i<arg.length; i++)
        {
            hex.append(String.format("%02x", arg[i] & 0xff));
        }
        return hex.toString();
    }

    /** Converts an ASN.1 GENERALIZED TIME value to W3C-DTF format. */
    public static String toDTF(String genTime)
    {
        String dtf = "";
        if(genTime.length() >= 4)
            dtf += genTime.substring(0, 4);
        if(genTime.length() >= 6)
            dtf += "-" + genTime.substring(4, 6);
        if(genTime.length() >= 8)
            dtf += "-" + genTime.substring(6, 8);
        if(genTime.length() >= 10)
            dtf += "T" + genTime.substring(8, 10);
        if(genTime.length() >= 12)
            dtf += ":" + genTime.substring(10, 12);
        if(genTime.length() >= 14)
            dtf += ":" + genTime.substring(12, 14);
        if(genTime.length() >= 15)
        {
            if(!"Z".equals(genTime.substring(14, 15)))
                dtf += ".";
            dtf += genTime.substring(14);
        }
        return dtf;
    }

    // ---------------------------------------------------------------------------
    // OID definitions.
    public interface OID {
        public static final byte[] SIGNED_DATA =      // 1.2.840.113549.1.7.2
            { 0x2a, (byte)0x86, 0x48, (byte)0x86, (byte)0xf7, 0x0d, 0x01, 0x07, 0x02 };
        public static final byte[] CONTENT_TYPE =     // 1.2.840.113549.1.9.3
            { 0x2a, (byte)0x86, 0x48, (byte)0x86, (byte)0xf7, 0x0d, 0x01, 0x09, 0x03 };
        public static final byte[] MESSAGE_DIGEST =   // 1.2.840.113549.1.9.4
            { 0x2a, (byte)0x86, 0x48, (byte)0x86, (byte)0xf7, 0x0d, 0x01, 0x09, 0x04 };
        public static final byte[] SIGNING_TIME =     // 1.2.840.113549.1.9.5
            { 0x2a, (byte)0x86, 0x48, (byte)0x86, (byte)0xf7, 0x0d, 0x01, 0x09, 0x05 };
        public static final byte[] TIMESTAMP_TOKEN =  // 1.2.840.113549.1.9.16.1.4
            { 0x2a, (byte)0x86, 0x48, (byte)0x86, (byte)0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04 };
        public static final byte[] SIGNING_CERT =     // 1.2.840.113549.1.9.16.2.12
            { 0x2a, (byte)0x86, 0x48, (byte)0x86, (byte)0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0c };
        public static final byte[] RSA_ENC =          // 1.2.840.113549.1.1.1
            { 0x2a, (byte)0x86, 0x48, (byte)0x86, (byte)0xf7, 0x0d, 0x01, 0x01, 0x01 };
        public static final byte[] SHA_1 =            // 1.3.14.3.2.26
            { 0x2b, 0x0e, 0x03, 0x02, 0x1a };
        public static final byte[] SHA_256 =          // 2.16.840.1.101.3.4.2.1
            { 0x60, (byte)0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
        public static final byte[] SHA_384 =          // 2.16.840.1.101.3.4.2.2
            { 0x60, (byte)0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 };
        public static final byte[] SHA_512 =          // 2.16.840.1.101.3.4.2.3
            { 0x60, (byte)0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };

        public static final byte[] ID_PE_AUTHORITY_INFO_ACCESS = // 1.3.6.1.5.5.7.1.1
            { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01 };
        public static final byte[] ID_AD_OCSP = // 1.3.6.1.5.5.7.48.1
            { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01 };
        public static final byte[] ID_AD_CAISSUERS = // 1.3.6.1.5.5.7.48.2
            { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02 };

		public static final byte[] ECDSA_WITH_SHA256 =   // 1.2.840.10045.4.3.2
		    { 0x2a, (byte)0x86, 0x48, (byte)0xce, 0x3d, 0x04, 0x03, 0x02 };
		public static final byte[] ECDSA_WITH_SHA384 =   // 1.2.840.10045.4.3.3
		    { 0x2a, (byte)0x86, 0x48, (byte)0xce, 0x3d, 0x04, 0x03, 0x03 };
		public static final byte[] ECDSA_WITH_SHA512 =   // 1.2.840.10045.4.3.4
		    { 0x2a, (byte)0x86, 0x48, (byte)0xce, 0x3d, 0x04, 0x03, 0x04 };
    }

    // ---------------------------------------------------------------------------
    // ASN.1 BER/DER header definitions.
    public interface DERHead {
        public static final byte CONSTRUCTED         = 0x20;
        public static final byte CLS_MASK            = (byte)0xc0;
        public static final byte CLS_TAGTYPE         = 0x00;
        public static final byte CLS_APPLICATION     = 0x40;
        public static final byte CLS_PRIVATE         = (byte)0xc0;
        public static final byte CLS_CONTEXTSPECIFIC = (byte)0x80;
        public static final byte TAG_MASK            = 0x1f;
        public static final byte LEN_MASK            = 0x1f;
        public static final byte LEN_EXTEND          = (byte)0x80;
    }

    // ---------------------------------------------------------------------------
    // ASN.1 BER/DER tag definitions.
    public interface DERTag {
        public static final byte BOOLEAN             = 0x01;
        public static final byte INTEGER             = 0x02;
        public static final byte BIT_STRING          = 0x03;
        public static final byte OCTET_STRING        = 0x04;
        public static final byte NULL                = 0x05;
        public static final byte OBJECT_IDENTIFIER   = 0x06;
        public static final byte EXTERNAL            = 0x08;
        public static final byte ENUMERATED          = 0x0a;
        public static final byte UTF8_STRING         = 0x0c;
        public static final byte SEQUENCE            = 0x10;
        public static final byte SET                 = 0x11;
        public static final byte NUMERIC_STRING      = 0x12;
        public static final byte PRINTABLE_STRING    = 0x13;
        public static final byte T61_STRING          = 0x14;
        public static final byte VIDEOTEX_STRING     = 0x15;
        public static final byte IA5_STRING          = 0x16;
        public static final byte UTC_TIME            = 0x17;
        public static final byte GENERALIZED_TIME    = 0x18;
        public static final byte GRAPHIC_STRING      = 0x19;
        public static final byte VISIBLE_STRING      = 0x1a;
        public static final byte GENERAL_STRING      = 0x1b;
        public static final byte UNIVERSAL_STRING    = 0x1c;
        public static final byte BMP_STRING          = 0x1e;
    }

    /** Performs an HTTP request. */
    /**
     * Performs an HTTP request.
     *
     * <p><strong>Experimental behavior:</strong> HTTPS server-certificate and
     * hostname checks are disabled for this connection only. Callers must
     * validate downloaded CRLs, issuer certificates, and OCSP responses before
     * trusting them. This method is not intended for production use or for
     * sending confidential credentials.</p>
     */
    public static byte[] httpConnect(
            String url,
            byte[] send,
            String contentType,
            String userid,
            String passwd)
    {
        if(url == null)
            return null;

        HttpURLConnection connection = null;
        try {
            URL server = new URI(url).toURL();
            connection = (HttpURLConnection)server.openConnection();

            if(connection instanceof HttpsURLConnection) {
                TrustManager[] trustAll = { new X509TrustManager() {
                    @Override
                    public X509Certificate[] getAcceptedIssuers() {
                        return new X509Certificate[0];
                    }
                    @Override
                    public void checkClientTrusted(X509Certificate[] chain, String authType)
                            throws CertificateException {
                    }
                    @Override
                    public void checkServerTrusted(X509Certificate[] chain, String authType)
                            throws CertificateException {
                    }
                } };
                SSLContext context = SSLContext.getInstance("TLS");
                context.init(null, trustAll, null);

                HttpsURLConnection https = (HttpsURLConnection)connection;
                https.setSSLSocketFactory(context.getSocketFactory());
                https.setHostnameVerifier(new HostnameVerifier() {
                    @Override
                    public boolean verify(String hostname, SSLSession session) {
                        return true;
                    }
                });
            }

            connection.setConnectTimeout(30 * 1000);
            connection.setUseCaches(false);
            connection.setRequestProperty("Connection", "Keep-Alive");

            if(userid != null && passwd != null) {
                String token = userid + ":" + passwd;
                String basic = Base64.getEncoder().encodeToString(token.getBytes());
                connection.setRequestProperty("Authorization", "Basic " + basic);
            }

            if(send != null && send.length > 0) {
                connection.setRequestMethod("POST");
                connection.setDoOutput(true);
                connection.setRequestProperty(
                        "Content-Type", contentType != null ? contentType : "text/plain");
                try(OutputStream out = new BufferedOutputStream(connection.getOutputStream())) {
                    out.write(send);
                }
            }
            else {
                connection.setRequestMethod("GET");
            }

            if(connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                System.out.println("http error: status = " + connection.getResponseCode());
                return null;
            }

            try(InputStream in = new BufferedInputStream(connection.getInputStream());
                    ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[10240];
                int count;
                while((count = in.read(buffer)) >= 0) {
                    out.write(buffer, 0, count);
                }
                return out.toByteArray();
            }
        }
        catch(Exception e) {
            System.out.println(e);
            return null;
        }
        finally {
            if(connection != null)
                connection.disconnect();
        }
    }

    /** AccessDescription */
    public static class AccessDescriptionInfo {
        public String method_;
        public String location_;
        public byte[] methodOid_;
        public AccessDescriptionInfo(String method, String location, byte[] methodOid) {
            method_ = method;
            location_ = location;
            methodOid_ = methodOid;
        }
    }

    /** AuthorityInfoAccess */
    public static class AuthorityInfoAccessInfo {
        public List<String> ocsp_ = new ArrayList<String>();
        public List<String> caIssuers_ = new ArrayList<String>();
        public List<AccessDescriptionInfo> accessDescriptions_ = new ArrayList<AccessDescriptionInfo>();
    }

    /** CRL validation result. */
    public static class CRLCheckResult {
        public String url_;
        public X509CRL crl_;
        public X509Certificate issuer_;
        public boolean signatureValid_;
        public boolean revoked_;
        public X509CRLEntry entry_;
        public String error_;
    }

    /** Simplified revocation-check result obtained through AIA/CRLDP. */
    public static class RevocationInfo {
        public List<CRLCheckResult> crlChecks_ = new ArrayList<CRLCheckResult>();
        public List<X509CRL> crls_ = new ArrayList<X509CRL>();
        public boolean crlChecked_;
        public boolean revoked_;
        public String error_;
    }

	/** Certificate path build and validation result. */
	public static class PathBuildResult {
	    public boolean valid_;
	    public String error_;
	    public boolean missingIntermediate_;
	    public boolean missingTrustAnchor_;
	    public CertPath certPath_;
	    public X509Certificate trustAnchorCert_;
	    public PublicKey trustAnchorKey_;
	    public X509Certificate pathTopCert_;
	    public List<X509Certificate> pathCerts_ = new ArrayList<X509Certificate>();
	}

    /** Converts an OID byte sequence to a dotted-decimal string. */
    public static String oidToString(byte[] oid)
    {
        if(oid == null || oid.length <= 0)
            return null;

        StringBuffer sb = new StringBuffer();
        int first = oid[0] & 0xff;
        int x = first / 40;
        int y = first % 40;
        sb.append(x).append('.').append(y);

        long value = 0;
        for(int i=1; i<oid.length; i++) {
            int b = oid[i] & 0xff;
            value = (value << 7) | (b & 0x7f);
            if((b & 0x80) == 0) {
                sb.append('.').append(value);
                value = 0;
            }
        }
        return sb.toString();
    }

    /** Adds a non-empty string to a list if it is not already present. */
    private static void add(List<String> list, String value)
    {
        if(list == null || value == null || value.length() <= 0)
            return;
        if(!list.contains(value))
            list.add(value);
    }

    /** Removes the outer OCTET STRING wrapper from an extension value. */
    private static byte[] unwrapExt(byte[] extValue)
    {
        if(extValue == null)
            return null;

        ASN1_OBJ extObj = parseObj(extValue, 0, false);
        if(extObj == null)
            return null;
        if(extObj.class_ != DERHead.CLS_TAGTYPE ||
           extObj.tag_   != DERTag.OCTET_STRING)
            return null;

        return extObj.value_;
    }

    /** Recursively collects context-specific [6] URI values from ASN.1 objects. */
    private static void addUris(byte[] data, List<String> result) throws Exception
    {
        if(data == null || data.length < 2)
            return;

        int pos = 0;
        while(pos < data.length) {
            ASN1_OBJ obj = parseObj(data, pos, false);
            if(obj == null)
                break;
            pos = obj.pos_;

            if(obj.class_ == DERHead.CLS_CONTEXTSPECIFIC &&
               obj.tag_   == 6 &&
               !obj.construct_) {
                String uri = new String(obj.value_, "US-ASCII");
                add(result, uri);
                continue;
            }

            if(obj.construct_ || obj.class_ == DERHead.CLS_CONTEXTSPECIFIC) {
                addUris(obj.value_, result);
            }
        }
    }

    /** Returns a URI from a GeneralName value. */
    private static String uri(ASN1_OBJ gn) throws Exception
    {
        if(gn == null)
            return null;

        if(gn.class_ == DERHead.CLS_CONTEXTSPECIFIC &&
           gn.tag_   == 6 &&
           !gn.construct_) {
            return new String(gn.value_, "US-ASCII");
        }

        List<String> uris = new ArrayList<String>();
        addUris(gn.value_, uris);
        if(uris.size() <= 0)
            return null;
        return uris.get(0);
    }

    /** Returns CRL Distribution Point URLs from an X.509 certificate. */
    public static List<String> getCRLDistributionPoints(X509Certificate cert) throws Exception
    {
        byte[] extValue = cert.getExtensionValue("2.5.29.31");
        if(extValue == null)
            return Collections.emptyList();

        List<String> result = new ArrayList<String>();
        byte[] body = unwrapExt(extValue);
        if(body == null)
            return result;

        ASN1_OBJ seq = parseObj(body, 0, false);
        if(seq == null ||
           seq.class_ != DERHead.CLS_TAGTYPE ||
           seq.tag_   != DERTag.SEQUENCE ||
           !seq.construct_)
            return result;

        int dpPos = 0;
        byte[] dpSeqBody = seq.value_;
        while(dpPos < dpSeqBody.length) {
            ASN1_OBJ dpObj = parseObj(dpSeqBody, dpPos, false);
            if(dpObj == null)
                break;
            dpPos = dpObj.pos_;

            if(dpObj.class_ != DERHead.CLS_TAGTYPE ||
               dpObj.tag_   != DERTag.SEQUENCE ||
               !dpObj.construct_)
                continue;

            int fieldPos = 0;
            byte[] dpBody = dpObj.value_;
            while(fieldPos < dpBody.length) {
                ASN1_OBJ field = parseObj(dpBody, fieldPos, false);
                if(field == null)
                    break;
                fieldPos = field.pos_;

                if(field.class_ == DERHead.CLS_CONTEXTSPECIFIC &&
                   field.tag_   == 0) {
                    addUris(field.value_, result);
                }
            }
        }

        return result;
    }

    /** Returns the Authority Information Access extension information. */
    public static AuthorityInfoAccessInfo getAuthorityInfoAccess(X509Certificate cert) throws Exception
    {
        byte[] extValue = cert.getExtensionValue("1.3.6.1.5.5.7.1.1");
        if(extValue == null)
            return null;

        byte[] body = unwrapExt(extValue);
        if(body == null)
            return null;

        ASN1_OBJ seq = parseObj(body, 0, false);
        if(seq == null ||
           seq.class_ != DERHead.CLS_TAGTYPE ||
           seq.tag_   != DERTag.SEQUENCE ||
           !seq.construct_)
            return null;

        AuthorityInfoAccessInfo info = new AuthorityInfoAccessInfo();

        int pos = 0;
        byte[] adSeqBody = seq.value_;
        while(pos < adSeqBody.length) {
            ASN1_OBJ adObj = parseObj(adSeqBody, pos, false);
            if(adObj == null)
                break;
            pos = adObj.pos_;

            if(adObj.class_ != DERHead.CLS_TAGTYPE ||
               adObj.tag_   != DERTag.SEQUENCE ||
               !adObj.construct_)
                continue;

            byte[] adBody = adObj.value_;
            int p = 0;

            ASN1_OBJ methodObj = parseObj(adBody, p, false);
            if(methodObj == null)
                continue;
            p = methodObj.pos_;

            ASN1_OBJ locObj = parseObj(adBody, p, false);
            if(locObj == null)
                continue;

            if(methodObj.class_ != DERHead.CLS_TAGTYPE ||
               methodObj.tag_   != DERTag.OBJECT_IDENTIFIER)
                continue;

            byte[] methodOid = methodObj.value_;
            String method = oidToString(methodOid);

            if(isOID(methodOid, OID.ID_AD_OCSP))
                method = "OCSP";
            else if(isOID(methodOid, OID.ID_AD_CAISSUERS))
                method = "caIssuers";

            String uri = uri(locObj);
            if(uri == null)
                continue;

            AccessDescriptionInfo adi = new AccessDescriptionInfo(method, uri, methodOid);
            info.accessDescriptions_.add(adi);

            if("OCSP".equals(method))
                add(info.ocsp_, uri);
            else if("caIssuers".equals(method))
                add(info.caIssuers_, uri);
        }

        return info;
    }

    /** Returns OCSP responder URLs from a certificate. */
    public static List<String> getOCSPUrls(X509Certificate cert) throws Exception
    {
        AuthorityInfoAccessInfo aia = getAuthorityInfoAccess(cert);
        if(aia == null)
            return Collections.emptyList();
        return aia.ocsp_;
    }

    /** Returns caIssuers URLs from a certificate. */
    public static List<String> getCAIssuersUrls(X509Certificate cert) throws Exception
    {
        AuthorityInfoAccessInfo aia = getAuthorityInfoAccess(cert);
        if(aia == null)
            return Collections.emptyList();
        return aia.caIssuers_;
    }

    /** Returns the first caIssuers URL from a certificate. */
    public static String getCAIssuersUrl(X509Certificate cert) throws Exception
    {
        List<String> list = getCAIssuersUrls(cert);
        if(list == null || list.size() <= 0)
            return null;
        return list.get(0);
    }

    /** Downloads one X.509 certificate from a URL. */
    public static X509Certificate downloadCertificate(String url) throws Exception
    {
        if(url == null || url.length() <= 0)
            return null;

        byte[] bin = httpConnect(url, null, null, null, null);
        if(bin == null || bin.length <= 0)
            return null;

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        ByteArrayInputStream in = new ByteArrayInputStream(bin);
        try {
            return (X509Certificate)cf.generateCertificate(in);
        }
        finally {
            in.close();
        }
    }

    /** Downloads an X.509 CRL from a URL. */
    public static X509CRL downloadCRL(String url) throws Exception
    {
        if(url == null || url.length() <= 0)
            return null;

        byte[] bin = httpConnect(url, null, null, null, null);
        if(bin == null || bin.length <= 0)
            return null;

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        ByteArrayInputStream in = new ByteArrayInputStream(bin);
        try {
            return (X509CRL)cf.generateCRL(in);
        }
        finally {
            in.close();
        }
    }

    /** Downloads the issuer certificate from a caIssuers URL. */
    public static X509Certificate downloadIssuerCertificate(X509Certificate cert) throws Exception
    {
        String url = getCAIssuersUrl(cert);
        if(url == null)
            return null;
        return downloadCertificate(url);
    }

    /** Checks whether {@code cert.issuer} matches {@code issuerCert.subject}. */
    public static boolean isIssuedBy(X509Certificate cert, X509Certificate issuerCert)
    {
        if(cert == null || issuerCert == null)
            return false;
        return cert.getIssuerX500Principal().equals(issuerCert.getSubjectX500Principal());
    }

    /** Verifies a certificate signature using the issuer certificate. */
    public static boolean verifyCertificateSignature(X509Certificate cert, X509Certificate issuerCert)
    {
        if(cert == null || issuerCert == null)
            return false;
        try {
            PublicKey pk = issuerCert.getPublicKey();
            cert.verify(pk);
            return true;
        }
        catch(Exception e) {
            return false;
        }
    }

    /** Performs a basic check to determine whether a certificate is self-signed. */
    public static boolean isSelfSigned(X509Certificate cert)
    {
        if(cert == null)
            return false;
        try {
            if(!cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal()))
                return false;
            cert.verify(cert.getPublicKey());
            return true;
        }
        catch(Exception e) {
            return false;
        }
    }

    /** Verifies a CRL signature using the issuer certificate. */
    public static boolean verifyCRLSignature(X509CRL crl, X509Certificate issuerCert)
    {
        if(crl == null || issuerCert == null)
            return false;
        try {
            crl.verify(issuerCert.getPublicKey());
            return true;
        }
        catch(Exception e) {
            return false;
        }
    }

    /** Checks whether the CRL issuer DN matches the issuer certificate subject DN. */
    public static boolean isCRLIssuedBy(X509CRL crl, X509Certificate issuerCert)
    {
        if(crl == null || issuerCert == null)
            return false;
        return crl.getIssuerX500Principal().equals(issuerCert.getSubjectX500Principal());
    }

    /** Returns the revocation entry for a certificate in a CRL, if present. */
    public static X509CRLEntry getRevokedEntry(X509CRL crl, X509Certificate cert)
    {
        if(crl == null || cert == null)
            return null;
        BigInteger serial = cert.getSerialNumber();
        return crl.getRevokedCertificate(serial);
    }

    /** Finds the issuer certificate from a list of candidate certificates. */
    public static X509Certificate findIssuerCertificate(X509Certificate cert, List<X509Certificate> candidates)
    {
        if(cert == null || candidates == null)
            return null;

        for(int i=0; i<candidates.size(); i++) {
            X509Certificate c = candidates.get(i);
            if(c == null)
                continue;
            if(!isIssuedBy(cert, c))
                continue;
            if(verifyCertificateSignature(cert, c))
                return c;
        }
        return null;
    }


	/** Builds a chain upward using candidate certificates and trusted roots. */
	public static List<X509Certificate> buildChainFromCandidates(
	        X509Certificate targetCert,
	        List<X509Certificate> intermediateCerts,
	        X509Certificate[] trustedRoots,
	        int maxDepth) throws Exception
	{
	    List<X509Certificate> chain = new ArrayList<X509Certificate>();
	    if(targetCert == null)
	        return chain;

	    List<X509Certificate> candidates = new ArrayList<X509Certificate>();

	    // Intermediate certificates
	    if(intermediateCerts != null) {
	        for(int i = 0; i < intermediateCerts.size(); i++) {
	            X509Certificate c = intermediateCerts.get(i);
	            if(c != null && !c.equals(targetCert) && !candidates.contains(c))
	                candidates.add(c);
	        }
	    }

	    // Include trusted roots as path-building candidates.
	    if(trustedRoots != null) {
	        for(int i = 0; i < trustedRoots.length; i++) {
	            X509Certificate c = trustedRoots[i];
	            if(c != null && !c.equals(targetCert) && !candidates.contains(c))
	                candidates.add(c);
	        }
	    }

	    X509Certificate current = targetCert;
	    chain.add(current);

	    if(maxDepth <= 0)
	        maxDepth = 8;

	    for(int i = 0; i < maxDepth; i++) {
	        X509Certificate issuer = findIssuerCertificate(current, candidates);
	        if(issuer == null)
	            break;

	        boolean exists = false;
	        for(int j = 0; j < chain.size(); j++) {
	            if(chain.get(j).equals(issuer)) {
	                exists = true;
	                break;
	            }
	        }
	        if(exists)
	            break;

	        chain.add(issuer);

	        if(isSelfSigned(issuer))
	            break;

	        current = issuer;
	    }

	    return chain;
	}

	/** Returns the matching trust anchor for the top certificate, if any. */
	public static X509Certificate findMatchingTrustAnchor(
	        X509Certificate cert,
	        X509Certificate[] trustedRoots)
	{
	    if(cert == null || trustedRoots == null)
	        return null;

	    for(int i = 0; i < trustedRoots.length; i++) {
	        X509Certificate root = trustedRoots[i];
	        if(root == null)
	            continue;
	        if(cert.equals(root))
	            return root;
	    }
	    return null;
	}

	/** Classifies a PKIX path-build failure at a high level. */
	public static int classifyPathFailure(
	        X509Certificate targetCert,
	        List<X509Certificate> intermediateCerts,
	        X509Certificate[] trustedRoots) throws Exception
	{
	    // 0 = other / cannot determine
	    // 1 = missing trust anchor
	    // 2 = missing intermediate certificate

	    List<X509Certificate> chain = buildChainFromCandidates(targetCert, intermediateCerts, trustedRoots, 16);
	    if(chain == null || chain.isEmpty())
	        return 2;

	    X509Certificate top = chain.get(chain.size() - 1);

	    // Did not reach a self-signed certificate: an intermediate certificate is missing.
	    if(!isSelfSigned(top))
	        return 2;

	    // Reached a self-signed certificate, but it is not trusted: the trust anchor is missing.
	    if(findMatchingTrustAnchor(top, trustedRoots) == null)
	        return 1;

	    return 0;
	}

    /** Finds the issuer certificate, or attempts retrieval through AIA caIssuers when necessary. */
    public static X509Certificate resolveIssuerCertificate(X509Certificate cert, List<X509Certificate> candidates) throws Exception
    {
        X509Certificate issuer = findIssuerCertificate(cert, candidates);
        if(issuer != null)
            return issuer;

        issuer = downloadIssuerCertificate(cert);
        if(issuer != null) {
            if(isIssuedBy(cert, issuer) && verifyCertificateSignature(cert, issuer))
                return issuer;
        }
        return null;
    }

    /** Checks certificate status using one CRL URL. */
    public static CRLCheckResult checkCertificateByCRL(
            X509Certificate cert,
            X509Certificate issuerCert,
            String crlUrl,
            Date validationTime) throws Exception
    {
        CRLCheckResult rc = new CRLCheckResult();
        rc.url_ = crlUrl;

        if(cert == null) {
            rc.error_ = "cert is null";
            return rc;
        }
        if(issuerCert == null) {
            rc.error_ = "issuerCert is null";
            return rc;
        }
        if(crlUrl == null || crlUrl.length() <= 0) {
            rc.error_ = "crlUrl is null";
            return rc;
        }

//		System.out.println("CRL URL = " + crlUrl);
        X509CRL crl = downloadCRL(crlUrl);
        rc.crl_ = crl;
        if(crl == null) {
            rc.error_ = "CRL download failed";
            return rc;
        }

        if(!isCRLIssuedBy(crl, issuerCert)) {
            rc.error_ = "CRL issuer mismatch";
            return rc;
        }

        rc.signatureValid_ = verifyCRLSignature(crl, issuerCert);
        if(!rc.signatureValid_) {
            rc.error_ = "CRL signature invalid";
            return rc;
        }

        rc.issuer_ = issuerCert;
        rc.entry_ = getRevokedEntry(crl, cert);
        if(rc.entry_ != null && validationTime != null) {
            Date revokedAt = rc.entry_.getRevocationDate();
            if(revokedAt != null && revokedAt.after(validationTime))
                rc.entry_ = null;
        }
        rc.revoked_ = (rc.entry_ != null);
        return rc;
    }

    /**
     * Performs a simplified revocation check using the certificate's
     * CRL Distribution Points.
     *
     * @param cert the certificate to check
     * @param issuerCert the issuer certificate used to verify CRL signatures
     * @param validationTime the validation time used to determine whether a
     *        revocation entry predates validation
     * @return the CRL revocation-check result
     */
    public static RevocationInfo checkRevocationByCRL(
            X509Certificate cert,
            X509Certificate issuerCert,
            Date validationTime) throws Exception
    {
        RevocationInfo info = new RevocationInfo();

        if(cert == null) {
            info.error_ = "cert is null";
            return info;
        }
        if(issuerCert == null) {
            info.error_ = "issuerCert is null";
            return info;
        }

        List<String> crlUrls = getCRLDistributionPoints(cert);

        // A certificate without a CRLDP is skipped because no CRL check is applicable.
        if(crlUrls == null || crlUrls.size() <= 0) {
            info.error_ = null;
            info.crlChecked_ = false;
            info.revoked_ = false;
            return info;
        }

        for(int i=0; i<crlUrls.size(); i++) {
            String url = crlUrls.get(i);
            CRLCheckResult rc = null;
            try {
                rc = checkCertificateByCRL(cert, issuerCert, url, validationTime);
                if(rc.error_ != null) {
                    info.error_ = rc.error_;
                    return info;
                }
            }
            catch(Exception e) {
                rc = new CRLCheckResult();
                rc.url_ = url;
                rc.issuer_ = issuerCert;
                rc.error_ = e.toString();
            }

            info.crlChecks_.add(rc);
            if(rc.crl_ != null)
                info.crls_.add(rc.crl_);
            info.crlChecked_ = true;

            if(rc.revoked_) {
                info.revoked_ = true;
                info.error_ = null;
                return info;
            }
        }

        return info;
    }


    /** Builds a chain by successively obtaining issuer certificates through AIA caIssuers. */
    public static List<X509Certificate> buildChainByAIA(
            X509Certificate leaf,
            List<X509Certificate> initialCerts,
            int maxDepth) throws Exception
    {
        List<X509Certificate> chain = new ArrayList<X509Certificate>();
        if(initialCerts != null)
            chain.addAll(initialCerts);

        X509Certificate current = leaf;
        if(current == null)
            return chain;

        if(maxDepth <= 0)
            maxDepth = 8;

        for(int i=0; i<maxDepth; i++) {
            X509Certificate issuer = findIssuerCertificate(current, chain);
            if(issuer == null) {
                issuer = downloadIssuerCertificate(current);
                if(issuer != null) {
                    boolean exists = false;
                    for(int j=0; j<chain.size(); j++) {
                        X509Certificate c = chain.get(j);
                        if(c != null && c.equals(issuer)) {
                            exists = true;
                            break;
                        }
                    }
                    if(!exists)
                        chain.add(issuer);
                }
            }

            if(issuer == null)
                break;
            if(isSelfSigned(issuer))
                break;

            current = issuer;
        }

        return chain;
    }

	/** Builds and validates a certificate path using {@code trustedRoots} as trust anchors. */
	public static PathBuildResult buildAndValidateCertPath(
	        X509Certificate targetCert,
	        List<X509Certificate> intermediateCerts,
	        X509Certificate[] trustedRoots,
	        Date validationTime)
	{
	    PathBuildResult rc = new PathBuildResult();

	    try {
	        if (targetCert == null) {
	            rc.error_ = "targetCert is null";
	            return rc;
	        }
	        if (trustedRoots == null || trustedRoots.length == 0) {
	            rc.error_ = "trustedRoots is empty";
	            rc.missingTrustAnchor_ = true;
	            return rc;
	        }

	        Set<TrustAnchor> anchors = new HashSet<TrustAnchor>();
	        for (int i = 0; i < trustedRoots.length; i++) {
	            X509Certificate root = trustedRoots[i];
	            if (root != null) {
	                anchors.add(new TrustAnchor(root, null));
	            }
	        }
	        if (anchors.size() <= 0) {
	            rc.error_ = "trustedRoots is empty";
	            rc.missingTrustAnchor_ = true;
	            return rc;
	        }

	        X509CertSelector selector = new X509CertSelector();
	        selector.setCertificate(targetCert);

	        PKIXBuilderParameters params = new PKIXBuilderParameters(anchors, selector);
	        if (validationTime != null) {
	            params.setDate(validationTime);
	        }

	        List<X509Certificate> certs = new ArrayList<X509Certificate>();
	        certs.add(targetCert);

	        if (intermediateCerts != null) {
	            for (int i = 0; i < intermediateCerts.size(); i++) {
	                X509Certificate c = intermediateCerts.get(i);
	                if (c != null && !certs.contains(c))
	                    certs.add(c);
	            }
	        }

	        // Include trusted roots as certificate path building candidates.
	        if (trustedRoots != null) {
	            for (int i = 0; i < trustedRoots.length; i++) {
	                X509Certificate c = trustedRoots[i];
	                if (c != null && !certs.contains(c))
	                    certs.add(c);
	            }
	        }

	        // 1) First, walk the chain upward using candidate certificates and trusted roots.
	        List<X509Certificate> chain = buildChainFromCandidates(targetCert, intermediateCerts, trustedRoots, 16);
	        if (chain == null || chain.isEmpty()) {
	            rc.missingIntermediate_ = true;
	            rc.error_ = "cert path build failed";
	            return rc;
	        }

	        rc.pathCerts_.clear();
	        for (int i = 0; i < chain.size(); i++) {
	            rc.pathCerts_.add(chain.get(i));
	        }

	        rc.pathTopCert_ = chain.get(chain.size() - 1);

	        // 2) If the top certificate was not reached, an intermediate certificate is missing.
	        if (!isSelfSigned(rc.pathTopCert_)) {
	            rc.missingIntermediate_ = true;
	            rc.error_ = "intermediate certificate may be missing";
	            return rc;
	        }

	        // 3) Confirm that the top certificate is present in trusted roots.
	        X509Certificate trustRoot = findMatchingTrustAnchor(rc.pathTopCert_, trustedRoots);
	        if (trustRoot == null) {
	            rc.missingTrustAnchor_ = true;
	            rc.error_ = "trust anchor not found";
	            return rc;
	        }

	        rc.trustAnchorCert_ = trustRoot;
	        rc.trustAnchorKey_ = trustRoot.getPublicKey();

	        CertStore store = CertStore.getInstance(
	            "Collection",
	            new CollectionCertStoreParameters(certs)
	        );
	        params.addCertStore(store);
	        params.setRevocationEnabled(false);

	        CertPathBuilder builder = CertPathBuilder.getInstance("PKIX");

	        PKIXCertPathBuilderResult buildResult;
	        try {
	            buildResult = (PKIXCertPathBuilderResult) builder.build(params);
	        }
	        catch (CertPathBuilderException e) {
	            int reason = classifyPathFailure(targetCert, intermediateCerts, trustedRoots);

	            if (reason == 1) {
	                rc.missingTrustAnchor_ = true;
	                rc.error_ = "trust anchor may be missing";
	            }
	            else if (reason == 2) {
	                rc.missingIntermediate_ = true;
	                rc.error_ = "intermediate certificate may be missing";
	            }
	            else {
	                rc.error_ = "cert path build failed: " + e.toString();
	            }
	            return rc;
	        }

	        rc.certPath_ = buildResult.getCertPath();

	        if (buildResult.getTrustAnchor() != null) {
	            rc.trustAnchorCert_ = buildResult.getTrustAnchor().getTrustedCert();
	            rc.trustAnchorKey_ = buildResult.getTrustAnchor().getCAPublicKey();
	        }

	        List<? extends java.security.cert.Certificate> built = rc.certPath_.getCertificates();
	        rc.pathCerts_.clear();
	        for (int i = 0; i < built.size(); i++) {
	            rc.pathCerts_.add((X509Certificate) built.get(i));
	        }

	        if (rc.trustAnchorCert_ != null) {
	            rc.pathTopCert_ = rc.trustAnchorCert_;
	        }
	        else if (!rc.pathCerts_.isEmpty()) {
	            rc.pathTopCert_ = rc.pathCerts_.get(rc.pathCerts_.size() - 1);
	        }

	        PKIXParameters vparams = new PKIXParameters(anchors);
	        if (validationTime != null) {
	            vparams.setDate(validationTime);
	        }
	        vparams.setRevocationEnabled(false);
	        vparams.addCertStore(store);

	        java.security.cert.CertPathValidator validator =
	            java.security.cert.CertPathValidator.getInstance("PKIX");

	        validator.validate(rc.certPath_, vparams);

	        rc.valid_ = true;
	        return rc;
	    }
	    catch (Exception e) {
	        rc.error_ = e.toString();
	        return rc;
	    }
	}

    /** OCSP validation result. */
    public static class OCSPCheckResult {
        public String url_;
        public byte[] requestBytes_;
        public byte[] responseBytes_;
        public int responseStatus_ = -1;   // 0=successful
        public X509Certificate issuer_;
        public X509Certificate responderCert_;
        public boolean signatureValid_;
        public boolean signerValid_;
        public boolean revoked_;
        public boolean unknown_;
        public Date producedAt_;
        public Date thisUpdate_;
        public Date nextUpdate_;
        public Date revocationTime_;
        public String revocationReason_;
        public String error_;
    }

    /** Simplified revocation-check result obtained through OCSP. */
    public static class OCSPRevocationInfo {
        public List<OCSPCheckResult> ocspChecks_ = new ArrayList<OCSPCheckResult>();
        public boolean ocspChecked_;
        public boolean revoked_;
        public boolean unknown_;
        public String error_;
    }

    /** CertID contained in an OCSP response. */
    private static class OCSPCertId {
        public byte[] issuerNameHash_;
        public byte[] issuerKeyHash_;
        public BigInteger serialNumber_;
    }

    /** Encodes a DER length value. */
    private static byte[] derLen(int len)
    {
        if(len < 0)
            return null;
        if(len < 128) {
            return new byte[] { (byte)len };
        }
        int sz = 0;
        int v = len;
        while(v > 0) {
            sz++;
            v >>= 8;
        }
        byte[] out = new byte[1 + sz];
        out[0] = (byte)(0x80 | sz);
        for(int i=sz; i>0; i--) {
            out[i] = (byte)(len & 0xff);
            len >>= 8;
        }
        return out;
    }

    /** Builds a DER TLV value. */
    private static byte[] der(int tag, byte[] value) throws IOException
    {
        if(value == null)
            value = new byte[0];
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        bos.write((byte)tag);
        bos.write(derLen(value.length));
        bos.write(value);
        return bos.toByteArray();
    }

    /** Builds a DER SEQUENCE value. */
    private static byte[] derSeq(byte[][] parts) throws IOException
    {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        if(parts != null) {
            for(int i=0; i<parts.length; i++) {
                if(parts[i] != null)
                    body.write(parts[i]);
            }
        }
        return der(0x30, body.toByteArray());
    }

    /** Builds a DER NULL value. */
    private static byte[] derNull() throws IOException
    {
        return der(0x05, new byte[0]);
    }

    /** Builds a DER OID value using the supplied encoded OID bytes. */
    private static byte[] derOid(byte[] oid) throws IOException
    {
        return der(0x06, oid);
    }

    /** Builds a DER OCTET STRING value. */
    private static byte[] derOctets(byte[] value) throws IOException
    {
        return der(0x04, value);
    }

    /** Builds a DER INTEGER value. */
    private static byte[] derInt(BigInteger value) throws IOException
    {
        return der(0x02, value.toByteArray());
    }

    /** Extracts the subjectPublicKey bit-string payload from SubjectPublicKeyInfo. */
    private static byte[] keyBits(X509Certificate cert)
    {
        try {
            byte[] spki = cert.getPublicKey().getEncoded();
            ASN1_OBJ seq = parseObj(spki, 0, false);
            if(seq == null || seq.tag_ != DERTag.SEQUENCE)
                return null;
            byte[] body = seq.value_;
            int p = 0;
            ASN1_OBJ alg = parseObj(body, p, false);
            if(alg == null)
                return null;
            p = alg.pos_;
            ASN1_OBJ bitStr = parseObj(body, p, false);
            if(bitStr == null || bitStr.tag_ != DERTag.BIT_STRING)
                return null;
            if(bitStr.value_ == null || bitStr.value_.length <= 1)
                return null;
            byte[] keyBits = new byte[bitStr.value_.length - 1];
            System.arraycopy(bitStr.value_, 1, keyBits, 0, keyBits.length);
            return keyBits;
        }
        catch(Exception e) {
            return null;
        }
    }

    /** Calculates issuerNameHash for an OCSP CertID. */
    private static byte[] issuerNameHash(X509Certificate issuerCert, String hashAlg)
    {
        if(issuerCert == null)
            return null;
        return getHash(issuerCert.getSubjectX500Principal().getEncoded(), hashAlg);
    }

    /** Calculates issuerKeyHash for an OCSP CertID. */
    private static byte[] issuerKeyHash(X509Certificate issuerCert, String hashAlg)
    {
        if(issuerCert == null)
            return null;
        byte[] keyBits = keyBits(issuerCert);
        if(keyBits == null)
            return null;
        return getHash(keyBits, hashAlg);
    }

    /** Creates an OCSP CertID using the conventional SHA-1 hash algorithm. */
    public static byte[] buildOCSPCertID(X509Certificate cert, X509Certificate issuerCert) throws Exception
    {
        if(cert == null || issuerCert == null)
            return null;

        byte[] issuerNameHash = issuerNameHash(issuerCert, "SHA-1");
        byte[] issuerKeyHash  = issuerKeyHash(issuerCert, "SHA-1");
        if(issuerNameHash == null || issuerKeyHash == null)
            return null;

        byte[] algId = derSeq(new byte[][] {
            derOid(OID.SHA_1),
            derNull()
        });

        return derSeq(new byte[][] {
            algId,
            derOctets(issuerNameHash),
            derOctets(issuerKeyHash),
            derInt(cert.getSerialNumber())
        });
    }

    /** Builds an OCSPRequest. */
    public static byte[] buildOCSPRequest(X509Certificate cert, X509Certificate issuerCert) throws Exception
    {
        byte[] certId = buildOCSPCertID(cert, issuerCert);
        if(certId == null)
            return null;

        byte[] request = derSeq(new byte[][] { certId });
        byte[] requestList = derSeq(new byte[][] { request });
        byte[] tbsRequest = derSeq(new byte[][] { requestList });
        return derSeq(new byte[][] { tbsRequest });
    }

    /** Downloads an OCSP response. */
    public static byte[] downloadOCSPResponse(String url, byte[] requestBytes) throws Exception
    {
        if(url == null || url.length() <= 0)
            return null;
        if(requestBytes == null || requestBytes.length <= 0)
            return null;
        return httpConnect(url, requestBytes, "application/ocsp-request", null, null);
    }

    /** Converts an ASN.1 TIME value to a {@link Date}. */
    private static Date parseTime(ASN1_OBJ timeObj)
    {
        if(timeObj == null || timeObj.value_ == null)
            return null;
        try {
            String s = new String(timeObj.value_, "US-ASCII");
            if(timeObj.tag_ == DERTag.UTC_TIME)
                return parseUtc(s);
            if(timeObj.tag_ == DERTag.GENERALIZED_TIME)
                return parseGen(s);
        }
        catch(Exception e) {
        }
        return null;
    }

    private static Date parseUtc(String s) throws ParseException
    {
        String v = s;
        if(v.endsWith("Z")) {
            SimpleDateFormat df = new SimpleDateFormat("yyMMddHHmmss'Z'");
            df.setTimeZone(TimeZone.getTimeZone("UTC"));
            return df.parse(v);
        }
        int p = Math.max(v.indexOf('+'), v.indexOf('-'));
        if(p > 0) {
            String vv = v.substring(0, p) + "GMT" + v.substring(p);
            SimpleDateFormat df = new SimpleDateFormat("yyMMddHHmmss'GMT'Z");
            return df.parse(vv);
        }
        SimpleDateFormat df = new SimpleDateFormat("yyMMddHHmmss");
        df.setTimeZone(TimeZone.getTimeZone("UTC"));
        return df.parse(v);
    }

    private static Date parseGen(String s) throws ParseException
    {
        String v = s;
        if(v.endsWith("Z")) {
            if(v.indexOf('.') >= 0) {
                SimpleDateFormat df = new SimpleDateFormat("yyyyMMddHHmmss.SSS'Z'");
                df.setTimeZone(TimeZone.getTimeZone("UTC"));
                return df.parse(frac3(v));
            }
            SimpleDateFormat df = new SimpleDateFormat("yyyyMMddHHmmss'Z'");
            df.setTimeZone(TimeZone.getTimeZone("UTC"));
            return df.parse(v);
        }
        int p = Math.max(v.indexOf('+'), v.indexOf('-'));
        if(p > 0) {
            String left = v.substring(0, p);
            String tz = v.substring(p);
            if(left.indexOf('.') >= 0) {
                left = frac3(left);
                SimpleDateFormat df = new SimpleDateFormat("yyyyMMddHHmmss.SSS'GMT'Z");
                return df.parse(left + "GMT" + tz);
            }
            SimpleDateFormat df = new SimpleDateFormat("yyyyMMddHHmmss'GMT'Z");
            return df.parse(left + "GMT" + tz);
        }
        if(v.indexOf('.') >= 0) {
            SimpleDateFormat df = new SimpleDateFormat("yyyyMMddHHmmss.SSS");
            df.setTimeZone(TimeZone.getTimeZone("UTC"));
            return df.parse(frac3(v));
        }
        SimpleDateFormat df = new SimpleDateFormat("yyyyMMddHHmmss");
        df.setTimeZone(TimeZone.getTimeZone("UTC"));
        return df.parse(v);
    }

    private static String frac3(String s)
    {
        int dot = s.indexOf('.');
        if(dot < 0)
            return s;
        int end = s.length();
        if(s.endsWith("Z"))
            end--;
        int tzPos = Math.max(s.indexOf('+', dot), s.indexOf('-', dot));
        if(tzPos > 0)
            end = tzPos;
        String left = s.substring(0, dot + 1);
        String frac = s.substring(dot + 1, end);
        String right = s.substring(end);
        while(frac.length() < 3)
            frac += "0";
        if(frac.length() > 3)
            frac = frac.substring(0, 3);
        return left + frac + right;
    }

    /** Returns a name for an OCSP response status. */
    public static String getOCSPResponseStatusName(int status)
    {
        switch(status) {
        case 0: return "successful";
        case 1: return "malformedRequest";
        case 2: return "internalError";
        case 3: return "tryLater";
        case 5: return "sigRequired";
        case 6: return "unauthorized";
        default: return "unknown";
        }
    }

    /** Converts an OCSP signature algorithm OID to a Java Signature algorithm name. */
    private static String sigName(byte[] oid)
    {
        String s = oidToString(oid);
        if("1.2.840.113549.1.1.5".equals(s)) return "SHA1withRSA";
        if("1.2.840.113549.1.1.11".equals(s)) return "SHA256withRSA";
        if("1.2.840.113549.1.1.12".equals(s)) return "SHA384withRSA";
        if("1.2.840.113549.1.1.13".equals(s)) return "SHA512withRSA";
        if("1.2.840.10045.4.1".equals(s)) return "SHA1withECDSA";
        if("1.2.840.10045.4.3.2".equals(s)) return "SHA256withECDSA";
        if("1.2.840.10045.4.3.3".equals(s)) return "SHA384withECDSA";
        if("1.2.840.10045.4.3.4".equals(s)) return "SHA512withECDSA";
        if("1.3.101.112".equals(s)) return "Ed25519";
        if("1.3.101.113".equals(s)) return "Ed448";
        return null;
    }

    /** Verifies a BasicOCSPResponse signature. */
    private static boolean verifyOcspSig(byte[] tbsResponseDataDer, byte[] sigAlgOid, byte[] signature, X509Certificate signerCert)
    {
        if(tbsResponseDataDer == null || sigAlgOid == null || signature == null || signerCert == null)
            return false;
        try {
            String alg = sigName(sigAlgOid);
            if(alg == null)
                return false;
            Signature sig = Signature.getInstance(alg);
            sig.initVerify(signerCert.getPublicKey());
            sig.update(tbsResponseDataDer);
            return sig.verify(signature);
        }
        catch(Exception e) {
            return false;
        }
    }

    /** Checks whether a certificate is authorized for OCSP signing. */
    private static boolean hasOcspEku(X509Certificate cert)
    {
        if(cert == null)
            return false;
        try {
            List<String> eku = cert.getExtendedKeyUsage();
            if(eku == null)
                return false;
            return eku.contains("1.3.6.1.5.5.7.3.9");
        }
        catch(Exception e) {
            return false;
        }
    }

    /** Validates an OCSP responder certificate. */
    private static boolean validOcspResponder(
            X509Certificate responderCert,
            X509Certificate issuerCert,
            List<X509Certificate> extraCerts,
            X509Certificate[] trustedRoots,
            Date validationTime)
    {
        if(responderCert == null)
            return false;

        try {
            responderCert.checkValidity(validationTime != null ? validationTime : new Date());
        }
        catch(Exception e) {
            return false;
        }

        if(issuerCert != null && responderCert.equals(issuerCert))
            return true;

        if(issuerCert != null) {
            if(isIssuedBy(responderCert, issuerCert) && verifyCertificateSignature(responderCert, issuerCert)) {
                if(hasOcspEku(responderCert))
                    return true;
            }
        }

        if(trustedRoots != null && trustedRoots.length > 0) {
            try {
                List<X509Certificate> pathCerts = new ArrayList<X509Certificate>();
                if(extraCerts != null)
                    pathCerts.addAll(extraCerts);
                if(issuerCert != null && !pathCerts.contains(issuerCert))
                    pathCerts.add(issuerCert);
                PathBuildResult pr = buildAndValidateCertPath(responderCert, pathCerts, trustedRoots, validationTime);
                if(pr != null && pr.valid_ && hasOcspEku(responderCert))
                    return true;
            }
            catch(Exception e) {
            }
        }

        return false;
    }

    /** Extracts the certificate sequence from an OCSP response. */
    private static List<X509Certificate> parseCerts(byte[] seqBytes) throws Exception
    {
        List<X509Certificate> certs = new ArrayList<X509Certificate>();
        if(seqBytes == null)
            return certs;
        ASN1_OBJ seq = parseObj(seqBytes, 0, false);
        if(seq == null || seq.tag_ != DERTag.SEQUENCE)
            return certs;
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        byte[] body = seq.value_;
        int p = 0;
        while(p < body.length) {
            ASN1_OBJ certObj = parseObj(body, p, true);
            if(certObj == null)
                break;
            p = certObj.pos_;
            ByteArrayInputStream in = new ByteArrayInputStream(certObj.value_);
            X509Certificate cert = (X509Certificate)cf.generateCertificate(in);
            certs.add(cert);
            in.close();
        }
        return certs;
    }

    /** Parses the CertID of an OCSP SingleResponse. */
    private static OCSPCertId parseOcspId(byte[] certIdBytes)
    {
        if(certIdBytes == null)
            return null;
        ASN1_OBJ seq = parseObj(certIdBytes, 0, false);
        if(seq == null || seq.tag_ != DERTag.SEQUENCE)
            return null;
        byte[] body = seq.value_;
        int p = 0;
        ASN1_OBJ alg = parseObj(body, p, false);
        if(alg == null)
            return null;
        p = alg.pos_;
        ASN1_OBJ nameHash = parseObj(body, p, false);
        if(nameHash == null || nameHash.tag_ != DERTag.OCTET_STRING)
            return null;
        p = nameHash.pos_;
        ASN1_OBJ keyHash = parseObj(body, p, false);
        if(keyHash == null || keyHash.tag_ != DERTag.OCTET_STRING)
            return null;
        p = keyHash.pos_;
        ASN1_OBJ serial = parseObj(body, p, false);
        if(serial == null || serial.tag_ != DERTag.INTEGER)
            return null;
        OCSPCertId id = new OCSPCertId();
        id.issuerNameHash_ = nameHash.value_;
        id.issuerKeyHash_ = keyHash.value_;
        id.serialNumber_ = new BigInteger(serial.value_);
        return id;
    }

    /** Checks whether two OCSP CertID values match. */
    private static boolean sameOcspId(OCSPCertId a, OCSPCertId b)
    {
        if(a == null || b == null)
            return false;
        if(a.serialNumber_ == null || b.serialNumber_ == null)
            return false;
        return a.serialNumber_.equals(b.serialNumber_) &&
               isEqual(a.issuerNameHash_, b.issuerNameHash_) &&
               isEqual(a.issuerKeyHash_, b.issuerKeyHash_);
    }

    /** Parses and verifies a BasicOCSPResponse. */
    public static OCSPCheckResult checkCertificateByOCSP(
            X509Certificate cert,
            X509Certificate issuerCert,
            String ocspUrl,
            Date validationTime,
            List<X509Certificate> extraCerts,
            X509Certificate[] trustedRoots) throws Exception
    {
        OCSPCheckResult rc = new OCSPCheckResult();
        rc.url_ = ocspUrl;
        rc.issuer_ = issuerCert;

        if(cert == null) {
            rc.error_ = "cert is null";
            return rc;
        }
        if(issuerCert == null) {
            rc.error_ = "issuerCert is null";
            return rc;
        }
        if(ocspUrl == null || ocspUrl.length() <= 0) {
            rc.error_ = "ocspUrl is null";
            return rc;
        }

        byte[] request = buildOCSPRequest(cert, issuerCert);
        rc.requestBytes_ = request;
        if(request == null) {
            rc.error_ = "OCSP request build failed";
            return rc;
        }

        byte[] resp = downloadOCSPResponse(ocspUrl, request);
        rc.responseBytes_ = resp;
        if(resp == null || resp.length <= 0) {
            rc.error_ = "OCSP response download failed";
            return rc;
        }

        ASN1_OBJ ocspRespSeq = parseObj(resp, 0, false);
        if(ocspRespSeq == null || ocspRespSeq.tag_ != DERTag.SEQUENCE) {
            rc.error_ = "invalid OCSPResponse";
            return rc;
        }

        byte[] respBody = ocspRespSeq.value_;
        int p = 0;
        ASN1_OBJ responseStatusObj = parseObj(respBody, p, false);
        if(responseStatusObj == null || responseStatusObj.tag_ != DERTag.ENUMERATED) {
            rc.error_ = "OCSP responseStatus not found";
            return rc;
        }
        p = responseStatusObj.pos_;
        rc.responseStatus_ = new BigInteger(responseStatusObj.value_).intValue();
        if(rc.responseStatus_ != 0) {
            rc.error_ = "OCSP responseStatus=" + getOCSPResponseStatusName(rc.responseStatus_);
            return rc;
        }

        ASN1_OBJ responseBytesObj = parseObj(respBody, p, false);
        if(responseBytesObj == null || responseBytesObj.class_ != DERHead.CLS_CONTEXTSPECIFIC || responseBytesObj.tag_ != 0) {
            rc.error_ = "responseBytes not found";
            return rc;
        }

        ASN1_OBJ responseBytesSeq = parseObj(responseBytesObj.value_, 0, false);
        if(responseBytesSeq == null || responseBytesSeq.tag_ != DERTag.SEQUENCE) {
            rc.error_ = "invalid responseBytes";
            return rc;
        }

        byte[] rb = responseBytesSeq.value_;
        int rbp = 0;
        ASN1_OBJ responseTypeObj = parseObj(rb, rbp, false);
        if(responseTypeObj == null || responseTypeObj.tag_ != DERTag.OBJECT_IDENTIFIER) {
            rc.error_ = "responseType not found";
            return rc;
        }
        rbp = responseTypeObj.pos_;
        String responseType = oidToString(responseTypeObj.value_);
        if(!"1.3.6.1.5.5.7.48.1.1".equals(responseType)) {
            rc.error_ = "unsupported responseType=" + responseType;
            return rc;
        }

        ASN1_OBJ basicOctet = parseObj(rb, rbp, false);
        if(basicOctet == null || basicOctet.tag_ != DERTag.OCTET_STRING) {
            rc.error_ = "basic response OCTET STRING not found";
            return rc;
        }

        ASN1_OBJ basicRespSeq = parseObj(basicOctet.value_, 0, false);
        if(basicRespSeq == null || basicRespSeq.tag_ != DERTag.SEQUENCE) {
            rc.error_ = "invalid BasicOCSPResponse";
            return rc;
        }

        byte[] basicBody = basicRespSeq.value_;
        int bp = 0;
        ASN1_OBJ tbsObj = parseObj(basicBody, bp, true);
        if(tbsObj == null || tbsObj.tag_ != DERTag.SEQUENCE) {
            rc.error_ = "tbsResponseData not found";
            return rc;
        }
        bp = tbsObj.pos_;

        ASN1_OBJ sigAlgObj = parseObj(basicBody, bp, false);
        if(sigAlgObj == null || sigAlgObj.tag_ != DERTag.SEQUENCE) {
            rc.error_ = "signatureAlgorithm not found";
            return rc;
        }
        bp = sigAlgObj.pos_;

        ASN1_OBJ sigObj = parseObj(basicBody, bp, false);
        if(sigObj == null || sigObj.tag_ != DERTag.BIT_STRING || sigObj.value_ == null || sigObj.value_.length <= 1) {
            rc.error_ = "signature not found";
            return rc;
        }
        bp = sigObj.pos_;
        byte[] signature = new byte[sigObj.value_.length - 1];
        System.arraycopy(sigObj.value_, 1, signature, 0, signature.length);

        List<X509Certificate> responderCerts = new ArrayList<X509Certificate>();
        if(bp < basicBody.length) {
            ASN1_OBJ certsObj = parseObj(basicBody, bp, false);
            if(certsObj != null && certsObj.class_ == DERHead.CLS_CONTEXTSPECIFIC && certsObj.tag_ == 0) {
                responderCerts.addAll(parseCerts(certsObj.value_));
            }
        }

        ASN1_OBJ sigAlgOidObj = parseObj(sigAlgObj.value_, 0, false);
        if(sigAlgOidObj == null || sigAlgOidObj.tag_ != DERTag.OBJECT_IDENTIFIER) {
            rc.error_ = "signatureAlgorithm OID not found";
            return rc;
        }

        X509Certificate signer = null;
        for(int i=0; i<responderCerts.size(); i++) {
            X509Certificate c = responderCerts.get(i);
            if(!verifyOcspSig(tbsObj.value_, sigAlgOidObj.value_, signature, c))
                continue;
            if(validOcspResponder(c, issuerCert, extraCerts, trustedRoots, validationTime)) {
                signer = c;
                rc.signatureValid_ = true;
                rc.signerValid_ = true;
                break;
            }
        }

        if(signer == null && verifyOcspSig(tbsObj.value_, sigAlgOidObj.value_, signature, issuerCert)) {
            signer = issuerCert;
            rc.signatureValid_ = true;
            rc.signerValid_ = true;
        }

        if(signer == null) {
            rc.error_ = "OCSP signature verification failed";
            return rc;
        }
        rc.responderCert_ = signer;

        // Parse ResponseData.
        ASN1_OBJ responseDataSeq = parseObj(tbsObj.value_, 0, false);
        if(responseDataSeq == null || responseDataSeq.tag_ != DERTag.SEQUENCE) {
            rc.error_ = "invalid ResponseData";
            return rc;
        }
        byte[] rd = responseDataSeq.value_;
        int rdp = 0;

        ASN1_OBJ obj = parseObj(rd, rdp, false);
        if(obj == null) {
            rc.error_ = "invalid ResponseData fields";
            return rc;
        }
        if(obj.class_ == DERHead.CLS_CONTEXTSPECIFIC && obj.tag_ == 0) {
            rdp = obj.pos_;
            obj = parseObj(rd, rdp, false);
            if(obj == null) {
                rc.error_ = "responderID not found";
                return rc;
            }
        }
        // responderID
        rdp = obj.pos_;
        // producedAt
        ASN1_OBJ producedAtObj = parseObj(rd, rdp, false);
        if(producedAtObj == null) {
            rc.error_ = "producedAt not found";
            return rc;
        }
        rc.producedAt_ = parseTime(producedAtObj);
        rdp = producedAtObj.pos_;
        // responses
        ASN1_OBJ responsesObj = parseObj(rd, rdp, false);
        if(responsesObj == null || responsesObj.tag_ != DERTag.SEQUENCE) {
            rc.error_ = "responses not found";
            return rc;
        }

        OCSPCertId requestId = parseOcspId(buildOCSPCertID(cert, issuerCert));
        byte[] responsesBody = responsesObj.value_;
        int sp = 0;
        boolean matched = false;
        while(sp < responsesBody.length) {
            ASN1_OBJ singleRespObj = parseObj(responsesBody, sp, false);
            if(singleRespObj == null)
                break;
            sp = singleRespObj.pos_;
            if(singleRespObj.tag_ != DERTag.SEQUENCE)
                continue;

            byte[] sr = singleRespObj.value_;
            int srp = 0;
            ASN1_OBJ certIdObj = parseObj(sr, srp, true);
            if(certIdObj == null)
                continue;
            srp = certIdObj.pos_;
            OCSPCertId respId = parseOcspId(certIdObj.value_);
            if(!sameOcspId(requestId, respId))
                continue;
            matched = true;

            ASN1_OBJ certStatusObj = parseObj(sr, srp, false);
            if(certStatusObj == null) {
                rc.error_ = "certStatus not found";
                return rc;
            }
            srp = certStatusObj.pos_;
            if(certStatusObj.class_ == DERHead.CLS_CONTEXTSPECIFIC && certStatusObj.tag_ == 0) {
                rc.revoked_ = false;
                rc.unknown_ = false;
            }
            else if(certStatusObj.class_ == DERHead.CLS_CONTEXTSPECIFIC && certStatusObj.tag_ == 1) {
                rc.revoked_ = true;
                rc.unknown_ = false;
                if(certStatusObj.value_ != null && certStatusObj.value_.length > 0) {
                    ASN1_OBJ revTimeObj = parseObj(certStatusObj.value_, 0, false);
                    rc.revocationTime_ = parseTime(revTimeObj);
                }
            }
            else if(certStatusObj.class_ == DERHead.CLS_CONTEXTSPECIFIC && certStatusObj.tag_ == 2) {
                rc.unknown_ = true;
            }
            else {
                rc.error_ = "unknown certStatus";
                return rc;
            }

            ASN1_OBJ thisUpdateObj = parseObj(sr, srp, false);
            if(thisUpdateObj == null) {
                rc.error_ = "thisUpdate not found";
                return rc;
            }
            rc.thisUpdate_ = parseTime(thisUpdateObj);
            srp = thisUpdateObj.pos_;

            if(srp < sr.length) {
                ASN1_OBJ nextObj = parseObj(sr, srp, false);
                if(nextObj != null && nextObj.class_ == DERHead.CLS_CONTEXTSPECIFIC && nextObj.tag_ == 0) {
                    ASN1_OBJ nextTime = parseObj(nextObj.value_, 0, false);
                    rc.nextUpdate_ = parseTime(nextTime);
                }
            }
            break;
        }

        if(!matched) {
            rc.error_ = "matching SingleResponse not found";
            return rc;
        }

        Date vt = (validationTime != null) ? validationTime : new Date();
        if(rc.thisUpdate_ != null && vt.before(rc.thisUpdate_)) {
            rc.error_ = "OCSP thisUpdate is in the future";
            return rc;
        }
        if(rc.nextUpdate_ != null && !vt.before(rc.nextUpdate_)) {
            rc.error_ = "OCSP nextUpdate expired";
            return rc;
        }

        return rc;
    }

    /** Performs a simplified revocation check using OCSP AIA. */
    public static OCSPRevocationInfo checkRevocationByOCSP(
            X509Certificate cert,
            List<X509Certificate> issuerCandidates,
            X509Certificate[] trustedRoots,
            Date validationTime) throws Exception
    {
        OCSPRevocationInfo info = new OCSPRevocationInfo();
        if(cert == null) {
            info.error_ = "cert is null";
            return info;
        }

        X509Certificate issuerCert = resolveIssuerCertificate(cert, issuerCandidates);
        if(issuerCert == null) {
            info.error_ = "issuer certificate not found";
            return info;
        }

        List<String> ocspUrls = getOCSPUrls(cert);
        if(ocspUrls == null || ocspUrls.size() <= 0) {
            info.error_ = "OCSP URL not found";
            return info;
        }

        List<X509Certificate> extraCerts = new ArrayList<X509Certificate>();
        if(issuerCandidates != null)
            extraCerts.addAll(issuerCandidates);
        if(!extraCerts.contains(issuerCert))
            extraCerts.add(issuerCert);

        for(int i=0; i<ocspUrls.size(); i++) {
            String url = ocspUrls.get(i);
            OCSPCheckResult rc = null;
            try {
                rc = checkCertificateByOCSP(cert, issuerCert, url, validationTime, extraCerts, trustedRoots);
            }
            catch(Exception e) {
                rc = new OCSPCheckResult();
                rc.url_ = url;
                rc.issuer_ = issuerCert;
                rc.error_ = e.toString();
            }
            info.ocspChecks_.add(rc);
            info.ocspChecked_ = true;
            if(rc.revoked_) {
                info.revoked_ = true;
                return info;
            }
            if(rc.unknown_) {
                info.unknown_ = true;
            }
        }

        return info;
    }

    /**
     * Checks revocation for the entire certification path using CRLs.
     * Each issuer certificate is taken from the next entry in {@code pathCerts};
     * AIA and OCSP are not used.
     * {@code pathCerts} is expected to be ordered from the end-entity certificate
     * through intermediate certificates to the trust anchor.
     */
 	public static RevocationInfo checkRevocationByCRLPath(
            List<X509Certificate> pathCerts,
            Date validationTime) throws Exception
    {
        RevocationInfo info = new RevocationInfo();

        if(pathCerts == null || pathCerts.size() <= 0) {
            info.error_ = "pathCerts is empty";
            return info;
        }

        StringBuffer errors = new StringBuffer();

        for(int i=0; i<pathCerts.size() - 1; i++) {
            X509Certificate cert = pathCerts.get(i);
            X509Certificate issuer = pathCerts.get(i + 1);

            if(cert == null || issuer == null)
                continue;

            RevocationInfo ri = checkRevocationByCRL(
                    cert,
                    issuer,
                    validationTime
            );

            if(ri != null) {
                if(ri.crlChecks_ != null)
                    info.crlChecks_.addAll(ri.crlChecks_);
                if(ri.crls_ != null)
                    info.crls_.addAll(ri.crls_);
                if(ri.crlChecked_)
                    info.crlChecked_ = true;

                if(ri.revoked_) {
                    info.revoked_ = true;
                    info.error_ = null;
                    return info;
                }

                if(ri.error_ != null && ri.error_.length() > 0) {
                    if(errors.length() > 0)
                        errors.append(" / ");
                    errors.append("cert[").append(i).append("]: ").append(ri.error_);
                }
            }
        }

        if(errors.length() > 0)
            info.error_ = errors.toString();

        return info;
    }

}
