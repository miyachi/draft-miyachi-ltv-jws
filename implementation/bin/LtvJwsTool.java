/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * @file  LtvJwsTool.java
 * @brief LTV-JWS command-line tool
 */

import java.io.*;
import java.security.cert.X509Certificate;	// Explicit import for clarity
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.*;
import java.nio.charset.StandardCharsets;

import org.ossal.LtvJws.*;	// LTV-JWS library

/** Command-line tool for LTV-JWS verification.
 */
public class LtvJwsTool {

	// --------------------------------------------------------------------
	// Internal fields.

	private	static boolean	mDebug		= true;		// Enables debug output when true

	// ====================================================================
	// Main

	// --------------------------------------------------------------------
	// Main entry point.
	public static void main(String[] args)
	{
		int rc;
		int exit = 1;	// 0:OK / 1:ERROR

		// Print the header and validate arguments
		header();
		if(args == null || args.length < 2) {
			usage();
			System.exit(exit);
		}
		showMesg(null);

		// Settings
		String command    = args[0];
		String inputFile  = args[1];
		int vFlag = ILtvJws.LJVF_NONE;
		if("verify".equals(command)) {
			for(int i=2; i<args.length; i++) {
				String options = args[i].toLowerCase(Locale.ROOT);
				if(options.contains("-info"))
					vFlag |= ILtvJws.LJVF_DEBUG_INFO;
				if(options.contains("-json"))
					vFlag |= ILtvJws.LJVF_DEBUG_JSON;
				if(options.contains("-file"))
					vFlag |= ILtvJws.LJVF_DEBUG_FILE;
				if(options.contains("-offline"))
					vFlag |= ILtvJws.LJVF_OFFLINE;
			}
		}

		// Execute the command
		if("verify".equals(command)) {
			// Verify
			exit = verify(inputFile, vFlag);
		} else if("b64ue".equals(command)) {
			// Base64URL encoding
			byte[] json = readBinary(inputFile);
			String enc = encB64Url(json);
			writeBinary(args[2], enc.getBytes(StandardCharsets.UTF_8));
			showMesg("input file  = " + inputFile);
			showMesg("output file = " + args[2]);
			System.exit(0);
		} else if("sign".equals(command)) {
			// Sign
			showMesg("E: Signing is not supported.");
		} else {
			// Unknown command
			showMesg("E: Unknown command.");
			if(command != null)
				showMesg("command: " + command);
			System.exit(exit);
		}

		System.exit(exit);
	}

	// --------------------------------------------------------------------
	// Verification.
	private static int verify(String inputFile, int vFlag) {
		boolean allValid = true;

		List<byte[]> trusts = null;
		try {
			File dir = getClassDir(LtvJwsTool.class);
//			showMesg(dir + "/trusts");
			trusts = loadTrustsFiles(dir + "/trusts");
		} catch(IOException e) {
			showMesg("E: Failed to read trusted certificate files.");
			return 1;
		} catch(Exception e) {
			showMesg("E: Failed to read trusted certificate files.");
			return 1;
		}

		LtvJws ltv = new LtvJws("Sign");
		for (byte[] cert : trusts) {
			ltv.addTrust(cert);
		}

		// Read the input file
		File inputJwsFile = new File(inputFile).getAbsoluteFile();
		showMesg("--- read input file: '" + inputFile + "'");
		byte[] json = readBinary(inputJwsFile);
		if(json == null || json.length <= 0) {
			showMesg("E: Failed to read the input file.");
			if(inputFile != null)
				showMesg("input file: " + inputFile);
			return 1;
		}

		// Set the signed file
		ILtvJws.LJVResult result1 = ltv.set(json, vFlag);
		for(int i=0; i<result1.logs_.length; i++) {
			showMesg(result1.logs_[i].toString());
		}
		if(result1.status_ == ILtvJws.LJVL_FATAL) {
			showMesg("File setup error(" + result1.status_ + ").");
			return 1;
		}
		setRootDir(ltv, inputJwsFile);

		// Verify the primary signature
		ILtvJws.LJVResult result2 = ltv.verifySign(vFlag);
		for(int i=0; i<result2.logs_.length; i++) {
			showMesg(result2.logs_[i].toString());
		}
		if(result2.valid_ == ILtvJws.LJVS_VALID) {
			showMesg("==> Verification result: VALID");
		} else {
			allValid = false;
			showVerificationResult(result2.valid_);
		}
		showMesg("");

		// Verify direct JWS references. A successful child never overrides a previous failure.
		String[] sigs = ltv.getJwsRefs();
		for(int j=0; j<sigs.length; j++) {
			LtvJws ltv2 = new LtvJws("Refs Sign[" + j + "]");
			for (byte[] cert : trusts) {
				ltv2.addTrust(cert);
			}

			File refJwsFile = resolveRefFile(inputJwsFile, sigs[j]);
			showMesg("--- read input file: '" + refJwsFile.getPath() + "'");
			byte[] json2 = readBinary(refJwsFile);
			if(json2 == null || json2.length <= 0) {
				showMesg("E: Failed to read the input file.");
				showMesg("input file: " + refJwsFile.getPath());
				return 1;
			}

			ILtvJws.LJVResult result3 = ltv2.set(json2, vFlag);
			for(int i=0; i<result3.logs_.length; i++) {
				showMesg(result3.logs_[i].toString());
			}
			if(result3.status_ == ILtvJws.LJVL_FATAL) {
				showMesg("File setup error(" + result3.status_ + ").");
				return 1;
			}
			setRootDir(ltv2, refJwsFile);

			ILtvJws.LJVResult result4 = ltv2.verifySign(vFlag);
			for(int i=0; i<result4.logs_.length; i++) {
				showMesg(result4.logs_[i].toString());
			}
			if(result4.valid_ == ILtvJws.LJVS_VALID) {
				showMesg("==> Verification result: VALID");
			} else {
				allValid = false;
				showVerificationResult(result4.valid_);
			}
			showMesg("");
		}
		return allValid ? 0 : 1;
	}

	/* Print a verification result other than VALID. */
	private static void showVerificationResult(int valid) {
		switch(valid) {
			case ILtvJws.LJVS_NO_SIGN:
				showMesg("==> Verification result: NO SIGN");
				break;
			case ILtvJws.LJVS_INDETERMINATE:
				showMesg("==> Verification result: INDETERMINATE");
				break;
			case ILtvJws.LJVS_INVALID:
				showMesg("==> Verification result: INVALID");
				break;
			default:
				showMesg("==> Verification result: ERROR");
				break;
		}
	}

	// ====================================================================
	// Helpers

	public static File getClassDir(Class<?> cls) throws Exception {
	    File path = new File(
	        cls.getProtectionDomain()
	           .getCodeSource()
	           .getLocation()
	           .toURI()
	    );

	    return path.isFile() ? path.getParentFile() : path;
	}

	/* Sets the URI base directory to the parent directory of a JWS file. */
	private static void setRootDir(LtvJws ltv, File jwsFile) {
		File parent = jwsFile.getAbsoluteFile().getParentFile();
		if(parent != null)
			ltv.setRootDir(parent.getPath());
	}

	/* Resolves a referenced JWS file relative to the containing JWS file. */
	private static File resolveRefFile(File baseJwsFile, String uri) {
		File refFile = new File(uri);
		if(!refFile.isAbsolute()) {
			File parent = baseJwsFile.getAbsoluteFile().getParentFile();
			if(parent != null)
				refFile = new File(parent, uri);
		}
		return refFile.getAbsoluteFile();
	}

	public static List<byte[]> loadTrustsFiles(String dir) throws IOException {
	    List<byte[]> certs = new ArrayList<>();

	    File folder = new File(dir);
	    File[] files = folder.listFiles();

	    if (files == null)
	        return certs;

	    for (File f : files) {
	        if (f.isFile() && f.getName().toLowerCase().endsWith(".cer")) {
//				showDebug(" >> read trust: " + f.getName());
	            byte[] data = Files.readAllBytes(f.toPath());
	            certs.add(data);
	        }
	    }

	    return certs;
	}

	// --------------------------------------------------------------------
	// Print the header.
	private static void header()
	{
		String ver = LtvJws.version();
		System.out.println("LtvJwsTool (LtvJws:" + ver + ")");
	}

	// --------------------------------------------------------------------
	// Print usage.
	private static void usage()
	{
		System.out.println("usage:");
		System.out.println("");
		System.out.println("> LtvJwsTool verify <file.ltvjws.json> [-offline] [-info] [-json] [-file]");
		System.out.println("");
		System.out.println("    -offline : Skip online CRL retrieval.");
		System.out.println("               Certificate path validation is still performed.");
		System.out.println("    -info    : Show additional verification information.");
		System.out.println("    -json    : Show decoded JWS JSON objects.");
		System.out.println("    -file    : Write decoded JWS JSON objects and PKI information");
		System.out.println("               (certificates, CRLs, and timestamp data) to files.");
		System.out.println("");
	}

	// --------------------------------------------------------------------
	// Read a binary file.
	private static byte[] readBinary(String path) {
		if(path == null)
			return null;
		return readBinary(new File(path));
	}

	// Read a binary file completely.
	private static byte[] readBinary(File file) {
		if(file == null || !file.isFile())
			return null;
		try {
			return Files.readAllBytes(file.toPath());
		} catch (IOException | SecurityException e) {
			return null;
		}
	}

	// --------------------------------------------------------------------
	// Write a binary file.
	private static void writeBinary(String path, byte[] bin) {
		try {
			FileOutputStream output = new FileOutputStream(path);
			output.write(bin,0,bin.length);
			output.flush();
			output.close();
		} catch(Exception e) {
		}
	}
	public static void writeString(String path, String str) {
		try {
			writeBinary(path, str.getBytes("UTF-8"));
		} catch(Exception e) {
		}
	}

	// --------------------------------------------------------------------
	// Print a message.
	private static void showMesg(String mesg)
	{
		if(mesg != null)
			System.out.println(mesg);
		else
			System.out.println("");	// Blank line only
	}

	// --------------------------------------------------------------------
	// Print debug output.
	private static void showDebug(String mesg)
	{
		if(mDebug == true) {
			if(mesg != null)
				System.out.println(mesg);
			else
				System.out.println("");	// Blank line only
		}
	}

	/* Base64URL decoding */
    public static byte[] decB64Url(String input) {
    	return Base64.getUrlDecoder().decode(input);
    }
    public static String decB64UrlStr(String input) {
        byte[] decoded = Base64.getUrlDecoder().decode(input);
        return new String(decoded, StandardCharsets.UTF_8);
    }

	/* Base64URL encoding */
    public static String encB64Url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }
    public static String encB64UrlStr(String input) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
    }

	// ====================================================================
}
