/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package org.ossal.LtvJws;

// ---------------------------------------------------------------------------
// ASN.1 BER/DER object parsing definition
public class ASN1_OBJ {
	public	byte	head_	= 0;			///< Copy of the header byte
	public	byte	class_	= 0;			///< Class information (e.g., CLS_TAGTYPE or CLS_CONTEXTSPECIFIC)
	public	boolean	construct_ = false;		///< true for a constructed type
	public	byte 	tag_	= 0;			///< Tag type (DERTag)
	public	int  	pos_	= 0;			///< Start position in the input data
	public	int		len_	= 0;			///< Length of the value
	public	byte[]  value_	= null;			///< Byte array containing the value or encoded object
}
