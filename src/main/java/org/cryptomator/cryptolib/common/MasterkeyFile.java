package org.cryptomator.cryptolib.common;

import org.cryptomator.cryptolib.api.Json;
import org.cryptomator.cryptolib.internal.json.JsonCodec;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Representation of encrypted masterkey json file. Used by {@link MasterkeyFileAccess} to load and persist keys.
 */
public class MasterkeyFile {

	private static final Base64.Encoder BASE64 = Base64.getEncoder();
	private static final Base64.Decoder BASE64_DECODER = Base64.getDecoder();
	private static final class JsonKey {
		private static final String VERSION = "version";
		private static final String SCRYPT_SALT = "scryptSalt";
		private static final String SCRYPT_COST_PARAM = "scryptCostParam";
		private static final String SCRYPT_BLOCK_SIZE = "scryptBlockSize";
		private static final String ENC_MASTER_KEY = "primaryMasterKey";
		private static final String MAC_MASTER_KEY = "hmacMasterKey";
		private static final String VERSION_MAC = "versionMac";
	}

	public int version;
	public byte[] scryptSalt;
	public int scryptCostParam;
	public int scryptBlockSize;
	public byte[] encMasterKey;
	public byte[] macMasterKey;
	public byte[] versionMac;

	public static MasterkeyFile read(Reader reader) throws IOException {
		try {
			Json json = JsonCodec.parse(reader);
			if (json == Json.Null.INSTANCE) {
				throw new IOException("JSON EOF");
			} else if (!(json instanceof Json.Obj)) {
				throw new IOException("Unreadable JSON");
			}
			// tryGet(…).flatMap(Json::tryValue): a missing member and a null member are both "unset"
			MasterkeyFile result = new MasterkeyFile();
			result.version = json.tryGet(JsonKey.VERSION).flatMap(Json::tryValue).map(Json::asInt).orElse(0);
			result.scryptSalt = json.tryGet(JsonKey.SCRYPT_SALT).flatMap(Json::tryValue).map(MasterkeyFile::base64Decode).orElse(null);
			result.scryptCostParam = json.tryGet(JsonKey.SCRYPT_COST_PARAM).flatMap(Json::tryValue).map(Json::asInt).orElse(0);
			result.scryptBlockSize = json.tryGet(JsonKey.SCRYPT_BLOCK_SIZE).flatMap(Json::tryValue).map(Json::asInt).orElse(0);
			result.encMasterKey = json.tryGet(JsonKey.ENC_MASTER_KEY).flatMap(Json::tryValue).map(MasterkeyFile::base64Decode).orElse(null);
			result.macMasterKey = json.tryGet(JsonKey.MAC_MASTER_KEY).flatMap(Json::tryValue).map(MasterkeyFile::base64Decode).orElse(null);
			result.versionMac = json.tryGet(JsonKey.VERSION_MAC).flatMap(Json::tryValue).map(MasterkeyFile::base64Decode).orElse(null);
			return result;
		} catch (JsonCodec.SyntaxException | Json.ValueException e) {
			throw new IOException("Unreadable JSON", e);
		} catch (IllegalArgumentException e) {
			throw new IOException("Invalid JSON content", e);
		}
	}

	private static byte[] base64Decode(Json base64) {
		return BASE64_DECODER.decode(base64.asString());
	}

	public void write(Writer writer) throws IOException {
		Map<String, Object> members = new LinkedHashMap<>();
		members.put(JsonKey.VERSION, version);
		putBytes(members, JsonKey.SCRYPT_SALT, scryptSalt);
		members.put(JsonKey.SCRYPT_COST_PARAM, scryptCostParam);
		members.put(JsonKey.SCRYPT_BLOCK_SIZE, scryptBlockSize);
		putBytes(members, JsonKey.ENC_MASTER_KEY, encMasterKey);
		putBytes(members, JsonKey.MAC_MASTER_KEY, macMasterKey);
		putBytes(members, JsonKey.VERSION_MAC, versionMac);
		JsonCodec.write(Json.of(members), writer, true);
	}

	// unset fields are omitted
	private static void putBytes(Map<String, Object> members, String name, byte[] value) {
		if (value != null) {
			members.put(name, BASE64.encodeToString(value));
		}
	}

	boolean isValid() {
		return version != 0
				&& scryptSalt != null
				&& scryptCostParam > 1
				&& scryptBlockSize > 0
				&& encMasterKey != null
				&& macMasterKey != null
				&& versionMac != null;
	}

}
