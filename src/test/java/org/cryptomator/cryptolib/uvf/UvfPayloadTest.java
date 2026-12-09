package org.cryptomator.cryptolib.uvf;

import com.google.gson.JsonParser;
import org.cryptomator.cryptolib.api.Json;
import org.cryptomator.cryptolib.api.NameShortener;
import org.cryptomator.cryptolib.api.VaultConfigLoadException;
import org.cryptomator.cryptolib.common.DestroyableSecretKey;
import org.cryptomator.cryptolib.common.SecureRandomMock;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

class UvfPayloadTest {

	// example payload from the UVF specification (vault metadata/README.md); seed ids are the first four bytes of kdf(seed, 32, "seedDigest")
	static final String SPEC_PAYLOAD = "{\n" //
			+ "    \"fileFormat\": \"AES-256-GCM-32k\",\n" //
			+ "    \"nameFormat\": \"AES-SIV-512-B64URL\",\n" //
			+ "    \"seeds\": {\n" //
			+ "        \"DU3kfQ\": \"ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs\",\n" //
			+ "        \"YuRlmw\": \"PiPoFgA5WUoziU9lZOGxNIu9egCI1CxKy3PurtWcAJ0\",\n" //
			+ "        \"q8ZMqw\": \"Ln0sA6lQeuJl7PW1NWiFpTOTogKdJBOUmXJloaJa78Y\"\n" //
			+ "    },\n" //
			+ "    \"initialSeed\": \"DU3kfQ\",\n" //
			+ "    \"latestSeed\": \"q8ZMqw\",\n" //
			+ "    \"kdf\": \"HKDF-SHA512\",\n" //
			+ "    \"kdfSalt\": \"NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8\",\n" //
			+ "    \"recipientDetails\": {\n" //
			+ "        \"com.example.vaultpassword\": {\n" //
			+ "            \"alg\": \"PBES2-HS512+A256KW\"\n" //
			+ "        },\n" //
			+ "        \"com.example.userkey.42\": {\n" //
			+ "            \"alg\": \"ECDH-ES+A256KW\",\n" //
			+ "            \"jwk\": { \"kty\": \"OKP\", \"crv\": \"X25519\", \"x\": \"...\" }\n" //
			+ "        }\n" //
			+ "    },\n" //
			+ "    \"org.example.customfield\": 42\n" //
			+ "}";
	static final int SPEC_INITIAL_SEED_ID = 223208573; // DU3kfQ
	static final int SPEC_LATEST_SEED_ID = -1413067605; // q8ZMqw

	static final byte[] TEST_KDF_SALT = Base64.getUrlDecoder().decode("HE4OP-2vyfLLURicF1XmdIIsWv0Zs6MobLKROUIEhQY");
	static final byte[] TEST_SEED = Base64.getUrlDecoder().decode("fP4V4oAjsUw5DqackAvLzA0oP1kAQZ0f5YFZQviXSuU");
	static final int TEST_SEED_ID = 1925996179; // csxekw, derived from TEST_SEED
	static final Map<Integer, byte[]> TEST_SEEDS = Collections.singletonMap(TEST_SEED_ID, TEST_SEED);

	static UvfPayload testPayload() {
		return new UvfPayload(TEST_SEEDS, TEST_KDF_SALT, TEST_SEED_ID, TEST_SEED_ID, NameShortener.DISABLED, Collections.<String, UvfPayload.RecipientDetails>emptyMap(), Collections.<String, Json>emptyMap());
	}

	@Test
	@DisplayName("seed ids are derived from the seeds (spec example and test seed)")
	void testSeedIdDerivation() {
		byte[] specSalt = Base64.getUrlDecoder().decode("NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8");
		Assertions.assertEquals("DU3kfQ", UvfPayload.encodeSeedId(UvfPayload.seedId(specSalt, Base64.getUrlDecoder().decode("ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs"))));
		Assertions.assertEquals("YuRlmw", UvfPayload.encodeSeedId(UvfPayload.seedId(specSalt, Base64.getUrlDecoder().decode("PiPoFgA5WUoziU9lZOGxNIu9egCI1CxKy3PurtWcAJ0"))));
		Assertions.assertEquals("q8ZMqw", UvfPayload.encodeSeedId(UvfPayload.seedId(specSalt, Base64.getUrlDecoder().decode("Ln0sA6lQeuJl7PW1NWiFpTOTogKdJBOUmXJloaJa78Y"))));
		Assertions.assertEquals(TEST_SEED_ID, UvfPayload.seedId(TEST_KDF_SALT, TEST_SEED));
		try (UvfPayload payload = testPayload()) {
			Map<Integer, byte[]> digests = payload.seedDigests();
			Assertions.assertEquals(Collections.singleton(TEST_SEED_ID), digests.keySet());
			Assertions.assertEquals("csxek3ZFh4n9SzxXwx4gnJCL0RlhriZHNa4fVAlGX4A", Base64.getUrlEncoder().withoutPadding().encodeToString(digests.get(TEST_SEED_ID)));
			Assertions.assertTrue(payload.hasSeedWithDigest(digests.get(TEST_SEED_ID)));
			Assertions.assertFalse(payload.hasSeedWithDigest(new byte[32]));
		}
		Assertions.assertThrows(IllegalArgumentException.class, () -> new UvfPayload(Collections.singletonMap(42, TEST_SEED), TEST_KDF_SALT, 42, 42, NameShortener.DISABLED, Collections.<String, UvfPayload.RecipientDetails>emptyMap(), Collections.<String, Json>emptyMap()), "id must match the seed");
	}

	@Test
	@DisplayName("parse spec example payload")
	void testParse() {
		UvfPayload payload = UvfPayload.parse(SPEC_PAYLOAD);
		Assertions.assertEquals(SPEC_INITIAL_SEED_ID, payload.initialSeedId());
		Assertions.assertEquals(SPEC_LATEST_SEED_ID, payload.latestSeedId());
		Assertions.assertEquals(3, payload.seedIds().size());
		Assertions.assertTrue(payload.hasSeed(UvfPayload.decodeSeedId("YuRlmw")));
		Assertions.assertEquals(Collections.singletonMap("org.example.customfield", Json.of(42)), payload.vendorMembers());
		Map<String, UvfPayload.RecipientDetails> details = payload.recipientDetails();
		Assertions.assertEquals(2, details.size());
		Assertions.assertEquals("PBES2-HS512+A256KW", details.get("com.example.vaultpassword").alg);
		Assertions.assertNull(details.get("com.example.vaultpassword").jwk);
		Assertions.assertEquals("ECDH-ES+A256KW", details.get("com.example.userkey.42").alg);
		Assertions.assertEquals("X25519", details.get("com.example.userkey.42").jwk.get("crv"));
		Assertions.assertTrue(details.get("com.example.userkey.42").vendorMembers.isEmpty());
	}

	@Test
	@DisplayName("serialize preserves everything incl. recipient details and vendor members")
	void testRoundTrip() {
		UvfPayload payload = UvfPayload.parse(SPEC_PAYLOAD);
		String json = payload.serialize();
		Assertions.assertEquals(JsonParser.parseString(SPEC_PAYLOAD), JsonParser.parseString(json));
		UvfPayload reparsed = UvfPayload.parse(json);
		Assertions.assertEquals(payload.initialSeedId(), reparsed.initialSeedId());
		Assertions.assertEquals(payload.latestSeedId(), reparsed.latestSeedId());
		Assertions.assertEquals(payload.seedIds(), reparsed.seedIds());
		Assertions.assertArrayEquals(payload.rootDirId(), reparsed.rootDirId());
		Assertions.assertEquals(payload.vendorMembers(), reparsed.vendorMembers());
		Assertions.assertEquals(payload.recipientDetails().keySet(), reparsed.recipientDetails().keySet());
	}

	@Test
	@DisplayName("unknown members that are not vendor-specific are carried over but not exposed")
	void testUnknownMembers() {
		String input = SPEC_PAYLOAD.replace("    \"org.example.customfield\": 42\n", "    \"org.example.customfield\": 42,\n    \"futureField\": {\"a\": [1, null]},\n    \"uvf.future\": 1.50\n");
		UvfPayload payload = UvfPayload.parse(input);
		Assertions.assertEquals(Collections.singleton("org.example.customfield"), payload.vendorMembers().keySet());
		payload.vendorMembers().put("org.example.other", Json.of(true));
		String json = payload.serialize();
		Assertions.assertEquals(JsonParser.parseString(input.replace("\"uvf.future\": 1.50\n", "\"uvf.future\": 1.50,\n    \"org.example.other\": true\n")), JsonParser.parseString(json));
		Assertions.assertTrue(json.contains("\"uvf.future\":1.50"), "numbers keep their notation");
	}

	@Test
	@DisplayName("recipient details with vendor members round trip")
	void testRecipientDetails() {
		try (UvfPayload payload = testPayload()) {
			Map<String, Object> vendorMembers = new LinkedHashMap<>();
			vendorMembers.put("org.example.salt", "AAAA");
			vendorMembers.put("org.example.iterations", 3);
			payload.putRecipient("org.example.key", new UvfPayload.RecipientDetails("A256KW", null, vendorMembers));
			UvfPayload reparsed = UvfPayload.parse(payload.serialize());
			UvfPayload.RecipientDetails details = reparsed.recipientDetails().get("org.example.key");
			Assertions.assertEquals("A256KW", details.alg);
			Assertions.assertEquals("AAAA", details.vendorMembers.get("org.example.salt"));
			Assertions.assertEquals(3L, details.vendorMembers.get("org.example.iterations"));
			payload.removeRecipient("org.example.key");
			Assertions.assertTrue(payload.recipientDetails().isEmpty());
		}
	}

	@Test
	@DisplayName("seed id encoding is strict")
	void testSeedIdEncoding() {
		Assertions.assertEquals(SPEC_INITIAL_SEED_ID, UvfPayload.decodeSeedId("DU3kfQ"));
		Assertions.assertEquals("DU3kfQ", UvfPayload.encodeSeedId(SPEC_INITIAL_SEED_ID));
		Assertions.assertEquals("csxekw", UvfPayload.encodeSeedId(TEST_SEED_ID));
		Assertions.assertThrows(IllegalArgumentException.class, () -> UvfPayload.decodeSeedId("DU3k"));
		Assertions.assertThrows(IllegalArgumentException.class, () -> UvfPayload.decodeSeedId("DU3kfR"), "non-zero trailing bits");
		Assertions.assertThrows(IllegalArgumentException.class, () -> UvfPayload.decodeSeedId("DU3kfQ=="), "padding");
	}

	@Test
	@DisplayName("subkey derivation vector")
	void testSubkey() {
		try (UvfPayload payload = testPayload(); DestroyableSecretKey subkey = payload.subKey(TEST_SEED_ID, 32, "fileHeader".getBytes(StandardCharsets.US_ASCII), "AES")) {
			Assertions.assertEquals("PwnW2t/pK9dmzc+GTLdBSaB8ilcwsTq4sYOeiyo3cpU=", Base64.getEncoder().encodeToString(subkey.getEncoded()));
		}
	}

	@Test
	@DisplayName("root dir id vector")
	void testRootDirId() {
		try (UvfPayload payload = testPayload()) {
			Assertions.assertEquals("24UBEDeGu5taq7U4GqyA0MXUXb9HTYS6p3t9vvHGJAc=", Base64.getEncoder().encodeToString(payload.rootDirId()));
		}
		Assertions.assertEquals("5WEGzwKkAHPwVSjT2Brr3P3zLz7oMiNpMn/qBvht7eM=", Base64.getEncoder().encodeToString(UvfPayload.parse(SPEC_PAYLOAD).rootDirId()));
	}

	@Test
	@DisplayName("unknown seed")
	void testUnknownSeed() {
		try (UvfPayload payload = testPayload()) {
			Assertions.assertThrows(IllegalArgumentException.class, () -> payload.subKey(42, 32, new byte[0], "AES"));
		}
	}

	@Test
	@DisplayName("add seed derives its id and redraws on collision")
	void testAddSeed() {
		try (UvfPayload payload = testPayload()) {
			int newId = payload.addSeed(SecureRandomMock.PRNG_RANDOM);
			Assertions.assertNotEquals(TEST_SEED_ID, newId);
			Assertions.assertEquals(newId, payload.latestSeedId());
			Assertions.assertEquals(TEST_SEED_ID, payload.initialSeedId());
			Assertions.assertEquals(2, payload.seedIds().size());
			UvfPayload reparsed = UvfPayload.parse(payload.serialize());
			Assertions.assertEquals(newId, reparsed.latestSeedId());
			Assertions.assertArrayEquals(payload.subKey(newId, 32, new byte[0], "AES").getEncoded(), reparsed.subKey(newId, 32, new byte[0], "AES").getEncoded());
		}
		// a random source that first yields the existing seed (same id, same value: no-op) and then a different seed
		try (UvfPayload payload = testPayload()) {
			int[] calls = {0};
			SecureRandomMock sameSeedFirst = new SecureRandomMock(bytes -> {
				if (calls[0]++ == 0) {
					System.arraycopy(TEST_SEED, 0, bytes, 0, bytes.length);
				} else {
					SecureRandomMock.PRNG_RANDOM.nextBytes(bytes);
				}
			});
			Assertions.assertEquals(TEST_SEED_ID, payload.addSeed(sameSeedFirst), "re-adding the identical seed yields the identical entry");
			Assertions.assertEquals(1, payload.seedIds().size());
		}
	}

	private static String specPayloadWithThreshold(String jsonValue) {
		return SPEC_PAYLOAD.replace("    \"recipientDetails\": {", "    \"nameShorteningThreshold\": " + jsonValue + ",\n    \"recipientDetails\": {");
	}

	@Test
	@DisplayName("nameShorteningThreshold is optional, parsed and serialized")
	void testNameShorteningThreshold() {
		Assertions.assertEquals(NameShortener.DISABLED, UvfPayload.parse(SPEC_PAYLOAD).nameShorteningThreshold());
		UvfPayload explicitlyDisabled = UvfPayload.parse(specPayloadWithThreshold("-1"));
		Assertions.assertEquals(NameShortener.DISABLED, explicitlyDisabled.nameShorteningThreshold());
		Assertions.assertEquals(JsonParser.parseString(SPEC_PAYLOAD), JsonParser.parseString(explicitlyDisabled.serialize()), "-1 is the same as absent");

		UvfPayload payload = UvfPayload.parse(specPayloadWithThreshold("220"));
		Assertions.assertEquals(220, payload.nameShorteningThreshold());
		Assertions.assertEquals(Collections.singleton("org.example.customfield"), payload.vendorMembers().keySet(), "not a vendor member");
		Assertions.assertEquals(JsonParser.parseString(specPayloadWithThreshold("220")), JsonParser.parseString(payload.serialize()));

		try (UvfPayload created = UvfPayload.create(SecureRandomMock.PRNG_RANDOM, NameShortener.MIN_UVF_THRESHOLD)) {
			Assertions.assertEquals(46, created.nameShorteningThreshold());
		}
		Assertions.assertThrows(IllegalArgumentException.class, () -> UvfPayload.create(SecureRandomMock.PRNG_RANDOM, 45));
	}

	@ParameterizedTest(name = "nameShorteningThreshold {0} is rejected")
	@ValueSource(strings = {"0", "45", "-2", "220.5", "\"220\"", "true", "null", "[220]", "4294967516"})
	void testInvalidNameShorteningThreshold(String jsonValue) {
		String input = specPayloadWithThreshold(jsonValue);
		Assertions.assertThrows(VaultConfigLoadException.class, () -> UvfPayload.parse(input));
	}

	@Test
	@DisplayName("create")
	void testCreate() {
		try (UvfPayload payload = UvfPayload.create(SecureRandomMock.PRNG_RANDOM, NameShortener.DISABLED)) {
			Assertions.assertEquals(payload.initialSeedId(), payload.latestSeedId());
			Assertions.assertEquals(1, payload.seedIds().size());
			Assertions.assertTrue(payload.vendorMembers().isEmpty());
			Assertions.assertTrue(payload.recipientDetails().isEmpty());
			Assertions.assertEquals(32, payload.rootDirId().length);
		}
	}

	@Test
	@DisplayName("destroy")
	void testDestroy() {
		UvfPayload payload = testPayload();
		payload.destroy();
		Assertions.assertTrue(payload.isDestroyed());
		Assertions.assertThrows(IllegalStateException.class, payload::rootDirId);
	}

	@ParameterizedTest(name = "malformed payload is rejected: {0}")
	@ValueSource(strings = { //
			"not json", //
			"{}", //
			// unsupported file format:
			"{\"fileFormat\":\"AES-256-GCM-64k\",\"nameFormat\":\"AES-SIV-512-B64URL\",\"kdf\":\"HKDF-SHA512\",\"kdfSalt\":\"NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8\",\"initialSeed\":\"DU3kfQ\",\"latestSeed\":\"DU3kfQ\",\"seeds\":{\"DU3kfQ\":\"ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs\"},\"recipientDetails\":{}}", //
			// latestSeed unknown:
			"{\"fileFormat\":\"AES-256-GCM-32k\",\"nameFormat\":\"AES-SIV-512-B64URL\",\"kdf\":\"HKDF-SHA512\",\"kdfSalt\":\"NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8\",\"initialSeed\":\"DU3kfQ\",\"latestSeed\":\"q8ZMqw\",\"seeds\":{\"DU3kfQ\":\"ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs\"},\"recipientDetails\":{}}", //
			// short salt:
			"{\"fileFormat\":\"AES-256-GCM-32k\",\"nameFormat\":\"AES-SIV-512-B64URL\",\"kdf\":\"HKDF-SHA512\",\"kdfSalt\":\"short\",\"initialSeed\":\"DU3kfQ\",\"latestSeed\":\"DU3kfQ\",\"seeds\":{\"DU3kfQ\":\"ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs\"},\"recipientDetails\":{}}", //
			// seed id not derived from the seed:
			"{\"fileFormat\":\"AES-256-GCM-32k\",\"nameFormat\":\"AES-SIV-512-B64URL\",\"kdf\":\"HKDF-SHA512\",\"kdfSalt\":\"NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8\",\"initialSeed\":\"HDm38g\",\"latestSeed\":\"HDm38g\",\"seeds\":{\"HDm38g\":\"ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs\"},\"recipientDetails\":{}}", //
			// non-canonical seed id:
			"{\"fileFormat\":\"AES-256-GCM-32k\",\"nameFormat\":\"AES-SIV-512-B64URL\",\"kdf\":\"HKDF-SHA512\",\"kdfSalt\":\"NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8\",\"initialSeed\":\"DU3kfR\",\"latestSeed\":\"DU3kfR\",\"seeds\":{\"DU3kfR\":\"ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs\"},\"recipientDetails\":{}}", //
			// no seeds:
			"{\"fileFormat\":\"AES-256-GCM-32k\",\"nameFormat\":\"AES-SIV-512-B64URL\",\"kdf\":\"HKDF-SHA512\",\"kdfSalt\":\"NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8\",\"initialSeed\":\"DU3kfQ\",\"latestSeed\":\"DU3kfQ\",\"seeds\":{},\"recipientDetails\":{}}", //
			// missing recipientDetails:
			"{\"fileFormat\":\"AES-256-GCM-32k\",\"nameFormat\":\"AES-SIV-512-B64URL\",\"kdf\":\"HKDF-SHA512\",\"kdfSalt\":\"NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8\",\"initialSeed\":\"DU3kfQ\",\"latestSeed\":\"DU3kfQ\",\"seeds\":{\"DU3kfQ\":\"ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs\"}}", //
			// recipient without alg:
			"{\"fileFormat\":\"AES-256-GCM-32k\",\"nameFormat\":\"AES-SIV-512-B64URL\",\"kdf\":\"HKDF-SHA512\",\"kdfSalt\":\"NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8\",\"initialSeed\":\"DU3kfQ\",\"latestSeed\":\"DU3kfQ\",\"seeds\":{\"DU3kfQ\":\"ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs\"},\"recipientDetails\":{\"com.example.key\":{\"jwk\":{}}}}", //
			// recipient details not an object:
			"{\"fileFormat\":\"AES-256-GCM-32k\",\"nameFormat\":\"AES-SIV-512-B64URL\",\"kdf\":\"HKDF-SHA512\",\"kdfSalt\":\"NIlr89R7FhochyP4yuXZmDqCnQ0dBB3UZ2D-6oiIjr8\",\"initialSeed\":\"DU3kfQ\",\"latestSeed\":\"DU3kfQ\",\"seeds\":{\"DU3kfQ\":\"ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs\"},\"recipientDetails\":{\"com.example.key\":\"A256KW\"}}" //
	})
	void testMalformedPayload(String json) {
		Assertions.assertThrows(VaultConfigLoadException.class, () -> UvfPayload.parse(json));
	}

}
