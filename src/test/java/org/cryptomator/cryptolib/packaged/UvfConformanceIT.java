package org.cryptomator.cryptolib.packaged;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.bouncycastle.util.encoders.Hex;
import org.cryptomator.cryptolib.api.LockedVault;
import org.cryptomator.cryptolib.api.NameShortener;
import org.cryptomator.cryptolib.api.UnlockedVault;
import org.cryptomator.cryptolib.api.UvfKeyEncryptionKey;
import org.cryptomator.cryptolib.api.UvfLockedVault;
import org.cryptomator.cryptolib.api.UvfRecoveryKey;
import org.cryptomator.cryptolib.api.UvfUnlockedVault;
import org.cryptomator.cryptolib.api.VaultConfigLoadException;
import org.cryptomator.cryptolib.api.VaultDirectory;
import org.cryptomator.cryptolib.api.VaultNode;
import org.cryptomator.cryptolib.api.VaultReader;
import org.cryptomator.cryptolib.uvf.UvfVault;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Conformance with the test vectors of the Unified Vault Format specification: one complete example vault, copied from the specification's {@code test-vectors/vault} directory to
 * {@code src/test/resources/uvf-test-vectors/vault}, plus its inputs and cleartexts, which are the constants of this class (taken from {@code test-vectors/vectors.json}).
 * <p>
 * The vectors begin with the decrypted payload: how {@code vault.uvf} is encrypted is not part of them, and the example file's recipient uses an algorithm cryptolib does not support.
 * One test therefore decrypts the example file with test code (plain JCA) to confirm that its payload holds the values of the constants below. The others create a vault of their own with
 * that payload (KDF salt, seeds and vendor-specific member, but cryptolib's recipients) and use the example vault's directory structure with it.
 * <p>
 * Runs against the packaged jar like {@link PackagedJarIT}, but needs one internal entry point, because the vectors prescribe every random value:
 * {@link UvfVault#create(SecureRandom, UvfKeyEncryptionKey, UvfRecoveryKey, int)}, which unlike the public API uses the given generator as is.
 *
 * @see <a href="https://github.com/encryption-alliance/unified-vault-format/tree/v1/test-vectors">UVF test vectors</a>
 */
class UvfConformanceIT {

	private static final SecureRandom CSPRNG = new SecureRandom();

	// vault metadata payload
	private static final byte[] KDF_SALT = Hex.decode("00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100");
	private static final Seed[] SEEDS = { // initial seed first, latest seed last
			new Seed(0x1381cd72, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "1381cd720b6ee08a5f24cb35a4d0fbab0a9563f7279b5950683904b64ff8010b"),
			new Seed(0xd1752862, "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f", "d1752862d3d74cc2742b14b44894e1f028e862a5711cc0e56337afc7b9eaa769"),
			new Seed(0x1c3654db, "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f", "1c3654db11ac51cd3bc9a24a16811b30f2bdb6a59bd138ec30948acbf81207a8")
	};
	private static final String VENDOR_MEMBER = "org.example.customfield";
	private static final int VENDOR_MEMBER_VALUE = 42;

	// the only recipient of the example vault.uvf
	private static final String RECIPIENT_KID = "com.example.vaultpassword";
	private static final String RECIPIENT_ALG = "PBES2-HS512+A256KW";
	private static final String RECIPIENT_PASSWORD = "password";

	// directories: the root's id is derived from the initial seed, the others are inputs
	private static final byte[] ROOT_DIR_ID = Hex.decode("bfacceba0258dd71e0dfb04ce4df0f79af2e169f613b0a370bee05f28e8f8ef5");
	private static final String ROOT_DIR_PATH = "d/LV/LAGO4PPRKCJ4PYTKUCD4XDORWZAGFJ";
	private static final byte[] SUBDIRECTORY_DIR_ID = Hex.decode("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f");
	private static final byte[] ROTATED_DIR_ID = Hex.decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");

	// the encrypted objects of the vault: objects 1 to 9 belong to the first seed, 10 to 12 to the second and 13 to the third
	private static final EncryptedObject[] OBJECTS = {
			new EncryptedObject(1, "/", "d/LV/LAGO4PPRKCJ4PYTKUCD4XDORWZAGFJ/dir.uvf", ROOT_DIR_ID),
			new EncryptedObject(2, "/File.txt", "d/LV/LAGO4PPRKCJ4PYTKUCD4XDORWZAGFJ/MClYRbV5qqc6cIyYcF-hN_P7guJGGfIB.uvf", ascii("Hello, World!")),
			new EncryptedObject(3, "/Symlink", "d/LV/LAGO4PPRKCJ4PYTKUCD4XDORWZAGFJ/NEhp6Mz4ZGOOrZgzF2Qk3XgmOnHmvvg.uvf/symlink.uvf", ascii("File.txt")),
			new EncryptedObject(4, "/Subdirectory", "d/LV/LAGO4PPRKCJ4PYTKUCD4XDORWZAGFJ/KNtjOVi7geBv9d5Za09ZcFefXwccaXl92l2rgQ.uvf/dir.uvf", SUBDIRECTORY_DIR_ID),
			new EncryptedObject(5, "/Subdirectory", "d/O2/WTFAPB73TIY2XVWZAGWLEEUSP2IL3K/dir.uvf", SUBDIRECTORY_DIR_ID),
			new EncryptedObject(6, "/Subdirectory/0.bin", "d/O2/WTFAPB73TIY2XVWZAGWLEEUSP2IL3K/TzbpLzPCRkIZ6nncjjzPAb9pD55X.uvf", pattern(0)),
			new EncryptedObject(7, "/Subdirectory/32740.bin", "d/O2/WTFAPB73TIY2XVWZAGWLEEUSP2IL3K/_pjqn8NVyTbKyniF59RnFLDC2MIgtv3IyA.uvf", pattern(32740)),
			new EncryptedObject(8, "/Subdirectory/32741.bin", "d/O2/WTFAPB73TIY2XVWZAGWLEEUSP2IL3K/6wBWzG5HOfZvm4OUln8maMNeqh_ylprQ7w.uvf", pattern(32741)),
			new EncryptedObject(9, "/Café.txt", "d/LV/LAGO4PPRKCJ4PYTKUCD4XDORWZAGFJ/ffeOohNrskFdpJldXXIXLTFEJc5G9JXRdA.uvf", ascii("Bonjour le monde!")),
			new EncryptedObject(10, "/Rotated", "d/LV/LAGO4PPRKCJ4PYTKUCD4XDORWZAGFJ/QKb72X9oOlq4FDPZbleSADD1Xkk_CMs.uvf/dir.uvf", ROTATED_DIR_ID),
			new EncryptedObject(11, "/Rotated", "d/DH/PDBIEUOR7COFM2NKZOX4T3LKX7F7C6/dir.uvf", ROTATED_DIR_ID),
			new EncryptedObject(12, "/Rotated/File.txt", "d/DH/PDBIEUOR7COFM2NKZOX4T3LKX7F7C6/IbgQL7fosMjN5VEaYfjFDFrQJcuwkQ4b.uvf", ascii("Hello, Seed 1!")),
			new EncryptedObject(13, "/Latest.txt", "d/LV/LAGO4PPRKCJ4PYTKUCD4XDORWZAGFJ/BkCWABzb2Wcj6LD0fxAvQMNW7gS63U8vqJI.uvf", ascii("Hello, Seed 2!"))
	};

	private static Path vaultDir; // the example vault

	private final PrescribedRandom random = new PrescribedRandom();
	private final Map<String, byte[]> writtenFiles = new TreeMap<>(); // by path relative to the vault root

	@BeforeAll
	static void locateVault() throws URISyntaxException {
		vaultDir = Paths.get(UvfConformanceIT.class.getResource("/uvf-test-vectors/vault").toURI());
	}

	@Test
	@DisplayName("the example vault.uvf has the specified headers and its payload holds the values the other tests work with")
	void testExampleVaultMetadata() throws IOException, GeneralSecurityException {
		JsonObject jwe = parseJson(Files.readAllBytes(vaultDir.resolve("vault.uvf")));
		JsonArray recipients = jwe.getAsJsonArray("recipients");
		Assertions.assertEquals(1, recipients.size());
		JsonObject recipient = recipients.get(0).getAsJsonObject();

		JsonArray crit = new JsonArray();
		crit.add("uvf.spec.version");
		JsonObject expectedProtectedHeader = new JsonObject();
		expectedProtectedHeader.addProperty("enc", "A256GCM");
		expectedProtectedHeader.addProperty("cty", "json");
		expectedProtectedHeader.add("crit", crit);
		expectedProtectedHeader.addProperty("uvf.spec.version", 1);
		Assertions.assertEquals(expectedProtectedHeader, parseJson(base64urlDecode(jwe, "protected")));
		Assertions.assertEquals(RECIPIENT_KID, recipient.getAsJsonObject("header").get("kid").getAsString());
		Assertions.assertEquals(RECIPIENT_ALG, recipient.getAsJsonObject("header").get("alg").getAsString());

		JsonObject expectedSeeds = new JsonObject();
		for (Seed seed : SEEDS) {
			expectedSeeds.addProperty(seed.base64urlId(), base64urlEncode(seed.seed));
		}
		JsonObject expectedRecipient = new JsonObject();
		expectedRecipient.addProperty("alg", RECIPIENT_ALG);
		JsonObject expectedRecipientDetails = new JsonObject();
		expectedRecipientDetails.add(RECIPIENT_KID, expectedRecipient);
		JsonObject expectedPayload = new JsonObject();
		expectedPayload.addProperty("fileFormat", "AES-256-GCM-32k");
		expectedPayload.addProperty("nameFormat", "AES-SIV-512-B64URL");
		expectedPayload.add("seeds", expectedSeeds);
		expectedPayload.addProperty("initialSeed", SEEDS[0].base64urlId());
		expectedPayload.addProperty("latestSeed", SEEDS[SEEDS.length - 1].base64urlId());
		expectedPayload.addProperty("kdf", "HKDF-SHA512");
		expectedPayload.addProperty("kdfSalt", base64urlEncode(KDF_SALT));
		expectedPayload.add("recipientDetails", expectedRecipientDetails);
		expectedPayload.addProperty(VENDOR_MEMBER, VENDOR_MEMBER_VALUE);
		Assertions.assertEquals(expectedPayload, parseJson(decryptWithPassword(jwe, RECIPIENT_PASSWORD)));
	}

	// decrypts a JWE in general JSON serialization whose content is encrypted with A256GCM and whose first recipient uses PBES2-HS512+A256KW (RFC 7518, section 4.8)
	private static byte[] decryptWithPassword(JsonObject jwe, String password) throws GeneralSecurityException {
		JsonObject recipient = jwe.getAsJsonArray("recipients").get(0).getAsJsonObject();
		JsonObject header = recipient.getAsJsonObject("header");
		byte[] alg = header.get("alg").getAsString().getBytes(StandardCharsets.UTF_8);
		byte[] p2s = base64urlDecode(header, "p2s");
		byte[] salt = ByteBuffer.allocate(alg.length + 1 + p2s.length).put(alg).put((byte) 0x00).put(p2s).array();
		PBEKeySpec keySpec = new PBEKeySpec(password.toCharArray(), salt, header.get("p2c").getAsInt(), 256);
		SecretKey keyEncryptionKey = new SecretKeySpec(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(keySpec).getEncoded(), "AES");
		Cipher keyWrap = Cipher.getInstance("AESWrap");
		keyWrap.init(Cipher.UNWRAP_MODE, keyEncryptionKey);
		Key contentEncryptionKey = keyWrap.unwrap(base64urlDecode(recipient, "encrypted_key"), "AES", Cipher.SECRET_KEY);
		Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
		gcm.init(Cipher.DECRYPT_MODE, contentEncryptionKey, new GCMParameterSpec(128, base64urlDecode(jwe, "iv")));
		gcm.updateAAD(jwe.get("protected").getAsString().getBytes(StandardCharsets.US_ASCII)); // there is no "aad" member
		gcm.update(base64urlDecode(jwe, "ciphertext"));
		return gcm.doFinal(base64urlDecode(jwe, "tag"));
	}

	private static JsonObject parseJson(byte[] json) {
		return JsonParser.parseString(new String(json, StandardCharsets.UTF_8)).getAsJsonObject();
	}

	private static byte[] base64urlDecode(JsonObject object, String member) {
		return Base64.getUrlDecoder().decode(object.get(member).getAsString());
	}

	private static String base64urlEncode(byte[] data) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
	}

	@Test
	@DisplayName("a vault with the specified payload has the specified seed ids, seed digests and root directory")
	void testPayload() throws VaultConfigLoadException {
		try (UvfUnlockedVault vault = unlockVaultWithSpecifiedPayload()) {
			Map<Integer, byte[]> digests = vault.seedDigests();
			Assertions.assertEquals(SEEDS.length, digests.size());
			for (Seed seed : SEEDS) {
				Assertions.assertArrayEquals(seed.digest, digests.get(seed.id));
			}
			Assertions.assertEquals(SEEDS[0].id, vault.initialSeedId());
			Assertions.assertEquals(SEEDS[SEEDS.length - 1].id, vault.latestSeedId());
			Assertions.assertArrayEquals(ROOT_DIR_ID, vault.rootDirectory().dirId());
			Assertions.assertEquals(ROOT_DIR_PATH, vault.rootDirectory().dirPath());
			Assertions.assertEquals(VENDOR_MEMBER_VALUE, vault.vendorPayloadMembers().get(VENDOR_MEMBER).asInt());
		}
	}

	@Test
	@DisplayName("every directory, file and symlink of the vault is found and decrypts to its cleartext")
	void testReadVault() throws IOException, VaultConfigLoadException {
		Map<String, byte[]> cleartexts = new TreeMap<>();
		try (UvfUnlockedVault vault = unlockVaultWithSpecifiedPayload()) {
			VaultDirectory root = vault.rootDirectory();
			cleartexts.put("/", root.dirId());
			readDirectory(vault, root, "", cleartexts);
		}

		Set<String> expectedPaths = new TreeSet<>();
		for (EncryptedObject object : OBJECTS) {
			expectedPaths.add(object.cleartextPath);
		}
		Assertions.assertEquals(expectedPaths, cleartexts.keySet());
		for (EncryptedObject object : OBJECTS) {
			Assertions.assertArrayEquals(object.cleartext, cleartexts.get(object.cleartextPath), object.cleartextPath);
		}
	}

	// collects the cleartext of every entry below the given directory by cleartext path: a directory's id, a file's content, a symlink's target
	private static void readDirectory(UnlockedVault vault, VaultDirectory dir, String cleartextPath, Map<String, byte[]> result) throws IOException {
		VaultReader reader = path -> Files.readAllBytes(vaultDir.resolve(path));
		Assertions.assertEquals(dir, vault.directoryFromBackup(reader.read(dir.backupFilePath())), "own dir.uvf of " + cleartextPath);
		try (DirectoryStream<Path> entries = Files.newDirectoryStream(vaultDir.resolve(dir.dirPath()))) {
			for (Path entry : entries) {
				String ciphertextName = entry.getFileName().toString();
				if (dir.backupFilePath().endsWith("/" + ciphertextName)) {
					continue;
				}
				String cleartextName = dir.decryptName(ciphertextName);
				String path = cleartextPath + "/" + cleartextName;
				VaultNode node = dir.encryptName(cleartextName);
				Assertions.assertEquals(ciphertextName, node.name());
				if (Files.isRegularFile(entry)) {
					result.put(path, vault.decryptFile(Files.readAllBytes(entry)));
				} else if (Files.exists(vaultDir.resolve(dir.dirPath() + "/" + node.symlinkFile()))) {
					result.put(path, dir.symlinkTarget(node, reader).getBytes(StandardCharsets.UTF_8));
				} else {
					VaultDirectory child = dir.directory(node, reader);
					result.put(path, child.dirId());
					readDirectory(vault, child, path, result);
				}
			}
		}
	}

	@Test
	@DisplayName("the vault is reproduced byte by byte when given the specified values instead of random ones")
	void testReproduceVault() throws IOException {
		try (UvfUnlockedVault vault = createVaultWithInitialSeed()) {
			VaultDirectory root = vault.rootDirectory();
			prescribeInputs(1);
			root.writeMetadataBackup(writtenFiles::put);
			writeFile(vault, root, "File.txt", 2);
			prescribeInputs(3);
			root.createSymlink(root.encryptName("Symlink"), new String(object(3).cleartext, StandardCharsets.US_ASCII), writtenFiles::put);
			VaultDirectory subdirectory = createDirectory(vault, root, "Subdirectory", SUBDIRECTORY_DIR_ID, 4);
			writeFile(vault, subdirectory, "0.bin", 6);
			writeFile(vault, subdirectory, "32740.bin", 7);
			writeFile(vault, subdirectory, "32741.bin", 8);
			writeFile(vault, root, "Café.txt", 9); // the name is given in NFD and must be normalized to NFC

			addSeed(vault, 1);
			VaultDirectory rotated = createDirectory(vault, root, "Rotated", ROTATED_DIR_ID, 10);
			writeFile(vault, rotated, "File.txt", 12);

			addSeed(vault, 2);
			writeFile(vault, root, "Latest.txt", 13); // into a directory of the initial seed
		}

		Assertions.assertTrue(random.isExhausted(), "all prescribed values were used");
		Assertions.assertEquals(OBJECTS.length, writtenFiles.size());
		for (EncryptedObject object : OBJECTS) {
			Assertions.assertArrayEquals(Files.readAllBytes(vaultDir.resolve(object.file)), writtenFiles.get(object.file), "object " + object.number + ": " + object.file);
		}
	}

	// writes a regular file whose header and content are those of the object with the given number
	private void writeFile(UnlockedVault vault, VaultDirectory dir, String name, int objectNumber) {
		prescribeInputs(objectNumber);
		writtenFiles.put(dir.dirPath() + "/" + dir.encryptName(name).name(), vault.encryptFile(object(objectNumber).cleartext));
	}

	// creates a directory with the given id; its dir.uvf in the parent is the object with the given number, its own copy the next one
	private VaultDirectory createDirectory(UnlockedVault vault, VaultDirectory parent, String name, byte[] dirId, int objectNumber) throws IOException {
		random.prescribe(dirId);
		VaultDirectory dir = vault.newDirectory();
		prescribeInputs(objectNumber);
		prescribeInputs(objectNumber + 1);
		parent.createDirectory(parent.encryptName(name), dir, writtenFiles::put);
		return dir;
	}

	private void prescribeInputs(int objectNumber) {
		random.prescribe(object(objectNumber).inputs());
	}

	private static EncryptedObject object(int number) {
		EncryptedObject object = OBJECTS[number - 1];
		Assertions.assertEquals(number, object.number);
		return object;
	}

	// a new vault with the specified KDF salt and initial seed in place of random ones; which recipients it has does not matter
	private UvfUnlockedVault createVaultWithInitialSeed() {
		random.prescribe(KDF_SALT, SEEDS[0].seed);
		return UvfVault.create(random, UvfKeyEncryptionKey.memberKey(memberKey()), UvfRecoveryKey.generate(CSPRNG), NameShortener.DISABLED);
	}

	// adds the specified seed with the given index in place of a random one
	private void addSeed(UvfUnlockedVault vault, int index) {
		random.prescribe(SEEDS[index].seed);
		vault.addSeed();
	}

	// writes a vault.uvf with the specified payload (but cryptolib's recipients) and unlocks it the regular way
	private UvfUnlockedVault unlockVaultWithSpecifiedPayload() throws VaultConfigLoadException {
		byte[] vaultUvf;
		try (UvfUnlockedVault vault = createVaultWithInitialSeed()) {
			addSeed(vault, 1);
			addSeed(vault, 2);
			vault.vendorPayloadMembers().putNumber(VENDOR_MEMBER, VENDOR_MEMBER_VALUE);
			vaultUvf = vault.serializeConfig();
		}
		UvfLockedVault locked = Assertions.assertInstanceOf(UvfLockedVault.class, LockedVault.parse(vaultUvf));
		return locked.unlock(memberKey(), CSPRNG);
	}

	private static SecretKey memberKey() {
		return new SecretKeySpec(new byte[32], "AES");
	}

	private static byte[] ascii(String cleartext) {
		return cleartext.getBytes(StandardCharsets.US_ASCII);
	}

	// the cleartext of the .bin files: the byte at offset i has the value i mod 251
	private static byte[] pattern(int length) {
		byte[] cleartext = new byte[length];
		for (int i = 0; i < length; i++) {
			cleartext[i] = (byte) (i % 251);
		}
		return cleartext;
	}

	// a seed of the vault metadata payload; its id is the first four bytes of its digest as big endian integer
	private static final class Seed {

		final int id;
		final byte[] seed;
		final byte[] digest;

		Seed(int id, String seed, String digest) {
			this.id = id;
			this.seed = Hex.decode(seed);
			this.digest = Hex.decode(digest);
		}

		// the id as it is written in the vault metadata payload
		String base64urlId() {
			return base64urlEncode(ByteBuffer.allocate(4).putInt(id).array());
		}

	}

	// an encrypted object of the example vault: a regular file, a dir.uvf or a symlink.uvf
	private static final class EncryptedObject {

		final int number;
		final String cleartextPath;
		final String file; // relative to the vault root
		final byte[] cleartext; // a file's content, a directory's id or a symlink's target

		EncryptedObject(int number, String cleartextPath, String file, byte[] cleartext) {
			this.number = number;
			this.cleartextPath = cleartextPath;
			this.file = file;
			this.cleartext = cleartext;
		}

		// the values this object consumes in place of random ones, in the order cryptolib asks for them; the vectors define them by the object's number as a single byte
		byte[][] inputs() {
			int blocks = cleartext.length / 32740 + 1; // the last block is never full, so a full one is followed by an empty one
			byte[][] inputs = new byte[2 + blocks][];
			inputs[0] = new byte[12]; // header nonce: the number, repeated
			Arrays.fill(inputs[0], (byte) number);
			inputs[1] = new byte[32]; // file content key: the number, repeated
			Arrays.fill(inputs[1], (byte) number);
			for (int i = 0; i < blocks; i++) {
				byte[] blockNonce = new byte[12]; // the number, repeated 8 times, followed by the block index as 32 bit big endian integer
				Arrays.fill(blockNonce, 0, 8, (byte) number);
				ByteBuffer.wrap(blockNonce).putInt(8, i);
				inputs[2 + i] = blockNonce;
			}
			return inputs;
		}

	}

	/**
	 * Hands out prescribed values instead of random ones and fails if asked for anything else.
	 */
	private static class PrescribedRandom extends SecureRandom {

		private final Queue<byte[]> values = new ArrayDeque<>();

		void prescribe(byte[]... nextValues) {
			Collections.addAll(values, nextValues);
		}

		boolean isExhausted() {
			return values.isEmpty();
		}

		@Override
		public void nextBytes(byte[] bytes) {
			byte[] value = values.poll();
			if (value == null || value.length != bytes.length) {
				throw new IllegalStateException("Unexpected request for " + bytes.length + " random bytes, next prescribed value has " + (value == null ? "none" : value.length));
			}
			System.arraycopy(value, 0, bytes, 0, bytes.length);
		}

	}

}
