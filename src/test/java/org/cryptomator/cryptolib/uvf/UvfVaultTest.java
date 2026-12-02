package org.cryptomator.cryptolib.uvf;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObjectJSON;
import com.nimbusds.jose.UnprotectedHeader;
import com.nimbusds.jose.crypto.MultiDecrypter;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.util.Base64URL;
import org.cryptomator.cryptolib.api.Argon2Params;
import org.cryptomator.cryptolib.api.AuthenticationFailedException;
import org.cryptomator.cryptolib.api.CryptoException;
import org.cryptomator.cryptolib.api.Json;
import org.cryptomator.cryptolib.api.LockedVault;
import org.cryptomator.cryptolib.api.NameShortener;
import org.cryptomator.cryptolib.api.ShortenedVaultNode;
import org.cryptomator.cryptolib.api.UnlockedVault;
import org.cryptomator.cryptolib.api.UnsupportedVaultFormatException;
import org.cryptomator.cryptolib.api.UvfKeyEncryptionKey;
import org.cryptomator.cryptolib.api.UvfLockedVault;
import org.cryptomator.cryptolib.api.UvfRecoveryKey;
import org.cryptomator.cryptolib.api.UvfUnlockedVault;
import org.cryptomator.cryptolib.api.VaultConfigLoadException;
import org.cryptomator.cryptolib.api.VaultDirectory;
import org.cryptomator.cryptolib.api.VaultFile;
import org.cryptomator.cryptolib.api.VaultKeyInvalidException;
import org.cryptomator.cryptolib.api.VaultNode;
import org.cryptomator.cryptolib.api.VaultReader;
import org.cryptomator.cryptolib.api.VaultRollbackException;
import org.cryptomator.cryptolib.api.VaultWriter;
import org.cryptomator.cryptolib.common.InMemoryCiphertext;
import org.cryptomator.cryptolib.common.SecureRandomMock;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.ReadableByteChannel;
import java.nio.channels.WritableByteChannel;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Random;
import java.util.function.Consumer;

import static java.nio.charset.StandardCharsets.UTF_8;

class UvfVaultTest {

	private static final SecureRandom CSPRNG = SecureRandomMock.PRNG_RANDOM;
	private static final byte[] UVF_MAGIC = {0x75, 0x76, 0x66, 0x01};
	private static final String SPEC_PROTECTED_HEADER = "eyJlbmMiOiJBMjU2R0NNIiwiY3R5IjoianNvbiIsImNyaXQiOlsidXZmLnNwZWMudmVyc2lvbiJdLCJ1dmYuc3BlYy52ZXJzaW9uIjoxfQ";
	private static final Argon2Params CHEAP = new Argon2Params(64, 1, 1);

	private static KeyPair ecKeyPair() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp384r1"));
			return generator.generateKeyPair();
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	// a vault backed by the spec's example payload (seeds DU3kfQ, YuRlmw, q8ZMqw) without the example's foreign recipients, which cryptolib does not support
	private static UvfVault specVault() {
		UvfPayload payload = UvfPayload.parse(UvfPayloadTest.SPEC_PAYLOAD);
		payload.removeRecipient("com.example.vaultpassword");
		payload.removeRecipient("com.example.userkey.42");
		return new UvfVault(payload, UvfMetadataCodec.newProtectedHeader(), null, null, null, CSPRNG, CSPRNG);
	}

	// the same vault with recipients, as if created with them
	private static UvfVault specVault(UvfKeyEncryptionKey keyEncryptionKey, UvfRecoveryKey recoveryKey) {
		UvfPayload payload = UvfPayload.parse(UvfPayloadTest.SPEC_PAYLOAD);
		payload.removeRecipient("com.example.vaultpassword");
		payload.removeRecipient("com.example.userkey.42");
		return UvfVault.create(payload, keyEncryptionKey, recoveryKey, CSPRNG, CSPRNG);
	}

	@Nested
	@DisplayName("spec example vault")
	class SpecVault {

		private UvfVault vault;

		@BeforeEach
		void setup() {
			vault = specVault();
		}

		@Test
		@DisplayName("root dir id and hash are deterministic")
		void testRootDir() {
			VaultDirectory root = vault.rootDirectory();
			Assertions.assertEquals("5WEGzwKkAHPwVSjT2Brr3P3zLz7oMiNpMn/qBvht7eM=", Base64.getEncoder().encodeToString(root.dirId()));
			Assertions.assertEquals("RZK7ZH7KBXULNEKBMGX3CU42PGUIAIX4", root.dirHash());
			Assertions.assertEquals("d/RZ/K7ZH7KBXULNEKBMGX3CU42PGUIAIX4", root.dirPath());
			Assertions.assertEquals("d/RZ/K7ZH7KBXULNEKBMGX3CU42PGUIAIX4/dir.uvf", root.backupFilePath());
			Assertions.assertEquals(UvfPayloadTest.SPEC_INITIAL_SEED_ID, ((UvfDirectory) root).seedId());
		}

		@Test
		@DisplayName("dir.uvf of the root directory uses the initial seed")
		void testRootDirUvf() {
			VaultDirectory root = vault.rootDirectory();
			byte[] dirUvf = root.encryptedMetadata();
			Assertions.assertEquals(128, dirUvf.length);
			Assertions.assertArrayEquals(UVF_MAGIC, Arrays.copyOf(dirUvf, 4));
			Assertions.assertArrayEquals(Base64.getUrlDecoder().decode("DU3kfQ"), Arrays.copyOfRange(dirUvf, 4, 8));
			Assertions.assertFalse(Arrays.equals(dirUvf, root.encryptedMetadata()), "each copy is encrypted independently");
			Assertions.assertEquals(root, vault.directory(dirUvf));
			Assertions.assertEquals(root, vault.directoryFromBackup(root.encryptedMetadataBackup()));
		}

		@Test
		@DisplayName("new directories use the latest seed")
		void testNewDir() {
			VaultDirectory dir = vault.newDirectory();
			Assertions.assertEquals(32, dir.dirId().length);
			Assertions.assertEquals(UvfPayloadTest.SPEC_LATEST_SEED_ID, ((UvfDirectory) dir).seedId());
			Assertions.assertArrayEquals(Base64.getUrlDecoder().decode("q8ZMqw"), Arrays.copyOfRange(dir.encryptedMetadata(), 4, 8));
			Assertions.assertEquals(dir, vault.directory(dir.encryptedMetadata()));
			Assertions.assertNotEquals(dir, vault.newDirectory());
		}

		@Test
		@DisplayName("files use the latest seed")
		void testFileHeaderSeed() {
			byte[] ciphertext = vault.encryptFile("Hello, World!".getBytes(UTF_8));
			Assertions.assertArrayEquals(UVF_MAGIC, Arrays.copyOf(ciphertext, 4));
			Assertions.assertArrayEquals(Base64.getUrlDecoder().decode("q8ZMqw"), Arrays.copyOfRange(ciphertext, 4, 8));
			Assertions.assertEquals(68 + 12 + 13 + 16, ciphertext.length);
			Assertions.assertArrayEquals("Hello, World!".getBytes(UTF_8), vault.decryptFile(ciphertext));
			try (VaultFile file = vault.openFile(ByteBuffer.wrap(ciphertext, 0, 68), ciphertext.length)) {
				Assertions.assertEquals(UvfPayloadTest.SPEC_LATEST_SEED_ID, file.seedId());
				Assertions.assertEquals(13, file.size());
			}
		}

		@Test
		@DisplayName("invalid dir.uvf contents")
		void testInvalidDirUvf() {
			Assertions.assertThrows(IllegalArgumentException.class, () -> vault.directory(new byte[127]));
			byte[] tampered = vault.rootDirectory().encryptedMetadata();
			tampered[100] ^= 0x01;
			Assertions.assertThrows(AuthenticationFailedException.class, () -> vault.directory(tampered));
		}

		@Test
		@DisplayName("names round trip and are bound to the directory")
		void testNames() {
			VaultDirectory root = vault.rootDirectory();
			VaultNode node = root.encryptName("foo.txt");
			Assertions.assertEquals(node, root.encryptName("foo.txt"));
			Assertions.assertTrue(node.name().endsWith(".uvf"));
			Assertions.assertEquals(node.name() + "/dir.uvf", node.dirFile());
			Assertions.assertEquals(node.name() + "/symlink.uvf", node.symlinkFile());
			String ciphertextName = node.name();
			Assertions.assertEquals("foo.txt", root.decryptName(ciphertextName));
			VaultDirectory otherDir = vault.newDirectory();
			Assertions.assertThrows(AuthenticationFailedException.class, () -> otherDir.decryptName(ciphertextName));
			Assertions.assertThrows(IllegalArgumentException.class, () -> root.decryptName("vault.uvf.bkup"));
			Assertions.assertThrows(AuthenticationFailedException.class, () -> root.decryptName("dir.uvf")); // ends with .uvf but isn't a ciphertext name
		}

		@Test
		@DisplayName("max cleartext name length is plain arithmetic and does not overflow")
		void testMaxCleartextNameLength() {
			Assertions.assertEquals(146, vault.maxCleartextNameLength(220));
			Assertions.assertEquals(749, vault.maxCleartextNameLength(1024));
			Assertions.assertEquals(1610612716, vault.maxCleartextNameLength(Integer.MAX_VALUE));
		}

		@Test
		@DisplayName("the spec example vault does not shorten names")
		void testShorteningDisabled() {
			Assertions.assertEquals(NameShortener.DISABLED, vault.nameShorteningThreshold());
			Assertions.assertEquals(NameShortener.DISABLED, vault.nameShortener().threshold());
			VaultNode node = vault.rootDirectory().encryptName(new String(new char[500]).replace('\0', 'a'));
			Assertions.assertTrue(node.name().length() > 600);
			Assertions.assertNull(vault.nameShortener().shorten(node.name()));
		}

		@Test
		@DisplayName("create and resolve subdirectory and symlink via callbacks")
		void testCreateNodes() throws IOException {
			Map<String, byte[]> files = new HashMap<>();
			VaultWriter writer = files::put;
			VaultReader reader = files::get;
			VaultDirectory root = vault.rootDirectory();
			root.writeMetadataBackup(writer);
			VaultDirectory child = vault.newDirectory();
			VaultNode dirNode = root.encryptName("sub");
			root.createDirectory(dirNode, child, writer);
			VaultNode linkNode = root.encryptName("link");
			root.createSymlink(linkNode, "../target", writer);
			Assertions.assertEquals(4, files.size());
			Assertions.assertTrue(files.containsKey(root.dirPath() + "/" + dirNode.dirFile()));
			Assertions.assertTrue(files.containsKey(child.backupFilePath()));
			Assertions.assertEquals(child, root.directory(dirNode, reader));
			Assertions.assertEquals("../target", root.symlinkTarget(linkNode, reader));
			Assertions.assertEquals("sub", root.decryptName(dirNode.name()));
		}

		@Test
		@DisplayName("create and resolve shortened nodes: encryption and shortening compose")
		void testCreateShortenedNodes() throws IOException {
			Map<String, byte[]> files = new HashMap<>();
			VaultWriter writer = files::put;
			VaultReader reader = files::get;
			NameShortener shortener = NameShortener.uvf(220);
			VaultDirectory root = vault.rootDirectory();
			VaultDirectory child = vault.newDirectory();
			String longName = new String(new char[200]).replace('\0', 'b');
			ShortenedVaultNode node = shortener.shorten(root.encryptName(longName).name());
			Assertions.assertNotNull(node);
			writer.write(root.dirPath() + "/" + node.sidecarFile(), node.sidecarContents());
			root.createDirectory(node, child, writer);
			Assertions.assertTrue(files.containsKey(root.dirPath() + "/" + node.shortenedName() + "/dir.uvf"));
			Assertions.assertEquals(child, root.directory(node, reader));

			// listing: the sidecar is hidden, the shortened entry is unshortened and then decrypted
			Assertions.assertTrue(shortener.isSidecar(node.sidecarFile()));
			String shortenedName = node.shortenedName();
			Assertions.assertTrue(shortener.isShortened(shortenedName));
			Assertions.assertThrows(AuthenticationFailedException.class, () -> root.decryptName(shortenedName));
			byte[] sidecar = reader.read(root.dirPath() + "/" + shortener.sidecarFile(shortenedName));
			Assertions.assertEquals(longName, root.decryptName(shortener.unshorten(shortenedName, sidecar)));
		}

		@Test
		@DisplayName("symlink target normalized to NFC")
		void testSymlinkNfc() {
			Assertions.assertEquals("über", vault.decryptSymlinkTarget(vault.encryptSymlinkTarget("über")));
		}

	}

	@Nested
	@DisplayName("files")
	class Files {

		private UvfVault vault;

		@BeforeEach
		void setup() {
			vault = specVault();
		}

		@ParameterizedTest(name = "round trip of {0} bytes incl. EOF chunk rule")
		@ValueSource(ints = {0, 1, 32739, 32740, 32741, 65480, 100000})
		void testRoundTrip(int size) throws IOException {
			byte[] cleartext = new byte[size];
			new Random(size).nextBytes(cleartext);
			byte[] ciphertext = vault.encryptFile(cleartext);
			Assertions.assertEquals(vault.ciphertextSize(size), ciphertext.length);
			long fullChunks = size / 32740;
			int remainder = size % 32740;
			Assertions.assertEquals(68 + fullChunks * 32768 + (remainder == 0 ? 28 : remainder + 28), ciphertext.length, "EOF chunk present iff size is a multiple of 32740");
			Assertions.assertArrayEquals(cleartext, vault.decryptFile(ciphertext));

			ByteArrayOutputStream baos = new ByteArrayOutputStream();
			try (WritableByteChannel ch = vault.encryptingChannel(Channels.newChannel(baos))) {
				ch.write(ByteBuffer.wrap(cleartext));
			}
			Assertions.assertEquals(ciphertext.length, baos.size());
			Assertions.assertArrayEquals(cleartext, vault.decryptFile(baos.toByteArray()));

			ByteBuffer pulled = ByteBuffer.allocate(ciphertext.length + 1);
			try (ReadableByteChannel ch = vault.encryptingChannel(Channels.newChannel(new ByteArrayInputStream(cleartext)))) {
				Assertions.assertEquals(ciphertext.length, ch.read(pulled));
			}

			ByteBuffer decrypted = ByteBuffer.allocate(size + 1);
			try (ReadableByteChannel ch = vault.decryptingChannel(Channels.newChannel(new ByteArrayInputStream(ciphertext)))) {
				int read = ch.read(decrypted);
				Assertions.assertEquals(size == 0 ? -1 : size, read);
			}
			Assertions.assertArrayEquals(cleartext, Arrays.copyOf(decrypted.array(), size));
		}

		@Test
		@DisplayName("missing EOF chunk is detected")
		void testMissingEofChunk() {
			byte[] ciphertext = vault.encryptFile(new byte[32740]);
			byte[] truncated = Arrays.copyOf(ciphertext, 68 + 32768);
			Assertions.assertThrows(IllegalArgumentException.class, () -> vault.decryptFile(truncated));
			Assertions.assertThrows(IllegalArgumentException.class, () -> vault.cleartextSize(truncated.length));
			Assertions.assertThrows(IOException.class, () -> {
				try (ReadableByteChannel ch = vault.decryptingChannel(Channels.newChannel(new ByteArrayInputStream(truncated)))) {
					ch.read(ByteBuffer.allocate(40000));
				}
			});
		}

		@Test
		@DisplayName("adoptCiphertextSize honours the EOF chunk")
		void testAdoptCiphertextSize() throws IOException {
			InMemoryCiphertext ciphertext = new InMemoryCiphertext(vault.encryptFile(new byte[1]));
			ByteBuffer header = ByteBuffer.wrap(ciphertext.toByteArray(), 0, 68);
			try (VaultFile stale = vault.openFile(header.duplicate(), ciphertext.size()); VaultFile writer = vault.openFile(header.duplicate(), ciphertext.size())) {
				writer.write(1, ByteBuffer.wrap(new byte[32739]), ciphertext, ciphertext); // exactly one chunk + EOF chunk
				Assertions.assertEquals(68 + 32768 + 28, ciphertext.size());
				Assertions.assertThrows(IllegalArgumentException.class, () -> stale.adoptCiphertextSize(68 + 32768), "missing EOF chunk");
				stale.adoptCiphertextSize(ciphertext.size());
				Assertions.assertEquals(32740, stale.size());
				Assertions.assertEquals(-1, stale.read(32740, ByteBuffer.allocate(1), ciphertext));
				ByteBuffer dst = ByteBuffer.allocate(32740);
				Assertions.assertEquals(32740, stale.read(0, dst, ciphertext));
			}
		}

		@Test
		@DisplayName("range access maintains the EOF chunk")
		void testRangeAccessEofChunk() throws IOException {
			InMemoryCiphertext ciphertext = new InMemoryCiphertext();
			try (VaultFile file = vault.createFile()) {
				file.write(0, ByteBuffer.wrap(new byte[32740]), ciphertext, ciphertext);
				Assertions.assertEquals(68 + 32768 + 28, ciphertext.size());
				Assertions.assertArrayEquals(new byte[32740], vault.decryptFile(ciphertext.toByteArray()));

				file.write(32740, ByteBuffer.wrap(new byte[]{1}), ciphertext, ciphertext); // EOF chunk becomes a data chunk
				Assertions.assertEquals(68 + 32768 + 29, ciphertext.size());
				byte[] expected = new byte[32741];
				expected[32740] = 1;
				Assertions.assertArrayEquals(expected, vault.decryptFile(ciphertext.toByteArray()));

				file.truncate(32740, ciphertext, ciphertext);
				ciphertext.truncate(vault.ciphertextSize(32740));
				Assertions.assertEquals(68 + 32768 + 28, ciphertext.size());
				Assertions.assertArrayEquals(new byte[32740], vault.decryptFile(ciphertext.toByteArray()));

				file.truncate(0, ciphertext, ciphertext);
				ciphertext.truncate(vault.ciphertextSize(0));
				Assertions.assertEquals(96, ciphertext.size());
				Assertions.assertArrayEquals(new byte[0], vault.decryptFile(ciphertext.toByteArray()));
			}
		}

	}

	@Nested
	@DisplayName("vault.uvf")
	class Config {

		@Test
		@DisplayName("spec example protected header is accepted")
		void testSpecProtectedHeader() throws Exception {
			JWEHeader header = JWEHeader.parse(new Base64URL(SPEC_PROTECTED_HEADER));
			Assertions.assertEquals(1, UvfMetadataCodec.specVersion(header));
			Assertions.assertEquals(JsonParser.parseString(header.toString()), JsonParser.parseString(UvfMetadataCodec.newProtectedHeader().toString()));
		}

		@Test
		@DisplayName("create a password vault, serialize, unlock with password and recovery key")
		void testPasswordVault() {
			KeyPair recoveryKey = ecKeyPair();
			byte[] config;
			VaultDirectory root;
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("correct horse battery staple", CHEAP), UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()), NameShortener.DISABLED)) {
				Assertions.assertEquals("vault.uvf", created.configFileName());
				Assertions.assertEquals("org.cryptomator.password.argon2", created.keyEncryptionKid());
				config = created.serializeConfig();
				root = created.rootDirectory();
			}

			LockedVault locked = LockedVault.parse(config);
			UvfLockedVault uvf = Assertions.assertInstanceOf(UvfLockedVault.class, locked);
			Assertions.assertEquals(1, uvf.allegedSpecVersion());
			Assertions.assertArrayEquals(config, uvf.encoded());
			Assertions.assertEquals("org.cryptomator.password.argon2", uvf.keyEncryptionKid());

			try (UvfUnlockedVault unlocked = uvf.unlock("correct horse battery staple", CSPRNG)) {
				Assertions.assertEquals(root, unlocked.rootDirectory());
				Assertions.assertEquals(1, unlocked.seedIds().size());
				Assertions.assertEquals(unlocked.initialSeedId(), unlocked.latestSeedId());
				Assertions.assertEquals("org.cryptomator.password.argon2", unlocked.keyEncryptionKid());
			}
			try (UvfUnlockedVault recovered = uvf.recover((ECPrivateKey) recoveryKey.getPrivate(), CSPRNG)) {
				Assertions.assertEquals(root, recovered.rootDirectory());
				Assertions.assertNull(recovered.keyEncryptionKid());
			}
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> uvf.unlock("wrong", CSPRNG));
			ECPrivateKey otherRecoveryKey = (ECPrivateKey) ecKeyPair().getPrivate();
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> uvf.recover(otherRecoveryKey, CSPRNG));
			SecretKeySpec memberKey = new SecretKeySpec(new byte[32], "AES");
			Assertions.assertThrows(VaultConfigLoadException.class, () -> uvf.unlock(memberKey, CSPRNG), "not a member key vault");
		}

		@Test
		@DisplayName("name shortening threshold survives the config round trip and is immutable part of the payload")
		void testNameShorteningThreshold() {
			KeyPair recoveryKey = ecKeyPair();
			byte[] config;
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()), 220)) {
				Assertions.assertEquals(220, created.nameShorteningThreshold());
				Assertions.assertEquals(220, created.nameShortener().threshold());
				config = created.serializeConfig();
			}
			UvfLockedVault locked = (UvfLockedVault) LockedVault.parse(config);
			try (UvfUnlockedVault unlocked = locked.unlock("secret", CSPRNG)) {
				Assertions.assertEquals(220, unlocked.nameShorteningThreshold());
				Assertions.assertEquals(220, unlocked.nameShortener().threshold());
				Assertions.assertTrue(unlocked.vendorPayloadMembers().isEmpty(), "not a vendor member");
				unlocked.addSeed();
				config = unlocked.serializeConfig();
			}
			try (UvfUnlockedVault recovered = ((UvfLockedVault) LockedVault.parse(config)).recover((ECPrivateKey) recoveryKey.getPrivate(), CSPRNG)) {
				Assertions.assertEquals(220, recovered.nameShorteningThreshold(), "preserved when re-serializing");
			}
			UvfKeyEncryptionKey password = UvfKeyEncryptionKey.password("secret", CHEAP);
			UvfRecoveryKey otherRecoveryKey = UvfRecoveryKey.generate(CSPRNG);
			for (int invalid : new int[]{0, 45, -2, Integer.MIN_VALUE}) {
				Assertions.assertThrows(IllegalArgumentException.class, () -> UvfUnlockedVault.create(CSPRNG, password, otherRecoveryKey, invalid));
			}
			UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.generate(CSPRNG), NameShortener.MIN_UVF_THRESHOLD).close();
		}

		@Test
		@DisplayName("create a member key vault, serialize, unlock with member key")
		void testMemberKeyVault() {
			SecretKeySpec memberKey = new SecretKeySpec(new byte[32], "AES");
			byte[] config;
			SecretKeySpec aes128 = new SecretKeySpec(new byte[16], "AES");
			Assertions.assertThrows(IllegalArgumentException.class, () -> UvfKeyEncryptionKey.memberKey(aes128));
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.memberKey(memberKey), UvfRecoveryKey.of((ECPublicKey) ecKeyPair().getPublic()), NameShortener.DISABLED)) {
				config = created.serializeConfig();
			}
			UvfLockedVault uvf = (UvfLockedVault) LockedVault.parse(config);
			Assertions.assertEquals("org.cryptomator.hub.memberkey", uvf.keyEncryptionKid());
			uvf.unlock(memberKey, CSPRNG).close();
			byte[] wrong = new byte[32];
			wrong[0] = 1;
			SecretKeySpec wrongKey = new SecretKeySpec(wrong, "AES");
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> uvf.unlock(wrongKey, CSPRNG));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> uvf.unlock("password", CSPRNG), "not a password vault");
		}

		@Test
		@DisplayName("key rotation and re-encryption survive serialization")
		void testRotation() {
			KeyPair recoveryKey = ecKeyPair();
			byte[] config;
			VaultDirectory rootBefore;
			byte[] fileBefore;
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()), NameShortener.DISABLED)) {
				config = created.serializeConfig();
				rootBefore = created.rootDirectory();
				fileBefore = created.encryptFile("before".getBytes(UTF_8));
			}
			int newSeed;
			byte[] rotated;
			UvfLockedVault locked = (UvfLockedVault) LockedVault.parse(config);
			try (UvfUnlockedVault unlocked = locked.unlock("secret", CSPRNG)) {
				newSeed = unlocked.addSeed();
				Assertions.assertEquals(newSeed, unlocked.latestSeedId());
				Assertions.assertEquals(2, unlocked.seedIds().size());
				Assertions.assertEquals(rootBefore, unlocked.rootDirectory());
				Assertions.assertArrayEquals(Base64.getUrlDecoder().decode(UvfPayload.encodeSeedId(newSeed)), Arrays.copyOfRange(unlocked.encryptFile(new byte[1]), 4, 8));
				rotated = unlocked.serializeConfig(); // re-encrypted with the retained password-derived key and the recovery key from the file
			}
			Assertions.assertFalse(Arrays.equals(config, rotated));
			UvfLockedVault relocked = (UvfLockedVault) LockedVault.parse(rotated);
			for (UvfUnlockedVault unlocked : new UvfUnlockedVault[]{relocked.unlock("secret", CSPRNG), relocked.recover((ECPrivateKey) recoveryKey.getPrivate(), CSPRNG)}) {
				Assertions.assertEquals(newSeed, unlocked.latestSeedId());
				Assertions.assertEquals(rootBefore, unlocked.rootDirectory());
				Assertions.assertArrayEquals("before".getBytes(UTF_8), unlocked.decryptFile(fileBefore), "old seed still decrypts old files");
				unlocked.close();
			}
		}

		@Test
		@DisplayName("password change and recovery flow")
		void testPasswordChangeAndRecovery() {
			KeyPair recoveryKey = ecKeyPair();
			KeyPair newRecoveryKey = ecKeyPair();
			byte[] config;
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("old", CHEAP), UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()), NameShortener.DISABLED)) {
				config = created.serializeConfig();
			}
			// password change
			try (UvfUnlockedVault unlocked = ((UvfLockedVault) LockedVault.parse(config)).unlock("old", CSPRNG)) {
				unlocked.setKeyEncryptionKey(UvfKeyEncryptionKey.password("new", CHEAP));
				Assertions.assertThrows(IllegalStateException.class, unlocked::serializeConfig, "replacing a key requires a new seed");
				unlocked.addSeed();
				config = unlocked.serializeConfig();
			}
			UvfLockedVault changed = (UvfLockedVault) LockedVault.parse(config);
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> changed.unlock("old", CSPRNG));
			changed.unlock("new", CSPRNG).close();
			// recovery: forgotten password, set a member key and a new recovery key
			SecretKeySpec memberKey = new SecretKeySpec(new byte[32], "AES");
			try (UvfUnlockedVault recovered = changed.recover((ECPrivateKey) recoveryKey.getPrivate(), CSPRNG)) {
				Assertions.assertThrows(IllegalStateException.class, recovered::serializeConfig, "no key encryption key after recovery");
				recovered.setKeyEncryptionKey(UvfKeyEncryptionKey.memberKey(memberKey));
				recovered.setRecoveryKey(UvfRecoveryKey.of((ECPublicKey) newRecoveryKey.getPublic()));
				Assertions.assertThrows(IllegalStateException.class, recovered::serializeConfig, "replacing keys requires a new seed");
				recovered.addSeed();
				config = recovered.serializeConfig();
			}
			UvfLockedVault recovered = (UvfLockedVault) LockedVault.parse(config);
			Assertions.assertEquals("org.cryptomator.hub.memberkey", recovered.keyEncryptionKid());
			Assertions.assertThrows(VaultConfigLoadException.class, () -> recovered.unlock("new", CSPRNG));
			ECPrivateKey oldRecoveryKey = (ECPrivateKey) recoveryKey.getPrivate();
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> recovered.recover(oldRecoveryKey, CSPRNG));
			recovered.unlock(memberKey, CSPRNG).close();
			recovered.recover((ECPrivateKey) newRecoveryKey.getPrivate(), CSPRNG).close();
		}

		@Test
		@DisplayName("recovery key as words: create, serialize, recover, re-encode")
		void testRecoveryKeyWords() throws Exception {
			UvfRecoveryKey recoveryKey = UvfRecoveryKey.generate(CSPRNG);
			Assertions.assertEquals("secp384r1", recoveryKey.publicKey().getParams().toString().substring(0, 9));
			Assertions.assertNotNull(recoveryKey.privateKey());
			byte[] config;
			String words;
			try (UvfUnlockedVault publicOnly = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of(recoveryKey.publicKey()), NameShortener.DISABLED)) {
				Assertions.assertThrows(IllegalStateException.class, publicOnly::serializedRecoveryKey, "private key unknown");
			}
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), recoveryKey, NameShortener.DISABLED)) {
				words = created.serializedRecoveryKey();
				Assertions.assertEquals(126, words.split(" ").length);
				Assertions.assertEquals(words, created.serializedRecoveryKey(), "deterministic");
				config = created.serializeConfig();
			}
			String json = new String(config, UTF_8);
			Assertions.assertFalse(json.contains("\"d\""), "private key must not be serialized");
			Assertions.assertTrue(json.contains("\"x\""), "public key is serialized");

			UvfLockedVault locked = (UvfLockedVault) LockedVault.parse(config);
			try (UvfUnlockedVault unlocked = locked.unlock("secret", CSPRNG)) {
				Assertions.assertThrows(IllegalStateException.class, unlocked::serializedRecoveryKey, "password unlock knows the public key only");
			}
			try (UvfUnlockedVault recovered = locked.recover(words, CSPRNG)) {
				Assertions.assertNull(recovered.keyEncryptionKid());
				Assertions.assertEquals(words, recovered.serializedRecoveryKey(), "recovery retains the key pair");
				recovered.setRecoveryKey(UvfRecoveryKey.of(recoveryKey.publicKey()));
				Assertions.assertThrows(IllegalStateException.class, recovered::serializedRecoveryKey, "public-only setter drops the private key");
			}
			try (UnlockedVault recovered = ((LockedVault) locked).recover(words, CSPRNG)) {
				Assertions.assertInstanceOf(UvfUnlockedVault.class, recovered);
			}
			try (UvfUnlockedVault recovered = locked.recover(recoveryKey.privateKey(), CSPRNG)) {
				Assertions.assertEquals(words, recovered.serializedRecoveryKey());
			}

			// wrong or malformed keys
			String otherWords;
			try (UvfUnlockedVault other = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.generate(CSPRNG), NameShortener.DISABLED)) {
				otherWords = other.serializedRecoveryKey();
			}
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> locked.recover(otherWords, CSPRNG));
			Assertions.assertThrows(IllegalArgumentException.class, () -> locked.recover("hallo bonjour", CSPRNG));
			String oneWordMissing = words.substring(words.indexOf(' ') + 1);
			Assertions.assertThrows(IllegalArgumentException.class, () -> locked.recover(oneWordMissing, CSPRNG), "one word missing");
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp256r1"));
			KeyPair p256 = generator.generateKeyPair();
			Assertions.assertThrows(IllegalArgumentException.class, () -> UvfRecoveryKey.of(p256), "P-256 pair cannot be encoded");
		}

		@Test
		@DisplayName("recovery key words are compatible with Cryptomator Hub")
		void testHubRecoveryKey() throws Exception {
			ECKey hub = RecoveryKeyPkcs8Test.hubKeyPair();
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of(new KeyPair(hub.toECPublicKey(), hub.toECPrivateKey())), NameShortener.DISABLED)) {
				Assertions.assertEquals(RecoveryKeyPkcs8Test.HUB_WORDS, created.serializedRecoveryKey());
			}
		}

		@Test
		@DisplayName("vendor payload members can be read, added and removed without a new seed")
		void testVendorPayloadMembers() {
			Map<String, Object> grant = new LinkedHashMap<>();
			grant.put("enabled", true);
			grant.put("maxWotDepth", -1);
			byte[] config;
			try (UvfVault vault = specVault(UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of((ECPublicKey) ecKeyPair().getPublic()))) {
				Map<String, Json> fields = vault.vendorPayloadMembers();
				Assertions.assertEquals(Collections.singletonMap("org.example.customfield", Json.of(42)), fields);
				byte[] before = vault.serializeConfig();
				fields.put("org.example.customfield", Json.of(42));
				Assertions.assertArrayEquals(before, vault.serializeConfig(), "an equal value changes nothing");
				Json value = Json.of(1);
				Assertions.assertThrows(IllegalArgumentException.class, () -> fields.put("seeds", value));
				fields.put("org.cryptomator.automaticAccessGrant", Json.of(grant));
				config = vault.serializeConfig();
				Assertions.assertFalse(Arrays.equals(before, config));
			}
			try (UvfUnlockedVault unlocked = ((UvfLockedVault) LockedVault.parse(config)).unlock("secret", CSPRNG)) {
				Assertions.assertEquals(-1, unlocked.vendorPayloadMembers().get("org.cryptomator.automaticAccessGrant").get("maxWotDepth").asInt());
				Assertions.assertEquals(UvfPayloadTest.SPEC_INITIAL_SEED_ID, unlocked.initialSeedId());
				Assertions.assertEquals(UvfPayloadTest.SPEC_LATEST_SEED_ID, unlocked.latestSeedId());
				unlocked.vendorPayloadMembers().remove("org.example.customfield");
				config = unlocked.serializeConfig();
			}
			try (UvfUnlockedVault unlocked = ((UvfLockedVault) LockedVault.parse(config)).unlock("secret", CSPRNG)) {
				Assertions.assertEquals(Collections.singletonMap("org.cryptomator.automaticAccessGrant", Json.of(grant)), unlocked.vendorPayloadMembers());
			}
		}

		@Test
		@DisplayName("vendor header parameters are public, alleged before and authenticated after unlocking")
		void testVendorHeaderParams() {
			Json canonical = Json.of("https://hub.example.com/vault.uvf");
			byte[] config;
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.generate(CSPRNG), NameShortener.DISABLED)) {
				Assertions.assertTrue(created.vendorHeaderParams().isEmpty());
				created.vendorHeaderParams().put("org.cryptomator.hub.canonical", canonical);
				Assertions.assertTrue(created.vendorPayloadMembers().isEmpty(), "separate from the payload");
				config = created.serializeConfig();
			}
			UvfLockedVault locked = (UvfLockedVault) LockedVault.parse(config);
			Map<String, Json> alleged = locked.allegedVendorHeaderParams();
			Assertions.assertEquals(Collections.singletonMap("org.cryptomator.hub.canonical", canonical), alleged);
			Assertions.assertThrows(UnsupportedOperationException.class, alleged::clear);

			JsonObject forgedJwe = JsonParser.parseString(new String(config, UTF_8)).getAsJsonObject();
			forgedJwe.addProperty("protected", Base64URL.encode("{\"enc\":\"A256GCM\",\"cty\":\"json\",\"crit\":[\"uvf.spec.version\"],\"uvf.spec.version\":1,\"org.cryptomator.hub.canonical\":\"https://evil.example.com\"}").toString());
			UvfLockedVault forged = (UvfLockedVault) LockedVault.parse(forgedJwe.toString().getBytes(UTF_8));
			Assertions.assertEquals("https://evil.example.com", forged.allegedVendorHeaderParams().get("org.cryptomator.hub.canonical").asString());
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> forged.unlock("secret", CSPRNG), "the header is authenticated");

			Json nested = Json.of(Arrays.asList(1, null, Collections.singletonMap("a", 1.5)));
			try (UvfUnlockedVault unlocked = locked.unlock("secret", CSPRNG)) {
				Assertions.assertEquals(alleged, unlocked.vendorHeaderParams());
				Assertions.assertArrayEquals(config, unlocked.serializeConfig(), "unchanged");
				unlocked.vendorHeaderParams().remove("org.cryptomator.hub.canonical");
				unlocked.vendorHeaderParams().put("com.example.nested", nested);
				unlocked.vendorHeaderParams().put("com.example.nothing", Json.Null.INSTANCE);
				config = unlocked.serializeConfig();
			}
			Map<String, Json> expected = new HashMap<>();
			expected.put("com.example.nested", nested);
			expected.put("com.example.nothing", Json.Null.INSTANCE);
			Assertions.assertEquals(expected, ((UvfLockedVault) LockedVault.parse(config)).allegedVendorHeaderParams());
		}

		@Test
		@DisplayName("entries that are neither known nor vendor-specific are carried over without being exposed")
		void testForeignEntries() throws Exception {
			KeyPair recoveryKey = ecKeyPair();
			UvfPayload payload = UvfPayload.parse(UvfPayloadTest.SPEC_PAYLOAD.replace("    \"org.example.customfield\": 42\n", "    \"org.example.customfield\": 42,\n    \"futureField\": true\n"));
			payload.removeRecipient("com.example.vaultpassword");
			payload.removeRecipient("com.example.userkey.42");
			// a parsed header, as after unlocking a file written by another application
			JWEHeader header = JWEHeader.parse(Base64URL.encode("{\"enc\":\"A256GCM\",\"cty\":\"json\",\"crit\":[\"uvf.spec.version\"],\"uvf.spec.version\":1,\"jku\":\"https://example.com/jwks\",\"uvf.future\":7,\"com.example.param\":\"x\"}"));
			byte[] config;
			try (UvfVault vault = new UvfVault(payload, header, null, null, null, CSPRNG, CSPRNG)) {
				vault.setKeyEncryptionKey(UvfKeyEncryptionKey.password("secret", CHEAP));
				vault.setRecoveryKey(UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()));
				vault.addSeed();
				config = vault.serializeConfig();
			}
			try (UvfUnlockedVault unlocked = ((UvfLockedVault) LockedVault.parse(config)).unlock("secret", CSPRNG)) {
				Assertions.assertEquals(Collections.singletonMap("com.example.param", Json.of("x")), unlocked.vendorHeaderParams());
				Assertions.assertEquals(Collections.singleton("org.example.customfield"), unlocked.vendorPayloadMembers().keySet());
				unlocked.vendorHeaderParams().put("com.example.other", Json.of(true));
				unlocked.vendorPayloadMembers().clear();
				config = unlocked.serializeConfig();
			}
			JWEObjectJSON jwe = JWEObjectJSON.parse(new String(config, UTF_8));
			Assertions.assertEquals(URI.create("https://example.com/jwks"), jwe.getHeader().getJWKURL());
			Assertions.assertEquals(7L, jwe.getHeader().getCustomParam("uvf.future"));
			Assertions.assertEquals(1L, jwe.getHeader().getCustomParam("uvf.spec.version"));
			Assertions.assertEquals("x", jwe.getHeader().getCustomParam("com.example.param"));
			Assertions.assertEquals(true, jwe.getHeader().getCustomParam("com.example.other"));
			ECKey privateJwk = new ECKey.Builder(Curve.P_384, (ECPublicKey) recoveryKey.getPublic()).privateKey((ECPrivateKey) recoveryKey.getPrivate()).keyID("org.cryptomator.recoverykey").build();
			jwe.decrypt(new MultiDecrypter(privateJwk, Collections.singleton("uvf.spec.version")));
			JsonObject decryptedPayload = JsonParser.parseString(jwe.getPayload().toString()).getAsJsonObject();
			Assertions.assertTrue(decryptedPayload.get("futureField").getAsBoolean());
			Assertions.assertFalse(decryptedPayload.has("org.example.customfield"));
		}

		@Test
		@DisplayName("vendor members of the recipient details other than the Argon2 parameters are not published in the recipient headers")
		void testRecipientDetailsStayEncrypted() throws Exception {
			for (UvfKeyEncryptionKey keyEncryptionKey : Arrays.asList(UvfKeyEncryptionKey.password("secret", CHEAP), UvfKeyEncryptionKey.memberKey(new SecretKeySpec(new byte[32], "AES")))) {
				UvfPayload payload = UvfPayload.parse(UvfPayloadTest.SPEC_PAYLOAD);
				payload.removeRecipient("com.example.vaultpassword");
				payload.removeRecipient("com.example.userkey.42");
				try (UvfVault vault = UvfVault.create(payload, keyEncryptionKey, UvfRecoveryKey.generate(CSPRNG), CSPRNG, CSPRNG)) {
					UvfPayload.RecipientDetails details = payload.recipientDetails().get(keyEncryptionKey.kid());
					Map<String, Object> vendorMembers = new LinkedHashMap<>(details.vendorMembers);
					vendorMembers.put("com.example.confidential", "s3cret");
					payload.putRecipient(keyEncryptionKey.kid(), new UvfPayload.RecipientDetails(details.alg, null, vendorMembers));
					String config = new String(vault.serializeConfig(), UTF_8);
					Assertions.assertFalse(config.contains("com.example.confidential"));
					UnprotectedHeader header = JWEObjectJSON.parse(config).getRecipients().get(0).getUnprotectedHeader();
					Assertions.assertEquals(keyEncryptionKey.kid(), header.getKeyID());
					Assertions.assertEquals(2 + details.vendorMembers.size(), header.getIncludedParams().size(), "kid, alg and for a password the Argon2 parameters");
				}
			}
		}

		@Test
		@DisplayName("serialized config has the structure required by the spec and is readable by nimbus")
		void testSerializedStructure() throws Exception {
			KeyPair recoveryKey = ecKeyPair();
			byte[] config;
			try (UvfVault vault = specVault(UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()))) {
				config = vault.serializeConfig();
			}
			JWEObjectJSON jwe = JWEObjectJSON.parse(new String(config, StandardCharsets.UTF_8));
			Assertions.assertEquals("A256GCM", jwe.getHeader().getEncryptionMethod().getName());
			Assertions.assertEquals("json", jwe.getHeader().getContentType());
			Assertions.assertNull(jwe.getHeader().getAlgorithm());
			Assertions.assertNull(jwe.getHeader().getCompressionAlgorithm());
			Assertions.assertEquals(2, jwe.getRecipients().size());
			UnprotectedHeader password = jwe.getRecipients().get(0).getUnprotectedHeader();
			UnprotectedHeader recovery = jwe.getRecipients().get(1).getUnprotectedHeader();
			Assertions.assertEquals("A256KW", password.getParam("alg"));
			Assertions.assertEquals("org.cryptomator.password.argon2", password.getKeyID());
			Assertions.assertEquals(22, ((String) password.getParam("org.cryptomator.password.argon2.salt")).length());
			Assertions.assertEquals(64L, password.getParam("org.cryptomator.password.argon2.memoryKiB"));
			Assertions.assertEquals(1L, password.getParam("org.cryptomator.password.argon2.iterations"));
			Assertions.assertEquals(1L, password.getParam("org.cryptomator.password.argon2.parallelism"));
			Assertions.assertEquals("ECDH-ES+A256KW", recovery.getParam("alg"));
			Assertions.assertEquals("org.cryptomator.recoverykey", recovery.getKeyID());
			Assertions.assertNull(recovery.getParam("jwk"), "public keys are confidential and belong into the payload");
			Assertions.assertNotNull(recovery.getParam("epk"));
			Assertions.assertFalse(new String(config, UTF_8).contains("\"d\""), "no private key material anywhere");
			// nimbus' own multi-recipient decrypter reads it:
			ECKey privateJwk = new ECKey.Builder(Curve.P_384, (ECPublicKey) recoveryKey.getPublic()).privateKey((ECPrivateKey) recoveryKey.getPrivate()).keyID(recovery.getKeyID()).build();
			jwe.decrypt(new MultiDecrypter(privateJwk, Collections.singleton("uvf.spec.version")));
			JsonObject payload = JsonParser.parseString(jwe.getPayload().toString()).getAsJsonObject();
			JsonObject details = payload.getAsJsonObject("recipientDetails");
			Assertions.assertEquals(new HashSet<>(Arrays.asList("org.cryptomator.password.argon2", "org.cryptomator.recoverykey")), details.keySet());
			Assertions.assertEquals("A256KW", details.getAsJsonObject("org.cryptomator.password.argon2").get("alg").getAsString());
			for (String param : Arrays.asList("salt", "memoryKiB", "iterations", "parallelism")) {
				Assertions.assertEquals(password.getParam("org.cryptomator.password.argon2." + param).toString(), details.getAsJsonObject("org.cryptomator.password.argon2").get("org.cryptomator.password.argon2." + param).getAsString(), "Argon2 parameters are committed");
			}
			JsonObject embedded = details.getAsJsonObject("org.cryptomator.recoverykey").getAsJsonObject("jwk");
			Assertions.assertEquals("ECDH-ES+A256KW", details.getAsJsonObject("org.cryptomator.recoverykey").get("alg").getAsString());
			Assertions.assertEquals((ECPublicKey) recoveryKey.getPublic(), ECKey.parse(embedded.toString()).toECPublicKey());
			Assertions.assertFalse(embedded.has("d"));
			payload.remove("recipientDetails");
			JsonObject expected = JsonParser.parseString(UvfPayloadTest.SPEC_PAYLOAD).getAsJsonObject();
			expected.remove("recipientDetails");
			Assertions.assertEquals(expected, payload, "seeds and custom fields are preserved");
		}

		@Test
		@DisplayName("header parameters are validated against the committed recipient details")
		void testCommittedRecipientDetails() throws Exception {
			KeyPair recoveryKey = ecKeyPair();
			byte[] config;
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()), NameShortener.DISABLED)) {
				config = created.serializeConfig();
			}
			JWEObjectJSON jwe = JWEObjectJSON.parse(new String(config, UTF_8));
			UnprotectedHeader password = jwe.getRecipients().get(0).getUnprotectedHeader();
			Map<String, Object> argon2 = new HashMap<>();
			for (String param : Arrays.asList("salt", "memoryKiB", "iterations", "parallelism")) {
				argon2.put("org.cryptomator.password.argon2." + param, password.getParam("org.cryptomator.password.argon2." + param));
			}
			Map<String, Object> publicJwk = new ECKey.Builder(Curve.P_384, (ECPublicKey) recoveryKey.getPublic()).build().toJSONObject();
			Map<String, UvfPayload.RecipientDetails> details = new HashMap<>();
			details.put("org.cryptomator.password.argon2", new UvfPayload.RecipientDetails("A256KW", null, argon2));
			details.put("org.cryptomator.recoverykey", new UvfPayload.RecipientDetails("ECDH-ES+A256KW", publicJwk, Collections.<String, Object>emptyMap()));
			UvfMetadataCodec.validateRecipients(jwe, details);

			Map<String, Object> otherSalt = new HashMap<>(argon2);
			otherSalt.put("org.cryptomator.password.argon2.salt", "AAAAAAAAAAAAAAAAAAAAAA");
			details.put("org.cryptomator.password.argon2", new UvfPayload.RecipientDetails("A256KW", null, otherSalt));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> UvfMetadataCodec.validateRecipients(jwe, details), "committed Argon2 parameters differ from the header");
			details.put("org.cryptomator.password.argon2", new UvfPayload.RecipientDetails("A128KW", null, argon2));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> UvfMetadataCodec.validateRecipients(jwe, details), "alg differs from the header");
			details.put("org.cryptomator.password.argon2", new UvfPayload.RecipientDetails("A256KW", publicJwk, argon2));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> UvfMetadataCodec.validateRecipients(jwe, details), "jwk for a symmetric recipient");
			details.put("org.cryptomator.password.argon2", new UvfPayload.RecipientDetails("A256KW", null, argon2));
			details.put("org.cryptomator.recoverykey", new UvfPayload.RecipientDetails("ECDH-ES+A256KW", null, Collections.<String, Object>emptyMap()));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> UvfMetadataCodec.validateRecipients(jwe, details), "no jwk for a public key recipient");
			details.put("org.cryptomator.recoverykey", new UvfPayload.RecipientDetails("ECDH-ES+A256KW", publicJwk, Collections.<String, Object>emptyMap()));
			details.put("com.example.other", new UvfPayload.RecipientDetails("A256KW", null, Collections.<String, Object>emptyMap()));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> UvfMetadataCodec.validateRecipients(jwe, details), "recipient without entry in the recipients array");
		}

		@Test
		@DisplayName("serialization is cached while unchanged and requires a new seed after a key change")
		void testDirtyAndRotationFlags() {
			KeyPair recoveryKey = ecKeyPair();
			byte[] config;
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()), NameShortener.DISABLED)) {
				config = created.serializeConfig();
				Assertions.assertArrayEquals(config, created.serializeConfig(), "nothing changed: same bytes");
				created.addSeed();
				byte[] rotated = created.serializeConfig();
				Assertions.assertFalse(Arrays.equals(config, rotated));
				Assertions.assertArrayEquals(rotated, created.serializeConfig());
				created.setKeyEncryptionKey(UvfKeyEncryptionKey.password("secret", CHEAP));
				Assertions.assertThrows(IllegalStateException.class, created::serializeConfig, "key replaced after the last serialization");
				created.addSeed();
				config = created.serializeConfig();
			}
			UvfLockedVault locked = (UvfLockedVault) LockedVault.parse(config);
			try (UvfUnlockedVault unlocked = locked.unlock("secret", CSPRNG)) {
				Assertions.assertArrayEquals(config, unlocked.serializeConfig(), "unchanged vault serializes to the file it was unlocked from");
				unlocked.addSeed();
				unlocked.setRecoveryKey(UvfRecoveryKey.of((ECPublicKey) ecKeyPair().getPublic()));
				Assertions.assertThrows(IllegalStateException.class, unlocked::serializeConfig, "every key change needs a seed added afterwards");
				unlocked.addSeed();
				Assertions.assertFalse(Arrays.equals(config, unlocked.serializeConfig()));
			}
			try (UvfUnlockedVault unlocked = locked.unlock("secret", CSPRNG)) {
				unlocked.setKeyEncryptionKey(UvfKeyEncryptionKey.memberKey(new SecretKeySpec(new byte[32], "AES")));
				Assertions.assertThrows(IllegalStateException.class, unlocked::serializeConfig);
			}
		}

		@Test
		@DisplayName("seed pinning rejects outdated files")
		void testSeedPinning() {
			KeyPair recoveryKey = ecKeyPair();
			byte[] before;
			byte[] after;
			Map<Integer, byte[]> digestsBefore;
			Map<Integer, byte[]> digestsAfter;
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()), NameShortener.DISABLED)) {
				before = created.serializeConfig();
				digestsBefore = created.seedDigests();
				created.addSeed();
				after = created.serializeConfig();
				digestsAfter = created.seedDigests();
			}
			Assertions.assertEquals(1, digestsBefore.size());
			Assertions.assertEquals(2, digestsAfter.size());
			Assertions.assertEquals(32, digestsAfter.values().iterator().next().length);
			UvfLockedVault lockedBefore = (UvfLockedVault) LockedVault.parse(before);
			UvfLockedVault lockedAfter = (UvfLockedVault) LockedVault.parse(after);
			lockedAfter.requireSeeds(digestsAfter.values()).unlock("secret", CSPRNG).close();
			lockedAfter.requireSeeds(digestsBefore.values()).unlock("secret", CSPRNG).close();
			lockedBefore.requireSeeds(digestsBefore.values()).unlock("secret", CSPRNG).close();
			UvfLockedVault pinned = lockedBefore.requireSeeds(digestsAfter.values());
			Assertions.assertThrows(VaultRollbackException.class, () -> pinned.unlock("secret", CSPRNG));
			ECPrivateKey recoveryPrivateKey = (ECPrivateKey) recoveryKey.getPrivate();
			Assertions.assertThrows(VaultRollbackException.class, () -> pinned.recover(recoveryPrivateKey, CSPRNG));
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> pinned.unlock("wrong", CSPRNG), "wrong key is detected first");
			lockedBefore.unlock("secret", CSPRNG).close(); // the original instance is unaffected
			Assertions.assertThrows(IllegalArgumentException.class, () -> lockedBefore.requireSeeds(Collections.singletonList(new byte[31])));
			try (UvfUnlockedVault unlocked = lockedAfter.requireSeeds(digestsAfter.values()).unlock("secret", CSPRNG)) {
				Assertions.assertEquals(digestsAfter.keySet(), unlocked.seedDigests().keySet());
				for (Map.Entry<Integer, byte[]> entry : digestsAfter.entrySet()) {
					Assertions.assertArrayEquals(entry.getValue(), unlocked.seedDigests().get(entry.getKey()));
				}
			}
		}

		@ParameterizedTest(name = "rejected protected header: {0}")
		@ValueSource(strings = { //
				"{\"enc\":\"A256GCM\",\"cty\":\"json\",\"crit\":[\"uvf.spec.version\"],\"uvf.spec.version\":2}", //
				"{\"enc\":\"A256GCM\",\"cty\":\"json\",\"crit\":[\"uvf.spec.version\",\"com.example.foo\"],\"uvf.spec.version\":1,\"com.example.foo\":true}", //
				"{\"enc\":\"A256GCM\",\"cty\":\"json\",\"uvf.spec.version\":1}", //
				"{\"enc\":\"A128GCM\",\"cty\":\"json\",\"crit\":[\"uvf.spec.version\"],\"uvf.spec.version\":1}", //
				"{\"enc\":\"A256GCM\",\"zip\":\"DEF\",\"cty\":\"json\",\"crit\":[\"uvf.spec.version\"],\"uvf.spec.version\":1}", //
				"{\"alg\":\"A256KW\",\"enc\":\"A256GCM\",\"cty\":\"json\",\"crit\":[\"uvf.spec.version\"],\"uvf.spec.version\":1}" //
		})
		void testRejectedProtectedHeaders(String protectedHeaderJson) {
			String json = "{\"protected\":\"" + Base64URL.encode(protectedHeaderJson) + "\",\"iv\":\"AAAAAAAAAAAAAAAA\",\"ciphertext\":\"AAAA\",\"tag\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"recipients\":[{\"header\":{\"alg\":\"A256KW\",\"kid\":\"x\"},\"encrypted_key\":\"AAAA\"}]}";
			Class<? extends CryptoException> expected = protectedHeaderJson.contains("\"uvf.spec.version\":2") ? UnsupportedVaultFormatException.class : VaultConfigLoadException.class;
			Assertions.assertThrows(expected, () -> LockedVault.parse(json.getBytes(UTF_8)));
		}

		@Test
		@DisplayName("garbage, empty recipients and unknown recipients are rejected")
		void testGarbage() {
			byte[] unrelatedJson = "{\"foo\":1}".getBytes(UTF_8);
			Assertions.assertThrows(VaultConfigLoadException.class, () -> LockedVault.parse(unrelatedJson));
			byte[] brokenJson = "{".getBytes(UTF_8);
			Assertions.assertThrows(VaultConfigLoadException.class, () -> LockedVault.parse(brokenJson));
			String json = "{\"protected\":\"" + SPEC_PROTECTED_HEADER + "\",\"iv\":\"AAAAAAAAAAAAAAAA\",\"ciphertext\":\"AAAA\",\"tag\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"recipients\":[{\"header\":{\"alg\":\"PBES2-HS512+A256KW\",\"kid\":\"org.cryptomator.password\",\"p2s\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"p2c\":1000},\"encrypted_key\":\"AAAA\"}]}";
			UvfLockedVault unknown = (UvfLockedVault) LockedVault.parse(json.getBytes(UTF_8));
			Assertions.assertNull(unknown.keyEncryptionKid());
			Assertions.assertThrows(VaultConfigLoadException.class, () -> unknown.unlock("secret", CSPRNG));
			SecretKeySpec memberKey = new SecretKeySpec(new byte[32], "AES");
			Assertions.assertThrows(VaultConfigLoadException.class, () -> unknown.unlock(memberKey, CSPRNG));
			ECPrivateKey recoveryKey = (ECPrivateKey) ecKeyPair().getPrivate();
			Assertions.assertThrows(VaultConfigLoadException.class, () -> unknown.recover(recoveryKey, CSPRNG));
		}

		@Test
		@DisplayName("tampered recipient headers are rejected")
		void testTamperedHeaders() {
			KeyPair recoveryKey = ecKeyPair();
			byte[] config;
			try (UvfUnlockedVault created = UvfUnlockedVault.create(CSPRNG, UvfKeyEncryptionKey.password("secret", CHEAP), UvfRecoveryKey.of((ECPublicKey) recoveryKey.getPublic()), NameShortener.DISABLED)) {
				config = created.serializeConfig();
			}
			UvfLockedVault withoutSalt = tampered(config, 0, h -> h.remove("org.cryptomator.password.argon2.salt"));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> withoutSalt.unlock("secret", CSPRNG));
			UvfLockedVault excessiveMemory = tampered(config, 0, h -> h.addProperty("org.cryptomator.password.argon2.memoryKiB", Argon2Params.MAX_MEMORY_KIB + 1L));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> excessiveMemory.unlock("secret", CSPRNG));
			UvfLockedVault parallelismAsString = tampered(config, 0, h -> h.addProperty("org.cryptomator.password.argon2.parallelism", "1"));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> parallelismAsString.unlock("secret", CSPRNG));
			UvfLockedVault otherIterations = tampered(config, 0, h -> h.addProperty("org.cryptomator.password.argon2.iterations", 2));
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> otherIterations.unlock("secret", CSPRNG), "different cost: different key");
			UvfLockedVault withoutEpk = tampered(config, 1, h -> h.remove("epk"));
			ECPrivateKey recoveryPrivateKey = (ECPrivateKey) recoveryKey.getPrivate();
			Assertions.assertThrows(VaultKeyInvalidException.class, () -> withoutEpk.recover(recoveryPrivateKey, CSPRNG));
			UvfLockedVault otherKid = tampered(config, 1, h -> h.addProperty("kid", "com.example.other"));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> otherKid.unlock("secret", CSPRNG), "recipient kid differs from recipientDetails");
			UvfLockedVault downgradedAlg = tampered(config, 1, h -> h.addProperty("alg", "ECDH-ES+A128KW"));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> downgradedAlg.unlock("secret", CSPRNG), "alg downgrade of another recipient");
			UvfLockedVault duplicateKid = tampered(config, 1, h -> h.addProperty("kid", "org.cryptomator.password.argon2"));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> duplicateKid.unlock("secret", CSPRNG), "duplicate kid");
			JsonObject withExtraRecipient = JsonParser.parseString(new String(config, UTF_8)).getAsJsonObject();
			withExtraRecipient.getAsJsonArray("recipients").add(withExtraRecipient.getAsJsonArray("recipients").get(0).deepCopy());
			withExtraRecipient.getAsJsonArray("recipients").get(2).getAsJsonObject().getAsJsonObject("header").addProperty("kid", "com.example.extra");
			UvfLockedVault extraRecipient = (UvfLockedVault) LockedVault.parse(withExtraRecipient.toString().getBytes(UTF_8));
			Assertions.assertThrows(VaultConfigLoadException.class, () -> extraRecipient.unlock("secret", CSPRNG), "added recipient");
		}

		@Test
		@DisplayName("directory and symlink metadata are bound to their node type")
		void testNodeTypeBinding() {
			try (UvfVault vault = specVault()) {
				VaultDirectory dir = vault.newDirectory();
				byte[] dirUvf = dir.encryptedMetadata();
				byte[] symlinkUvf = vault.encryptSymlinkTarget(new String(new byte[32], UTF_8));
				byte[] file = vault.encryptFile(dir.dirId());
				Assertions.assertEquals(dirUvf.length, symlinkUvf.length);
				Assertions.assertEquals(dirUvf.length, file.length);
				Assertions.assertThrows(AuthenticationFailedException.class, () -> vault.directory(symlinkUvf), "symlink.uvf presented as dir.uvf");
				Assertions.assertThrows(AuthenticationFailedException.class, () -> vault.directory(file), "file presented as dir.uvf");
				Assertions.assertThrows(AuthenticationFailedException.class, () -> vault.decryptSymlinkTarget(dirUvf), "dir.uvf presented as symlink.uvf");
				Assertions.assertThrows(AuthenticationFailedException.class, () -> vault.decryptFile(dirUvf), "dir.uvf presented as file");
				ByteBuffer symlinkHeader = ByteBuffer.wrap(symlinkUvf, 0, 68);
				Assertions.assertThrows(AuthenticationFailedException.class, () -> vault.openFile(symlinkHeader, symlinkUvf.length), "symlink.uvf opened as file");
			}
		}

		// modifies the (unprotected, thus unauthenticated) header of one recipient entry
		private UvfLockedVault tampered(byte[] config, int recipient, Consumer<JsonObject> modification) {
			JsonObject jwe = JsonParser.parseString(new String(config, UTF_8)).getAsJsonObject();
			modification.accept(jwe.getAsJsonArray("recipients").get(recipient).getAsJsonObject().getAsJsonObject("header"));
			return (UvfLockedVault) LockedVault.parse(jwe.toString().getBytes(UTF_8));
		}

	}

	@Test
	@DisplayName("destroying the vault destroys the seeds")
	void testDestroy() {
		UvfVault vault = specVault();
		vault.close();
		Assertions.assertTrue(vault.isDestroyed());
		Assertions.assertThrows(IllegalStateException.class, vault::rootDirectory);
		Assertions.assertThrows(IllegalStateException.class, vault::createFile);
		Map<String, Json> fields = vault.vendorPayloadMembers();
		Json value = Json.of(1);
		Assertions.assertThrows(IllegalStateException.class, () -> fields.put("org.example.other", value));
	}

}
