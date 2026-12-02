package org.cryptomator.cryptolib.uvf;

import org.cryptomator.cryptolib.api.AuthenticationFailedException;
import org.cryptomator.cryptolib.common.DestroyableSecretKey;
import org.cryptomator.cryptolib.common.SecureRandomMock;
import org.cryptomator.cryptolib.internal.FileHeaderParts;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Base64;

import static java.nio.charset.StandardCharsets.US_ASCII;

class UvfContentCodecTest {

	private static final String HEADER_VECTOR = "dXZmAXLMXpMAAAAAAAAAAAAAAAA/UGgFA8QGho7E1QTsHWyZIVFqabbGJ/TCwvp3StG0JU5E5VDk0cwt/HOJ8RAaGa0=";

	private UvfPayload payload;

	@BeforeEach
	void setup() {
		payload = UvfPayloadTest.testPayload();
	}

	@AfterEach
	void tearDown() {
		payload.destroy();
	}

	@Test
	@DisplayName("layout is 68 byte header, 32740 byte payload, 32768 byte chunks, with EOF chunk")
	void testLayout() {
		Assertions.assertEquals(68, UvfContentCodec.LAYOUT.headerSize());
		Assertions.assertEquals(32740, UvfContentCodec.LAYOUT.cleartextChunkSize());
		Assertions.assertEquals(32768, UvfContentCodec.LAYOUT.ciphertextChunkSize());
		Assertions.assertTrue(UvfContentCodec.LAYOUT.hasEofChunk());
	}

	@Test
	@DisplayName("create header with all-zero nonce and key")
	void testCreateHeader() {
		UvfContentCodec codec = new UvfContentCodec(payload, SecureRandomMock.NULL_RANDOM);
		FileHeaderParts header = codec.createHeader(UvfPayloadTest.TEST_SEED_ID, Constants.KDF_CONTEXT_FILE_HEADER);
		Assertions.assertArrayEquals(Base64.getDecoder().decode(HEADER_VECTOR), header.encrypted().array());
		Assertions.assertEquals(UvfPayloadTest.TEST_SEED_ID, header.seedId());
		Assertions.assertArrayEquals(new byte[12], header.nonce());
		Assertions.assertArrayEquals(new byte[32], header.fileKey().getEncoded());
	}

	@Test
	@DisplayName("decrypt header")
	void testDecryptHeader() throws AuthenticationFailedException {
		UvfContentCodec codec = new UvfContentCodec(payload, SecureRandomMock.NULL_RANDOM);
		ByteBuffer ciphertext = ByteBuffer.wrap(Base64.getDecoder().decode(HEADER_VECTOR));
		FileHeaderParts header = codec.decryptHeader(ciphertext, Constants.KDF_CONTEXT_FILE_HEADER);
		Assertions.assertEquals(UvfPayloadTest.TEST_SEED_ID, header.seedId());
		Assertions.assertArrayEquals(new byte[12], header.nonce());
		Assertions.assertArrayEquals(new byte[32], header.fileKey().getEncoded());
		Assertions.assertArrayEquals(ciphertext.array(), header.encrypted().array());
	}

	@Test
	@DisplayName("decrypt header with invalid tag / tampered ciphertext / wrong node type / wrong magic / unknown seed / too short")
	void testDecryptInvalidHeaders() {
		UvfContentCodec codec = new UvfContentCodec(payload, SecureRandomMock.NULL_RANDOM);
		byte[] invalidTag = Base64.getDecoder().decode(HEADER_VECTOR);
		invalidTag[67] ^= 0x01;
		ByteBuffer invalidTagHeader = ByteBuffer.wrap(invalidTag);
		Assertions.assertThrows(AuthenticationFailedException.class, () -> codec.decryptHeader(invalidTagHeader, Constants.KDF_CONTEXT_FILE_HEADER));
		byte[] tamperedKey = Base64.getDecoder().decode(HEADER_VECTOR);
		tamperedKey[30] ^= 0x01;
		ByteBuffer tamperedKeyHeader = ByteBuffer.wrap(tamperedKey);
		Assertions.assertThrows(AuthenticationFailedException.class, () -> codec.decryptHeader(tamperedKeyHeader, Constants.KDF_CONTEXT_FILE_HEADER));
		ByteBuffer validHeader = ByteBuffer.wrap(Base64.getDecoder().decode(HEADER_VECTOR));
		Assertions.assertThrows(AuthenticationFailedException.class, () -> codec.decryptHeader(validHeader, Constants.KDF_CONTEXT_DIR_HEADER), "node type bound into the header key");
		byte[] wrongMagic = Base64.getDecoder().decode(HEADER_VECTOR);
		wrongMagic[3] = 0;
		ByteBuffer wrongMagicHeader = ByteBuffer.wrap(wrongMagic);
		Assertions.assertThrows(IllegalArgumentException.class, () -> codec.decryptHeader(wrongMagicHeader, Constants.KDF_CONTEXT_FILE_HEADER), "unsupported spec version byte");
		byte[] unknownSeed = Base64.getDecoder().decode(HEADER_VECTOR);
		unknownSeed[7] ^= 0x01;
		ByteBuffer unknownSeedHeader = ByteBuffer.wrap(unknownSeed);
		Assertions.assertThrows(IllegalArgumentException.class, () -> codec.decryptHeader(unknownSeedHeader, Constants.KDF_CONTEXT_FILE_HEADER));
		ByteBuffer tooShortHeader = ByteBuffer.allocate(7);
		Assertions.assertThrows(IllegalArgumentException.class, () -> codec.decryptHeader(tooShortHeader, Constants.KDF_CONTEXT_FILE_HEADER));
	}

	@Test
	@DisplayName("chunk round trip, AAD binds index and header nonce")
	void testChunkRoundTrip() throws AuthenticationFailedException {
		UvfContentCodec codec = new UvfContentCodec(payload, SecureRandomMock.PRNG_RANDOM);
		DestroyableSecretKey fileKey = new DestroyableSecretKey(new byte[32], "AES");
		byte[] headerNonce = new byte[12];
		ByteBuffer ciphertext = ByteBuffer.allocate(32768);
		codec.encryptChunk(headerNonce, fileKey, US_ASCII.encode("hello world"), ciphertext, 7);
		ciphertext.flip();
		Assertions.assertEquals(11 + 28, ciphertext.remaining());

		ByteBuffer cleartext = ByteBuffer.allocate(32740);
		codec.decryptChunk(headerNonce, fileKey, ciphertext.duplicate(), cleartext, 7);
		cleartext.flip();
		Assertions.assertEquals(US_ASCII.encode("hello world"), cleartext);

		ByteBuffer wrongIndexSrc = ciphertext.duplicate();
		ByteBuffer wrongIndexDst = ByteBuffer.allocate(32740);
		Assertions.assertThrows(AuthenticationFailedException.class, () -> codec.decryptChunk(headerNonce, fileKey, wrongIndexSrc, wrongIndexDst, 8));
		byte[] otherNonce = new byte[12];
		otherNonce[0] = 1;
		ByteBuffer wrongNonceSrc = ciphertext.duplicate();
		ByteBuffer wrongNonceDst = ByteBuffer.allocate(32740);
		Assertions.assertThrows(AuthenticationFailedException.class, () -> codec.decryptChunk(otherNonce, fileKey, wrongNonceSrc, wrongNonceDst, 7));
	}

	@Test
	@DisplayName("empty chunk (EOF chunk) is 28 bytes")
	void testEmptyChunk() throws AuthenticationFailedException {
		UvfContentCodec codec = new UvfContentCodec(payload, SecureRandomMock.PRNG_RANDOM);
		DestroyableSecretKey fileKey = new DestroyableSecretKey(new byte[32], "AES");
		ByteBuffer ciphertext = ByteBuffer.allocate(28);
		codec.encryptChunk(new byte[12], fileKey, ByteBuffer.allocate(0), ciphertext, 3);
		Assertions.assertFalse(ciphertext.hasRemaining());
		ciphertext.flip();
		ByteBuffer cleartext = ByteBuffer.allocate(32740);
		codec.decryptChunk(new byte[12], fileKey, ciphertext, cleartext, 3);
		Assertions.assertEquals(0, cleartext.position());
	}

	@Test
	@DisplayName("chunk index is a 32 bit unsigned integer")
	void testChunkIndexRange() {
		UvfContentCodec codec = new UvfContentCodec(payload, SecureRandomMock.PRNG_RANDOM);
		DestroyableSecretKey fileKey = new DestroyableSecretKey(new byte[32], "AES");
		Assertions.assertDoesNotThrow(() -> codec.encryptChunk(new byte[12], fileKey, ByteBuffer.allocate(1), ByteBuffer.allocate(100), 0xFFFFFFFFL));
		ByteBuffer oneByte = ByteBuffer.allocate(1);
		ByteBuffer smallDst = ByteBuffer.allocate(100);
		Assertions.assertThrows(IllegalArgumentException.class, () -> codec.encryptChunk(new byte[12], fileKey, oneByte, smallDst, 0x100000000L));
		ByteBuffer oversizedChunk = ByteBuffer.allocate(32741);
		ByteBuffer largeDst = ByteBuffer.allocate(40000);
		Assertions.assertThrows(IllegalArgumentException.class, () -> codec.encryptChunk(new byte[12], fileKey, oversizedChunk, largeDst, 0));
	}

	@Test
	@DisplayName("chunk index is encoded as 4 byte big endian AAD")
	void testChunkIndexAad() throws Exception {
		// encrypt with the codec, then decrypt manually with a hand-built AAD to pin the on-disk format
		UvfContentCodec codec = new UvfContentCodec(payload, SecureRandomMock.cycle((byte) 0x33));
		DestroyableSecretKey fileKey = new DestroyableSecretKey(new byte[32], "AES");
		byte[] headerNonce = new byte[12];
		Arrays.fill(headerNonce, (byte) 0x44);
		ByteBuffer ciphertext = ByteBuffer.allocate(100);
		codec.encryptChunk(headerNonce, fileKey, US_ASCII.encode("hello world"), ciphertext, 0x01020304L);
		ciphertext.flip();
		byte[] nonce = new byte[12];
		ciphertext.get(nonce);
		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(new byte[32], "AES"), new GCMParameterSpec(128, nonce));
		cipher.updateAAD(new byte[]{1, 2, 3, 4});
		cipher.updateAAD(headerNonce);
		byte[] rest = new byte[ciphertext.remaining()];
		ciphertext.get(rest);
		Assertions.assertArrayEquals("hello world".getBytes(US_ASCII), cipher.doFinal(rest));
	}

}
