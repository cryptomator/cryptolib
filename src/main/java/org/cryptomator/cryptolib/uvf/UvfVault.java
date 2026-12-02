package org.cryptomator.cryptolib.uvf;

import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import org.cryptomator.cryptolib.api.Argon2Params;
import org.cryptomator.cryptolib.api.AuthenticationFailedException;
import org.cryptomator.cryptolib.api.NameShortener;
import org.cryptomator.cryptolib.api.UvfKeyEncryptionKey;
import org.cryptomator.cryptolib.api.UvfLockedVault;
import org.cryptomator.cryptolib.api.UvfRecoveryKey;
import org.cryptomator.cryptolib.api.UvfUnlockedVault;
import org.cryptomator.cryptolib.api.UvfVendorMap;
import org.cryptomator.cryptolib.api.VaultDirectory;
import org.cryptomator.cryptolib.common.ReseedingSecureRandom;
import org.cryptomator.cryptolib.internal.AbstractUnlockedVault;
import org.cryptomator.cryptolib.internal.FileHeaderParts;
import org.cryptomator.cryptolib.internal.RecoveryKeys;
import org.cryptomator.cryptolib.internal.VaultFileImpl;
import org.jspecify.annotations.Nullable;

import javax.crypto.SecretKey;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Set;

/**
 * An unlocked Unified Vault Format vault.
 *
 * @implNote Recipient algorithms, the password recipient's Argon2 parameters and the recovery key's public JWK live in the payload's {@code recipientDetails} ({@link UvfPayload}); this class
 * only holds the key material. {@link #serializeConfig()} returns the cached serialization while nothing changed; {@code rotationRequired} is set by every setter and cleared by
 * {@link #addSeed()}, the recipients given at creation need no rotation because the initial seed is fresh.
 */
public final class UvfVault extends AbstractUnlockedVault implements UvfUnlockedVault {

	private final UvfPayload payload;
	private final JWEHeader protectedHeader; // as read or created; its vendor-specific parameters are replaced by vendorHeaderParams when serializing
	private final SecureRandom csprng;
	private final SecureRandom random;
	private final UvfContentCodec codec;
	private final UvfNames names;
	private final NameShortener nameShortener;
	private final UvfVendorMap vendorPayloadMembers; // live view of the payload's vendor members
	private final UvfVendorMap vendorHeaderParams;
	private @Nullable OctetSequenceKey keyEncryptionKey; // password-derived or member key, null after recovery until set
	private @Nullable ECKey recoveryKey; // public key, plus the private part if set as key pair or recovered with it
	private byte @Nullable [] serialized; // the last serialization (or the file the vault was unlocked from) while nothing changed, else null
	private boolean rotationRequired = false; // a recipient was replaced and no seed added since

	UvfVault(UvfPayload payload, JWEHeader protectedHeader, byte @Nullable [] serialized, @Nullable OctetSequenceKey keyEncryptionKey, @Nullable ECKey recoveryKey, SecureRandom csprng) {
		this(payload, protectedHeader, serialized, keyEncryptionKey, recoveryKey, csprng, ReseedingSecureRandom.create(csprng));
	}

	/**
	 * @param payload The decrypted payload
	 * @param protectedHeader The protected header to serialize with
	 * @param serialized The file this vault was unlocked from, or {@code null} for a new vault (whose initial seed counts as freshly added)
	 * @param keyEncryptionKey The key encryption key, {@code null} after recovery
	 * @param recoveryKey The recovery key (public, optionally with private part), {@code null} for a new vault
	 * @param csprng A cryptographically secure random number generator
	 * @param random The random number generator for nonces and directory ids (visible for testing)
	 */
	UvfVault(UvfPayload payload, JWEHeader protectedHeader, byte @Nullable [] serialized, @Nullable OctetSequenceKey keyEncryptionKey, @Nullable ECKey recoveryKey, SecureRandom csprng, SecureRandom random) {
		super(UvfContentCodec.LAYOUT);
		this.payload = payload;
		this.protectedHeader = protectedHeader;
		this.serialized = serialized == null ? null : serialized.clone();
		this.keyEncryptionKey = keyEncryptionKey;
		this.recoveryKey = recoveryKey;
		this.csprng = csprng;
		this.random = random;
		this.codec = new UvfContentCodec(payload, random);
		this.names = new UvfNames(payload);
		this.nameShortener = new UvfNameShortener(payload.nameShorteningThreshold());
		this.vendorPayloadMembers = new VendorMap(payload.vendorMembers(), this::beforeConfigChange);
		this.vendorHeaderParams = new VendorMap(UvfMetadataCodec.vendorHeaderParams(protectedHeader), this::beforeConfigChange);
	}

	/**
	 * Creates a new vault, see {@link UvfUnlockedVault#create(SecureRandom, UvfKeyEncryptionKey, UvfRecoveryKey, int)}.
	 *
	 * @param csprng A cryptographically secure random number generator
	 * @param keyEncryptionKey The password or member key
	 * @param recoveryKey The recovery key
	 * @param nameShorteningThreshold The name shortening threshold
	 * @return The new, unlocked vault
	 */
	public static UvfVault create(SecureRandom csprng, UvfKeyEncryptionKey keyEncryptionKey, UvfRecoveryKey recoveryKey, int nameShorteningThreshold) {
		return create(UvfPayload.create(csprng, nameShorteningThreshold), keyEncryptionKey, recoveryKey, csprng, ReseedingSecureRandom.create(csprng));
	}

	// visible for testing: a new vault around a given payload; its initial seed is fresh, so the initial recipients need no rotation
	static UvfVault create(UvfPayload payload, UvfKeyEncryptionKey keyEncryptionKey, UvfRecoveryKey recoveryKey, SecureRandom csprng, SecureRandom random) {
		UvfVault vault = new UvfVault(payload, UvfMetadataCodec.newProtectedHeader(), null, null, null, csprng, random);
		vault.applyKeyEncryptionKey(keyEncryptionKey);
		vault.applyRecoveryKey(recoveryKey);
		return vault;
	}

	// CONFIG

	@Override
	public String configFileName() {
		return Constants.CONFIG_FILE_NAME;
	}

	@Override
	public byte[] serializeConfig() {
		assertNotDestroyed();
		if (keyEncryptionKey == null) {
			throw new IllegalStateException("No password or member key set");
		}
		if (recoveryKey == null) {
			throw new IllegalStateException("No recovery key set");
		}
		if (rotationRequired) {
			throw new IllegalStateException("A key was replaced, call addSeed() before serializing");
		}
		byte[] result = serialized;
		if (result == null) {
			JWEHeader header = UvfMetadataCodec.withVendorParams(protectedHeader, vendorHeaderParams);
			byte[] plaintext = payload.serialize().getBytes(StandardCharsets.UTF_8);
			try {
				result = UvfMetadataCodec.serialize(header, plaintext, payload.recipientDetails(), keyEncryptionKey).getBytes(StandardCharsets.UTF_8);
				serialized = result;
			} finally {
				Arrays.fill(plaintext, (byte) 0x00);
			}
		}
		return result.clone();
	}

	private void markDirty() {
		serialized = null;
	}

	// called by the vendor maps before they change
	private void beforeConfigChange() {
		assertNotDestroyed();
		markDirty();
	}

	@Override
	public String serializedRecoveryKey() {
		assertNotDestroyed();
		if (recoveryKey == null || !recoveryKey.isPrivate()) {
			throw new IllegalStateException("Private recovery key unknown");
		}
		byte[] pkcs8 = RecoveryKeyPkcs8.encode(recoveryKey);
		try {
			return RecoveryKeys.encode(pkcs8, true);
		} finally {
			Arrays.fill(pkcs8, (byte) 0x00);
		}
	}

	@Override
	public UvfVendorMap vendorPayloadMembers() {
		return vendorPayloadMembers;
	}

	@Override
	public UvfVendorMap vendorHeaderParams() {
		return vendorHeaderParams;
	}

	@Override
	public int initialSeedId() {
		return payload.initialSeedId();
	}

	@Override
	public int latestSeedId() {
		return payload.latestSeedId();
	}

	@Override
	public Set<Integer> seedIds() {
		return payload.seedIds();
	}

	@Override
	public Map<Integer, byte[]> seedDigests() {
		assertNotDestroyed();
		return Collections.unmodifiableMap(payload.seedDigests());
	}

	@Override
	public int addSeed() {
		assertNotDestroyed();
		int seedId = payload.addSeed(csprng);
		markDirty();
		rotationRequired = false;
		return seedId;
	}

	@Override
	public @Nullable String keyEncryptionKid() {
		return keyEncryptionKey == null ? null : keyEncryptionKey.getKeyID();
	}

	@Override
	public void setKeyEncryptionKey(UvfKeyEncryptionKey keyEncryptionKey) {
		assertNotDestroyed();
		applyKeyEncryptionKey(keyEncryptionKey);
		markDirty();
		rotationRequired = true;
	}

	@Override
	public void setRecoveryKey(UvfRecoveryKey recoveryKey) {
		assertNotDestroyed();
		applyRecoveryKey(recoveryKey);
		markDirty();
		rotationRequired = true;
	}

	// derives or copies the key and replaces the recipient entry; the key encryption key is either the password-derived or the member key, so setting one removes the other
	private void applyKeyEncryptionKey(UvfKeyEncryptionKey keyEncryptionKey) {
		OctetSequenceKey key;
		Map<String, Object> vendorMembers;
		SecretKey memberKey = keyEncryptionKey.memberKey();
		CharSequence password = keyEncryptionKey.password();
		Argon2Params argon2Params = keyEncryptionKey.argon2Params();
		if (memberKey != null) {
			key = new OctetSequenceKey.Builder(memberKey).keyID(keyEncryptionKey.kid()).algorithm(JWEAlgorithm.A256KW).build();
			vendorMembers = Collections.emptyMap();
		} else if (password != null && argon2Params != null) {
			vendorMembers = Argon2Kdf.newHeaderParams(argon2Params, csprng);
			byte[] kek = Argon2Kdf.deriveKey(password, vendorMembers);
			try {
				key = new OctetSequenceKey.Builder(kek).keyID(keyEncryptionKey.kid()).algorithm(JWEAlgorithm.A256KW).build();
			} finally {
				Arrays.fill(kek, (byte) 0x00);
			}
		} else {
			throw new IllegalArgumentException("Key encryption key has neither password nor member key");
		}
		payload.removeRecipient(UvfLockedVault.PASSWORD_KID);
		payload.removeRecipient(UvfLockedVault.MEMBER_KEY_KID);
		payload.putRecipient(key.getKeyID(), new UvfPayload.RecipientDetails(JWEAlgorithm.A256KW.getName(), null, vendorMembers));
		this.keyEncryptionKey = key;
	}

	private void applyRecoveryKey(UvfRecoveryKey recoveryKey) {
		Curve curve = Curve.forECParameterSpec(recoveryKey.publicKey().getParams());
		if (curve == null) {
			throw new IllegalArgumentException("Unsupported EC curve");
		}
		ECKey key;
		try {
			key = new ECKey.Builder(curve, recoveryKey.publicKey()).privateKey(recoveryKey.privateKey()).keyID(UvfLockedVault.RECOVERY_KEY_KID).algorithm(JWEAlgorithm.ECDH_ES_A256KW).build();
		} catch (IllegalStateException e) {
			throw new IllegalArgumentException("Invalid recovery key", e);
		}
		payload.putRecipient(UvfLockedVault.RECOVERY_KEY_KID, new UvfPayload.RecipientDetails(JWEAlgorithm.ECDH_ES_A256KW.getName(), key.toPublicJWK().toJSONObject(), Collections.<String, Object>emptyMap()));
		this.recoveryKey = key;
	}

	// DIRECTORIES

	UvfNames names() {
		return names;
	}

	@Override
	public VaultDirectory rootDirectory() {
		assertNotDestroyed();
		return new UvfDirectory(this, payload.initialSeedId(), payload.rootDirId());
	}

	@Override
	public VaultDirectory newDirectory() {
		assertNotDestroyed();
		byte[] dirId = new byte[Constants.DIR_ID_LEN];
		random.nextBytes(dirId);
		return new UvfDirectory(this, payload.latestSeedId(), dirId);
	}

	@Override
	public VaultDirectory directory(byte[] dirFileContents) throws AuthenticationFailedException {
		assertNotDestroyed();
		if (dirFileContents.length != layout().ciphertextSize(Constants.DIR_ID_LEN)) {
			throw new IllegalArgumentException(String.format("Invalid dir.uvf length: %s", dirFileContents.length));
		}
		ByteBuffer header = ByteBuffer.wrap(dirFileContents, 0, layout().headerSize());
		try (VaultFileImpl file = parseHeader(header, Constants.DIR_ID_LEN, Constants.KDF_CONTEXT_DIR_HEADER)) {
			ByteBuffer dirId = ByteBuffer.allocate(Constants.DIR_ID_LEN);
			int offset = (int) layout().ciphertextChunkOffset(0);
			file.decryptChunk(ByteBuffer.wrap(dirFileContents, offset, dirFileContents.length - offset), dirId, 0);
			assert !dirId.hasRemaining();
			return new UvfDirectory(this, file.seedId(), dirId.array());
		}
	}

	@Override
	public VaultDirectory directoryFromBackup(byte[] backupFileContents) throws AuthenticationFailedException {
		return directory(backupFileContents); // the backup copy inside the directory has the same format
	}

	/**
	 * Encrypts a directory's id into {@code dir.uvf} contents, using a directory metadata header bound to the directory's seed.
	 *
	 * @param seedId The directory's seed
	 * @param dirId The directory's id
	 * @return A fresh ciphertext
	 */
	byte[] encryptDirectoryMetadata(int seedId, byte[] dirId) {
		assertNotDestroyed();
		return encryptWith(newFile(seedId, Constants.KDF_CONTEXT_DIR_HEADER), dirId);
	}

	// NAMES

	@Override
	public int maxCleartextNameLength(int maxCiphertextNameLength) {
		// an unpadded base64url-encoded AES-SIV ciphertext of n bytes has 16 bytes overhead and expands by 4/3, plus the 4 character extension:
		return (int) (((long) maxCiphertextNameLength - Constants.FILE_EXT.length()) * 3 / 4 - 16);
	}

	@Override
	public int nameShorteningThreshold() {
		return payload.nameShorteningThreshold();
	}

	@Override
	public NameShortener nameShortener() {
		return nameShortener;
	}


	// FILES

	@Override
	protected VaultFileImpl newFile() {
		assertNotDestroyed();
		return newFile(payload.latestSeedId(), Constants.KDF_CONTEXT_FILE_HEADER);
	}

	private VaultFileImpl newFile(int seedId, byte[] headerContext) {
		return new VaultFileImpl(layout(), codec, codec.createHeader(seedId, headerContext), 0, false);
	}

	@Override
	protected VaultFileImpl parseHeader(ByteBuffer encryptedHeader, long cleartextSize) throws AuthenticationFailedException {
		return parseHeader(encryptedHeader, cleartextSize, Constants.KDF_CONTEXT_FILE_HEADER);
	}

	private VaultFileImpl parseHeader(ByteBuffer encryptedHeader, long cleartextSize, byte[] headerContext) throws AuthenticationFailedException {
		assertNotDestroyed();
		FileHeaderParts header = codec.decryptHeader(encryptedHeader, headerContext);
		return new VaultFileImpl(layout(), codec, header, cleartextSize, true);
	}

	// SYMLINKS

	@Override
	public byte[] encryptSymlinkTarget(String target) {
		assertNotDestroyed();
		byte[] cleartext = Normalizer.normalize(target, Normalizer.Form.NFC).getBytes(StandardCharsets.UTF_8);
		return encryptWith(newFile(payload.latestSeedId(), Constants.KDF_CONTEXT_SYMLINK_HEADER), cleartext);
	}

	@Override
	public String decryptSymlinkTarget(byte[] symlinkFileContents) throws AuthenticationFailedException {
		assertNotDestroyed();
		byte[] cleartext = decryptWith((header, size) -> parseHeader(header, size, Constants.KDF_CONTEXT_SYMLINK_HEADER), symlinkFileContents);
		return new String(cleartext, StandardCharsets.UTF_8);
	}

	// LIFECYCLE

	@Override
	public boolean isDestroyed() {
		return payload.isDestroyed();
	}

	@Override
	public void destroy() {
		names.destroy();
		payload.destroy();
		recoveryKey = null; // JCA EC keys cannot be zeroed, at least drop the reference
		keyEncryptionKey = null;
		serialized = null;
	}

	private void assertNotDestroyed() {
		if (isDestroyed()) {
			throw new IllegalStateException("Vault destroyed.");
		}
	}

}
