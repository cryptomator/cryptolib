package org.cryptomator.cryptolib.common;

import java.nio.charset.StandardCharsets;
import java.security.DrbgParameters;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * A NIST SP 800-90A DRBG with 256 bit security strength that takes all its entropy from a given seeder. Not thread-safe.
 *
 * @implNote This is the implementation for Java 25 and newer, backed by the JDK's own DRBG (JEP 273). Mechanism and algorithm are those the platform is configured for (security property
 * {@code securerandom.drbg.config}, by default Hash_DRBG with SHA-256); only the security strength is requested. It replaces the BouncyCastle-backed one of the base layer
 * ({@code src/main/java}); keep both in sync.
 */
final class Drbg {

	/**
	 * The largest number of bytes that can be generated at once.
	 */
	static final int MAX_REQUEST = 1 << 12;

	private static final int SECURITY_STRENGTH = 256; // bits
	private static final int SEED_LENGTH = (SECURITY_STRENGTH + SECURITY_STRENGTH / 2) / Byte.SIZE; // the entropy input plus what SP 800-90A calls the nonce; the JDK adds a nonce of its own
	private static final byte[] PERSONALIZATION = "org.cryptomator.cryptolib".getBytes(StandardCharsets.US_ASCII); // short enough for every mechanism (CTR_DRBG without derivation function: 48 bytes)

	private final SecureRandom seeder;
	private final SecureRandom drbg;

	/**
	 * @param seeder The source of entropy: asked for {@link SecureRandom#generateSeed(int) 48 seed bytes} right away and by every {@link #reseed(byte[])}
	 * @throws IllegalStateException If the platform's DRBG cannot provide 256 bit security strength as configured
	 */
	Drbg(SecureRandom seeder) {
		this.seeder = seeder;
		try {
			this.drbg = SecureRandom.getInstance("DRBG", DrbgParameters.instantiation(SECURITY_STRENGTH, DrbgParameters.Capability.RESEED_ONLY, PERSONALIZATION));
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("This Java platform provides no DRBG with " + SECURITY_STRENGTH + " bit security strength", e);
		}
		reseed(null); // the first seed instantiates the generator with exactly this entropy, so it never asks the JDK's own entropy source
	}

	/**
	 * @param bytes The array to fill with random bytes, at most {@link #MAX_REQUEST} long
	 */
	void generate(byte[] bytes) {
		drbg.nextBytes(bytes);
	}

	/**
	 * Reseeds the generator with fresh entropy from the seeder.
	 *
	 * @param additionalInput Further input to mix in, or {@code null}
	 */
	void reseed(byte[] additionalInput) {
		byte[] entropy = seeder.generateSeed(SEED_LENGTH);
		byte[] input = entropy;
		try {
			if (additionalInput != null) {
				// SP 800-90A processes the entropy input followed by the additional input, so concatenating them is the same as passing them separately. The one exception is a CTR_DRBG
				// configured without derivation function, whose input has a fixed length of 48 bytes: there the JDK cuts off the additional input and reseeds with the entropy only.
				input = Arrays.copyOf(entropy, entropy.length + additionalInput.length);
				System.arraycopy(additionalInput, 0, input, entropy.length, additionalInput.length);
			}
			drbg.setSeed(input); // for the JDK's DRBG, a given seed is the entropy input of a reseed (or of the instantiation, if it is the first)
		} finally {
			Arrays.fill(entropy, (byte) 0x00);
			Arrays.fill(input, (byte) 0x00);
		}
	}

	@Override
	public String toString() {
		return drbg.toString();
	}

}
