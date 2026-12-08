/*******************************************************************************
 * Copyright (c) 2016 Sebastian Stenzel and others.
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the accompanying LICENSE.txt.
 *
 * Contributors:
 *     Sebastian Stenzel - initial API and implementation
 *******************************************************************************/
package org.cryptomator.cryptolib.common;

import java.security.Provider;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A fast CSPRNG for values that are needed all the time, such as nonces: a NIST SP 800-90A DRBG with 256 bit security strength that takes all its entropy from a given seeder
 * and reseeds itself from it after a certain amount of output.
 * <p>
 * Output is generated a few kilobytes at a time and handed out from there, which makes small requests cheap. Every byte is handed out once and erased from the buffer right away.
 * Instances are thread-safe; concurrent requests only wait for each other while new output is generated.
 * <p>
 * Java 8 Example:
 *
 * <pre>
 *  SecureRandom csprng = ReseedingSecureRandom.create(SecureRandom.getInstanceStrong());
 * </pre>
 *
 * @implNote The DRBG is BouncyCastle's Hash_DRBG with SHA-256 on Java 8 and Android. On Java 25 and newer, where the multi-release jar replaces the package-private {@code Drbg}, it is
 * the JDK's own (JEP 273) with the mechanism and algorithm the platform is configured for (by default Hash_DRBG with SHA-256, too).
 */
public final class ReseedingSecureRandom extends SecureRandom {

	static final int BUFFER_SIZE = Drbg.MAX_REQUEST; // visible for testing
	private static final int MAX_BUFFERED_REQUEST = BUFFER_SIZE / 16; // a request that does not fit into the rest of the buffer discards that rest, so only small requests are served from it
	private static final long RESEED_AFTER = 1L << 30;
	private static final Logger LOG = LoggerFactory.getLogger(ReseedingSecureRandom.class);
	private static final Provider PROVIDER = new ReseedingSecureRandomProvider();

	private final ReseedingSecureRandomSpi spi;

	private ReseedingSecureRandom(ReseedingSecureRandomSpi spi) {
		super(spi, PROVIDER);
		this.spi = spi;
	}

	/**
	 * Creates a DRBG with 256 bit security strength that reseeds itself from the given seeder after generating 2^30 bytes.
	 *
	 * @param seeder RNG for high-quality random numbers, e.g. <code>SecureRandom.getInstanceStrong()</code>. It is asked for {@link SecureRandom#generateSeed(int) 48 seed bytes} right away and
	 * whenever the generator is reseeded.
	 * @return An automatically reseeding CSPRNG suitable for most applications.
	 * @throws IllegalStateException If the platform cannot provide a DRBG with 256 bit security strength (Java 25 and newer: if the JDK's DRBG is configured for a weaker algorithm)
	 */
	public static ReseedingSecureRandom create(SecureRandom seeder) {
		return create(seeder, RESEED_AFTER);
	}

	// visible for testing
	static ReseedingSecureRandom create(SecureRandom seeder, long reseedAfter) {
		return new ReseedingSecureRandom(new ReseedingSecureRandomSpi(seeder, reseedAfter));
	}

	@Override
	public void nextBytes(byte[] bytes) {
		spi.engineNextBytes(bytes); // directly, because SecureRandom would let in only one thread at a time
	}

	@Override
	public String toString() {
		return spi.toString();
	}

	private static class ReseedingSecureRandomProvider extends Provider {

		protected ReseedingSecureRandomProvider() {
			super("ReseedingSecureRandomProvider", 1.0, "Provides ReseedingSecureRandom");
		}

	}

	private static class ReseedingSecureRandomSpi extends SecureRandomSpi {

		private final SecureRandom seeder;
		private final long reseedAfter;
		private final Object lock = new Object();
		private final AtomicReference<RandomData> available;
		private final Drbg drbg; // only used while holding the lock
		private long generatedSinceReseed; // in bytes; only used while holding the lock

		// seeds the generator and generates the first output right away, so a platform that cannot provide the generator is noticed here and not by some later request
		public ReseedingSecureRandomSpi(SecureRandom seeder, long reseedAfter) {
			this.seeder = seeder;
			this.reseedAfter = reseedAfter;
			LOG.debug("Seeding CSPRNG...");
			this.drbg = new Drbg(seeder);
			LOG.debug("Seeded CSPRNG.");
			synchronized (lock) {
				this.available = new AtomicReference<>(newRandomData());
			}
		}

		@Override
		protected void engineNextBytes(byte[] bytes) {
			if (bytes.length > MAX_BUFFERED_REQUEST) {
				generateUnbuffered(bytes);
				return;
			}
			RandomData data = available.get();
			while (!data.take(bytes)) {
				data = replace(data);
			}
		}

		// replaces random data that is used up by new one, unless another thread was faster, and returns what is available now
		private RandomData replace(RandomData usedUp) {
			synchronized (lock) {
				if (available.get() == usedUp) {
					usedUp.discard();
					available.set(newRandomData());
				}
				return available.get();
			}
		}

		// the caller must hold the lock
		private RandomData newRandomData() {
			byte[] bytes = new byte[BUFFER_SIZE];
			generate(bytes);
			return new RandomData(bytes);
		}

		private void generateUnbuffered(byte[] bytes) {
			synchronized (lock) {
				if (bytes.length <= Drbg.MAX_REQUEST) {
					generate(bytes);
					return;
				}
				byte[] part = new byte[Drbg.MAX_REQUEST];
				for (int offset = 0; offset < bytes.length; offset += part.length) {
					generate(part);
					System.arraycopy(part, 0, bytes, offset, Math.min(part.length, bytes.length - offset));
				}
				Arrays.fill(part, (byte) 0x00);
			}
		}

		// the only place where the generator produces output; the caller must hold the lock
		private void generate(byte[] bytes) {
			if (generatedSinceReseed + bytes.length > reseedAfter) {
				LOG.debug("Reseeding CSPRNG...");
				drbg.reseed(null);
				generatedSinceReseed = 0;
				LOG.debug("Reseeded CSPRNG.");
			}
			drbg.generate(bytes);
			generatedSinceReseed += bytes.length;
		}

		@Override
		protected void engineSetSeed(byte[] seed) {
			synchronized (lock) {
				drbg.reseed(seed); // supplements fresh entropy from the seeder, never replaces it
				generatedSinceReseed = 0;
				available.getAndSet(new RandomData(new byte[0])).discard(); // what was generated before does not depend on the given seed
			}
		}

		@Override
		protected byte[] engineGenerateSeed(int numBytes) {
			return seeder.generateSeed(numBytes);
		}

		@Override
		public String toString() {
			return drbg.toString();
		}

	}

	/**
	 * Output of the generator that is handed out piece by piece. Every byte is handed out at most once and erased afterwards.
	 * <p>
	 * The bytes are never replaced: new output goes into a new instance. A thread that has taken a piece can therefore copy and erase it without holding a lock, since no other thread is
	 * ever given the same range.
	 */
	private static final class RandomData {

		private final byte[] bytes;
		private final AtomicInteger position = new AtomicInteger(); // everything before it has been handed out

		RandomData(byte[] bytes) {
			this.bytes = bytes;
		}

		/**
		 * @param destination The array to fill
		 * @return {@code false} if there is less left than requested, in which case nothing was handed out
		 */
		boolean take(byte[] destination) {
			int start;
			do {
				start = position.get();
				if (destination.length > bytes.length - start) {
					return false;
				}
			} while (!position.compareAndSet(start, start + destination.length));
			System.arraycopy(bytes, start, destination, 0, destination.length);
			Arrays.fill(bytes, start, start + destination.length, (byte) 0x00);
			return true;
		}

		// erases what has not been handed out and makes sure that it never will be
		void discard() {
			int start = position.getAndSet(bytes.length);
			Arrays.fill(bytes, start, bytes.length, (byte) 0x00);
		}

	}

}
