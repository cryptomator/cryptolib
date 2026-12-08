/*******************************************************************************
 * Copyright (c) 2016 Sebastian Stenzel and others.
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the accompanying LICENSE.txt.
 *
 * Contributors:
 *     Sebastian Stenzel - initial API and implementation
 *******************************************************************************/
package org.cryptomator.cryptolib.common;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Runs against {@code target/classes} and therefore tests the BouncyCastle-backed generator of the base layer; the one of the Java 25 layer is tested by {@code PackagedJarIT}.
 */
class ReseedingSecureRandomTest {

	private static final int SEED_LENGTH = 48;
	private static final int NONCE_LENGTH = 12;

	private SecureRandom seeder;

	@BeforeEach
	void setup() {
		seeder = Mockito.mock(SecureRandom.class);
		Mockito.doAnswer(invocation -> new byte[invocation.<Integer>getArgument(0)]).when(seeder).generateSeed(Mockito.anyInt()); // constant seeds make the output reproducible
	}

	@Test
	@DisplayName("the generator is seeded when it is created")
	void testSeedOnCreation() {
		SecureRandom random = ReseedingSecureRandom.create(seeder);
		Mockito.verify(seeder, Mockito.times(1)).generateSeed(SEED_LENGTH);
		random.nextBytes(new byte[NONCE_LENGTH]);
		random.nextBytes(new byte[NONCE_LENGTH]);
		Mockito.verify(seeder, Mockito.times(1)).generateSeed(SEED_LENGTH);
		Assertions.assertEquals("HASH-DRBG-SHA256", random.toString());
	}

	@Test
	@DisplayName("the generator is reseeded after the given number of bytes")
	void testReseedAfterLimitReached() {
		SecureRandom random = ReseedingSecureRandom.create(seeder, 2 * ReseedingSecureRandom.BUFFER_SIZE);
		int requestsPerBuffer = ReseedingSecureRandom.BUFFER_SIZE / NONCE_LENGTH;
		for (int i = 0; i < 2 * requestsPerBuffer; i++) {
			random.nextBytes(new byte[NONCE_LENGTH]);
		}
		Mockito.verify(seeder, Mockito.times(1)).generateSeed(SEED_LENGTH);
		random.nextBytes(new byte[NONCE_LENGTH]); // needs a third buffer
		Mockito.verify(seeder, Mockito.times(2)).generateSeed(SEED_LENGTH);
	}

	@Test
	@DisplayName("all output is derived from the seeder, for requests of any size")
	void testOutputDependsOnSeedOnly() {
		SecureRandom random1 = ReseedingSecureRandom.create(seeder);
		SecureRandom random2 = ReseedingSecureRandom.create(seeder);
		Set<ByteBuffer> outputs = new HashSet<>();
		int[] lengths = {NONCE_LENGTH, 32, NONCE_LENGTH, 257, 3 * ReseedingSecureRandom.BUFFER_SIZE + 1, NONCE_LENGTH}; // served from the buffer, directly and in parts
		for (int length : lengths) {
			byte[] output1 = new byte[length];
			byte[] output2 = new byte[length];
			random1.nextBytes(output1);
			random2.nextBytes(output2);
			Assertions.assertArrayEquals(output1, output2);
			Assertions.assertFalse(Arrays.equals(new byte[length], output1));
			Assertions.assertTrue(outputs.add(ByteBuffer.wrap(output1, 0, NONCE_LENGTH)), "output repeats");
		}
	}

	@Test
	@DisplayName("setSeed() reseeds from the seeder, mixes in the given seed and discards buffered output")
	void testSetSeed() {
		SecureRandom random1 = ReseedingSecureRandom.create(seeder);
		SecureRandom random2 = ReseedingSecureRandom.create(seeder);
		byte[] output1 = new byte[NONCE_LENGTH];
		byte[] output2 = new byte[NONCE_LENGTH];
		random1.nextBytes(output1);
		random2.nextBytes(output2);
		Mockito.verify(seeder, Mockito.times(2)).generateSeed(SEED_LENGTH);

		random1.setSeed(new byte[]{1});
		random2.setSeed(new byte[]{2});
		Mockito.verify(seeder, Mockito.times(4)).generateSeed(SEED_LENGTH);
		random1.nextBytes(output1);
		random2.nextBytes(output2);
		Assertions.assertFalse(Arrays.equals(output1, output2));
	}

	@Test
	@DisplayName("concurrent requests never get the same or erased bytes")
	void testConcurrentRequests() throws InterruptedException, ExecutionException {
		int threads = 8;
		int requestsPerThread = 20_000;
		int blockLength = 16; // both request sizes are multiples of it and divide the buffer size, so the bytes of every block are handed out together
		SecureRandom random = ReseedingSecureRandom.create(seeder);
		Callable<List<ByteBuffer>> task = () -> {
			List<ByteBuffer> blocks = new ArrayList<>();
			for (int i = 0; i < requestsPerThread; i++) {
				byte[] output = new byte[i % 3 == 0 ? 2 * blockLength : blockLength]; // a request for two blocks does not always fit into the rest of the buffer
				random.nextBytes(output);
				for (int offset = 0; offset < output.length; offset += blockLength) {
					blocks.add(ByteBuffer.wrap(output, offset, blockLength).slice());
				}
			}
			return blocks;
		};
		ExecutorService executor = Executors.newFixedThreadPool(threads);
		try {
			List<Future<List<ByteBuffer>>> results = new ArrayList<>();
			for (int i = 0; i < threads; i++) {
				results.add(executor.submit(task));
			}
			Set<ByteBuffer> distinctBlocks = new HashSet<>();
			int count = 0;
			for (Future<List<ByteBuffer>> result : results) {
				distinctBlocks.addAll(result.get());
				count += result.get().size();
			}
			Assertions.assertEquals(count, distinctBlocks.size(), "some bytes were handed out twice");
			Assertions.assertFalse(distinctBlocks.contains(ByteBuffer.allocate(blockLength)), "erased bytes were handed out");
		} finally {
			executor.shutdownNow();
		}
	}

}
